package vault

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// 큰 파일(앱 데이터 백업)을 여러 받는 키로 암호화하는 스트림 형식. 받는 쪽은 보통 둘이다:
// 그 서버 Agent의 보관함 키(같은 서버에서 되돌리기)와 관리자가 서버 밖에 두는 백업 복구 키(서버가 죽었을 때).
// 사본을 맡아 두는 다른 노드와 Hub는 풀 수 없다.
//
//	머리말  "DOUVEBK1" ‖ n(1, 1~4) ‖ n × [키 id(8) ‖ 임시 공개키(32) ‖ 감싼 파일 키(32+16)]
//	        키 id = SHA-256(받는 쪽 공개키)[:8]
//	        감싸는 키 = HKDF-SHA256(X25519(임시 개인키, 받는 쪽 공개키), salt = 임시 공개키 ‖ 받는 쪽 공개키,
//	                               info = "douve-backup:v1:wrap"), nonce 0 (임시 키가 받는 쪽마다 새로 만들어짐)
//	        감싸기 AAD = 용도(context) ‖ 키 id
//	본문    64KB 조각마다 AES-256-GCM(본문 키, nonce = 조각 번호(11, 빅엔디언) ‖ 마지막이면 1 아니면 0)
//	        본문 키 = HKDF-SHA256(파일 키, info = "douve-backup:v1:payload")
//	        조각 AAD = SHA-256(용도 ‖ 머리말 전체) — 받는 키 목록·용도를 바꾸면 풀리지 않는다
//
// 마지막 조각 표시로 뒤를 잘라낸 것을, 조각 번호로 순서를 바꾼 것을 알아챈다 (age의 STREAM과 같은 방식).

const (
	streamMagic    = "DOUVEBK1"
	StreamChunk    = 64 << 10
	maxRecipients  = 4
	keyIDLen       = 8
	wrappedLen     = keyLen + 16
	stanzaLen      = keyIDLen + keyLen + wrappedLen
	streamWrapInfo = "douve-backup:v1:wrap"
	streamBodyInfo = "douve-backup:v1:payload"
	gcmTag         = 16
)

// KeyID는 받는 쪽 공개키의 짧은 지문이다.
func KeyID(pub *ecdh.PublicKey) []byte {
	h := sha256.Sum256(pub.Bytes())
	return h[:keyIDLen]
}

func chunkNonce(n uint64, last bool) []byte {
	nonce := make([]byte, nonceLen)
	binary.BigEndian.PutUint64(nonce[3:11], n) // 앞 3바이트는 0 (2^64 조각이면 충분)
	if last {
		nonce[11] = 1
	}
	return nonce
}

func headerAAD(context, header []byte) []byte {
	h := sha256.New()
	h.Write(context)
	h.Write([]byte{0})
	h.Write(header)
	return h.Sum(nil)
}

type streamWriter struct {
	w   io.Writer
	gcm interface {
		Seal(dst, nonce, pt, aad []byte) []byte
	}
	aad    []byte
	buf    []byte
	n      uint64
	closed bool
	err    error
}

// NewStreamWriter는 받는 키들로 암호화해 w에 쓰는 Writer다. Close를 불러야 마지막 조각이 써진다.
// context는 용도(예: 서버·앱)로, 풀 때 같은 값을 줘야 한다.
func NewStreamWriter(w io.Writer, to []*ecdh.PublicKey, context []byte) (io.WriteCloser, error) {
	if len(to) == 0 || len(to) > maxRecipients {
		return nil, errors.New("받는 키는 1~4개")
	}
	fileKey := make([]byte, keyLen)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	header := append([]byte(streamMagic), byte(len(to)))
	for _, pub := range to {
		eph, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		shared, err := eph.ECDH(pub)
		if err != nil {
			return nil, err
		}
		epk := eph.PublicKey().Bytes()
		kek, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, epk...), pub.Bytes()...), streamWrapInfo, keyLen)
		if err != nil {
			return nil, err
		}
		g, err := newGCM(kek)
		if err != nil {
			return nil, err
		}
		id := KeyID(pub)
		header = append(header, id...)
		header = append(header, epk...)
		header = g.Seal(header, make([]byte, nonceLen), fileKey, append(append([]byte{}, context...), id...))
	}
	bodyKey, err := hkdf.Key(sha256.New, fileKey, nil, streamBodyInfo, keyLen)
	if err != nil {
		return nil, err
	}
	g, err := newGCM(bodyKey)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return &streamWriter{w: w, gcm: g, aad: headerAAD(context, header), buf: make([]byte, 0, StreamChunk)}, nil
}

func (s *streamWriter) seal(last bool) error {
	ct := s.gcm.Seal(nil, chunkNonce(s.n, last), s.buf, s.aad)
	s.n++
	s.buf = s.buf[:0]
	_, err := s.w.Write(ct)
	return err
}

func (s *streamWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("이미 닫힌 스트림")
	}
	if s.err != nil {
		return 0, s.err
	}
	total := len(p)
	for len(p) > 0 {
		// 가득 찬 조각은 뒤에 더 쓸 것이 있을 때만 봉한다 (마지막 조각인지 Close에서 정한다)
		if len(s.buf) == StreamChunk {
			if s.err = s.seal(false); s.err != nil {
				return 0, s.err
			}
		}
		n := copy(s.buf[len(s.buf):cap(s.buf)], p)
		s.buf = s.buf[:len(s.buf)+n]
		p = p[n:]
	}
	return total, nil
}

func (s *streamWriter) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.err != nil {
		return s.err
	}
	return s.seal(true)
}

type streamReader struct {
	r   *bufio.Reader
	gcm interface {
		Open(dst, nonce, ct, aad []byte) ([]byte, error)
	}
	aad  []byte
	n    uint64
	out  []byte
	done bool
	err  error
}

var errStream = errors.New("백업 파일이 손상되었거나 다른 키·용도의 파일입니다")

// NewStreamReader는 key로 풀어 읽는 Reader다. 이 키가 받는 쪽에 없으면 오류.
// 끝까지 읽어야(io.EOF) 잘린 곳 없이 온전한 파일임이 확인된다.
func NewStreamReader(r io.Reader, key *ecdh.PrivateKey, context []byte) (io.Reader, error) {
	br := bufio.NewReaderSize(r, StreamChunk+gcmTag+1)
	head := make([]byte, len(streamMagic)+1)
	if _, err := io.ReadFull(br, head); err != nil || string(head[:len(streamMagic)]) != streamMagic {
		return nil, errors.New("Douve 백업 파일이 아닙니다")
	}
	n := int(head[len(streamMagic)])
	if n < 1 || n > maxRecipients {
		return nil, errStream
	}
	stanzas := make([]byte, n*stanzaLen)
	if _, err := io.ReadFull(br, stanzas); err != nil {
		return nil, errStream
	}
	header := append(head, stanzas...)
	myID := KeyID(key.PublicKey())
	var fileKey []byte
	for i := 0; i < n; i++ {
		st := stanzas[i*stanzaLen : (i+1)*stanzaLen]
		if !bytes.Equal(st[:keyIDLen], myID) {
			continue
		}
		epk := st[keyIDLen : keyIDLen+keyLen]
		pub, err := ecdh.X25519().NewPublicKey(epk)
		if err != nil {
			return nil, errStream
		}
		shared, err := key.ECDH(pub)
		if err != nil {
			return nil, errStream
		}
		kek, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, epk...), key.PublicKey().Bytes()...), streamWrapInfo, keyLen)
		if err != nil {
			return nil, err
		}
		g, err := newGCM(kek)
		if err != nil {
			return nil, err
		}
		if fileKey, err = g.Open(nil, make([]byte, nonceLen), st[keyIDLen+keyLen:], append(append([]byte{}, context...), myID...)); err != nil {
			return nil, errStream
		}
		break
	}
	if fileKey == nil {
		return nil, errors.New("이 키로는 풀 수 없는 백업입니다 (받는 키에 없음)")
	}
	bodyKey, err := hkdf.Key(sha256.New, fileKey, nil, streamBodyInfo, keyLen)
	if err != nil {
		return nil, err
	}
	g, err := newGCM(bodyKey)
	if err != nil {
		return nil, err
	}
	return &streamReader{r: br, gcm: g, aad: headerAAD(context, header)}, nil
}

func (s *streamReader) next() error {
	ct := make([]byte, StreamChunk+gcmTag)
	m, err := io.ReadFull(s.r, ct)
	switch {
	case err == io.EOF:
		return errStream // 마지막 조각 없이 끝남 (잘림)
	case err == io.ErrUnexpectedEOF:
		ct = ct[:m] // 짧은 조각은 마지막이어야 한다
	case err != nil:
		return err
	}
	last := len(ct) < StreamChunk+gcmTag
	if !last {
		if _, perr := s.r.Peek(1); perr == io.EOF {
			last = true
		} else if perr != nil {
			return perr
		}
	}
	if len(ct) < gcmTag {
		return errStream
	}
	pt, err := s.gcm.Open(nil, chunkNonce(s.n, last), ct, s.aad)
	if err != nil {
		return errStream
	}
	s.n++
	s.out = pt
	s.done = last
	if last && len(pt) == 0 && s.n > 1 {
		return errStream // 빈 마지막 조각은 파일 전체가 비었을 때만 (쓰는 쪽은 만들지 않는다)
	}
	return nil
}

func (s *streamReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.done {
			return 0, io.EOF
		}
		if s.err = s.next(); s.err != nil {
			return 0, s.err
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}
