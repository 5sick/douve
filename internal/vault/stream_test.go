package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"testing"
)

func newKey(t testing.TB) *ecdh.PrivateKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seal(t testing.TB, data []byte, ctx string, to ...*ecdh.PrivateKey) []byte {
	var pubs []*ecdh.PublicKey
	for _, k := range to {
		pubs = append(pubs, k.PublicKey())
	}
	var buf bytes.Buffer
	w, err := NewStreamWriter(&buf, pubs, []byte(ctx))
	if err != nil {
		t.Fatal(err)
	}
	// 여러 크기로 나눠 쓴다
	for p := data; len(p) > 0; {
		n := min(len(p), 1+len(p)%7919)
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func open(box []byte, k *ecdh.PrivateKey, ctx string) ([]byte, error) {
	r, err := NewStreamReader(bytes.NewReader(box), k, []byte(ctx))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestStreamRoundtrip(t *testing.T) {
	node, recovery := newKey(t), newKey(t)
	for _, size := range []int{0, 1, StreamChunk - 1, StreamChunk, StreamChunk + 1, 3 * StreamChunk, 3*StreamChunk + 12345} {
		data := make([]byte, size)
		rand.Read(data)
		box := seal(t, data, "node:2/app:salpim", node, recovery)
		for _, k := range []*ecdh.PrivateKey{node, recovery} {
			got, err := open(box, k, "node:2/app:salpim")
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("크기 %d: %v", size, err)
			}
		}
		// 조각 수: 크기가 64KB의 배수여도 빈 마지막 조각을 만들지 않는다
		chunks := max(1, (size+StreamChunk-1)/StreamChunk)
		if want := 9 + 2*stanzaLen + size + chunks*gcmTag; len(box) != want {
			t.Fatalf("크기 %d: 길이 %d, 기대 %d", size, len(box), want)
		}
	}
}

func TestStreamRejects(t *testing.T) {
	node, recovery, stranger := newKey(t), newKey(t), newKey(t)
	data := make([]byte, 2*StreamChunk+100)
	rand.Read(data)
	box := seal(t, data, "ctx", node, recovery)
	hdr := 9 + 2*stanzaLen
	full := StreamChunk + gcmTag

	if _, err := open(box, stranger, "ctx"); err == nil {
		t.Error("받는 키에 없는 키로 풀림")
	}
	if _, err := open(box, node, "other"); err == nil {
		t.Error("다른 용도로 풀림")
	}
	cases := map[string][]byte{
		"마지막 조각 잘라냄":   box[:hdr+2*full],
		"조각 중간에서 잘림":   box[:len(box)-10],
		"머리말만":         box[:hdr],
		"뒤에 덧붙임":       append(append([]byte{}, box...), box[hdr:hdr+full]...),
		"조각 순서 바꿈":     append(append(append(append([]byte{}, box[:hdr]...), box[hdr+full:hdr+2*full]...), box[hdr:hdr+full]...), box[hdr+2*full:]...),
		"받는 키 목록 바꿔치기": append(append(append(append([]byte{}, box[:9]...), box[9+stanzaLen:hdr]...), box[9:9+stanzaLen]...), box[hdr:]...),
	}
	flip := append([]byte{}, box...)
	flip[hdr+full+5] ^= 1
	cases["내용 1비트 바꿈"] = flip
	for name, b := range cases {
		if _, err := open(b, node, "ctx"); err == nil {
			t.Errorf("%s: 오류 없이 풀림", name)
		}
	}
	// 다른 파일의 머리말에 이 파일 본문 붙이기
	other := seal(t, data, "ctx", node, recovery)
	if _, err := open(append(append([]byte{}, other[:hdr]...), box[hdr:]...), node, "ctx"); err == nil {
		t.Error("다른 파일 머리말로 풀림")
	}
	if _, err := NewStreamWriter(io.Discard, nil, nil); err == nil {
		t.Error("받는 키 없이 만듦")
	}
}

func FuzzStreamReader(f *testing.F) {
	k := newKey(f)
	f.Add(seal(f, []byte("hello"), "c", k))
	f.Add([]byte("DOUVEBK1\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := NewStreamReader(bytes.NewReader(b), k, []byte("c"))
		if err != nil {
			return
		}
		_, _ = io.ReadAll(r)
	})
}
