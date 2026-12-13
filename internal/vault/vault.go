// Package vault는 비밀값 보관함의 암호화를 맡는다.
//
// 비밀값은 이 서버 Agent의 보관함 키(X25519)로 암호화되어 Hub에 저장된다. Hub는 암호문만
// 가지므로 Hub DB·백업에는 평문이 없고, 장악된 Hub도 이미 저장된 값을 풀 수 없다.
// 값을 푸는 것은 사람의 패스키 서명을 확인한 Agent뿐이다 (배포·보기).
//
// 형식 (v1): 0x01 ‖ 보내는 쪽 임시 공개키(32) ‖ nonce(12) ‖ AES-256-GCM 암호문
//
//	키 = HKDF-SHA256(ikm = X25519(임시 개인키, 받는 쪽 공개키),
//	                 salt = 임시 공개키 ‖ 받는 쪽 공개키, info = "douve-vault:v1")
//	AAD = 용도·서버·이름 (SecretAAD, RevealAAD) — 다른 서버·다른 이름의 암호문으로 바꿔치기 못 하게
//
// 브라우저(web/apps.js)는 WebCrypto의 X25519·HKDF·AES-GCM으로 같은 형식을 만든다.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

const (
	version  = 1
	keyLen   = 32
	nonceLen = 12
	info     = "douve-vault:v1"
	// KeyFile은 Agent 상태 디렉터리(/var/lib/douve-agent) 안의 보관함 개인키 파일 이름이다.
	KeyFile = "vault.key"
	// MaxValue는 비밀값 하나의 최대 크기다 (인증서·키 파일 정도까지).
	MaxValue = 16 << 10
)

var b64 = base64.RawURLEncoding

// LoadOrCreate는 보관함 개인키를 읽고, 없으면 만든다 (권한 600).
func LoadOrCreate(path string) (*ecdh.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		return Load(path, b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, k.Bytes(), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return k, nil
}

// Load는 파일 내용으로 개인키를 만든다 (path는 오류 메시지용).
func Load(path string, b []byte) (*ecdh.PrivateKey, error) {
	if len(b) != keyLen {
		return nil, fmt.Errorf("보관함 키 파일 형식 오류: %s", path)
	}
	return ecdh.X25519().NewPrivateKey(b)
}

// PublicKey는 공개키를 base64url(패딩 없음)로 돌려준다 (Hub·브라우저에 알리는 형식).
func PublicKey(k *ecdh.PrivateKey) string {
	return b64.EncodeToString(k.PublicKey().Bytes())
}

// ParsePublicKey는 PublicKey 형식을 읽는다.
func ParsePublicKey(s string) (*ecdh.PublicKey, error) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != keyLen {
		return nil, errors.New("공개키 형식 오류")
	}
	return ecdh.X25519().NewPublicKey(b)
}

// SecretAAD는 보관함에 저장되는 비밀값의 AAD다.
func SecretAAD(nodeID int64, name string) []byte {
	return []byte("douve-secret:v1\n" + strconv.FormatInt(nodeID, 10) + "\n" + name)
}

// RevealAAD는 "값 보기"로 브라우저에 돌려주는 암호문의 AAD다.
func RevealAAD(nodeID int64, name string) []byte {
	return []byte("douve-reveal:v1\n" + strconv.FormatInt(nodeID, 10) + "\n" + name)
}

func derive(shared, epk, rpub []byte) ([]byte, error) {
	salt := append(append([]byte{}, epk...), rpub...)
	return hkdf.Key(sha256.New, shared, salt, info, keyLen)
}

// Seal은 plaintext를 받는 쪽 공개키로 암호화한다.
func Seal(to *ecdh.PublicKey, plaintext, aad []byte) ([]byte, error) {
	if len(plaintext) > MaxValue {
		return nil, fmt.Errorf("값이 너무 큽니다 (최대 %dKB)", MaxValue>>10)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(to)
	if err != nil {
		return nil, err
	}
	epk := eph.PublicKey().Bytes()
	key, err := derive(shared, epk, to.Bytes())
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+keyLen+nonceLen+len(plaintext)+gcm.Overhead())
	out = append(out, version)
	out = append(out, epk...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Open은 Seal의 반대다. 키·AAD가 다르거나 내용이 바뀌었으면 오류.
func Open(k *ecdh.PrivateKey, box, aad []byte) ([]byte, error) {
	if len(box) < 1+keyLen+nonceLen+16 || box[0] != version {
		return nil, errors.New("암호문 형식 오류")
	}
	epk := box[1 : 1+keyLen]
	nonce := box[1+keyLen : 1+keyLen+nonceLen]
	pub, err := ecdh.X25519().NewPublicKey(epk)
	if err != nil {
		return nil, err
	}
	shared, err := k.ECDH(pub)
	if err != nil {
		return nil, err
	}
	key, err := derive(shared, epk, k.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, box[1+keyLen+nonceLen:], aad)
	if err != nil {
		return nil, errors.New("복호화 실패 (다른 서버의 값이거나 바뀐 값)")
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Encode·Decode는 메시지에 싣는 암호문 형식(base64url)이다.
func Encode(box []byte) string { return b64.EncodeToString(box) }

func Decode(s string) ([]byte, error) {
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, errors.New("암호문 형식 오류")
	}
	return b, nil
}
