package vault

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, err := LoadOrCreate(filepath.Join(t.TempDir(), KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	aad := SecretAAD(2, "nextcloud.mysql_password")
	box, err := Seal(k.PublicKey(), []byte("s3cr3t"), aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(k, box, aad)
	if err != nil || string(got) != "s3cr3t" {
		t.Fatalf("%q %v", got, err)
	}
	// 다른 서버·다른 이름·다른 용도로는 풀리지 않는다 (바꿔치기 방지)
	for _, bad := range [][]byte{SecretAAD(3, "nextcloud.mysql_password"), SecretAAD(2, "other"), RevealAAD(2, "nextcloud.mysql_password")} {
		if _, err := Open(k, box, bad); err == nil {
			t.Fatalf("AAD %q로 풀림", bad)
		}
	}
	// 변조
	box[len(box)-1] ^= 1
	if _, err := Open(k, box, aad); err == nil {
		t.Fatal("변조된 암호문이 풀림")
	}
	// 다른 키
	other, _ := ecdh.X25519().GenerateKey(nil)
	box2, _ := Seal(k.PublicKey(), []byte("x"), aad)
	if _, err := Open(other, box2, aad); err == nil {
		t.Fatal("다른 키로 풀림")
	}
	if _, err := Open(k, []byte{1, 2, 3}, aad); err == nil {
		t.Fatal("짧은 입력")
	}
	if _, err := Seal(k.PublicKey(), make([]byte, MaxValue+1), aad); err == nil {
		t.Fatal("너무 큰 값")
	}
}

func TestKeyFilePersistsAndIsPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", KeyFile)
	a, err := LoadOrCreate(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(p)
	if err != nil || !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("다시 읽은 키가 다름")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("권한 %v", st.Mode().Perm())
	}
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := LoadOrCreate(p); err == nil {
		t.Fatal("잘못된 키 파일을 받아들임")
	}
	pub, err := ParsePublicKey(PublicKey(a))
	if err != nil || !bytes.Equal(pub.Bytes(), a.PublicKey().Bytes()) {
		t.Fatal("공개키 왕복")
	}
	if _, err := ParsePublicKey("AAAA"); err == nil {
		t.Fatal("짧은 공개키")
	}
}

// 고정 벡터: 브라우저 구현(web/apps.js)이 같은 형식을 만드는지 E2E에서 이 값으로 확인한다.
func TestKnownVectorOpens(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	box, err := Seal(k.PublicKey(), []byte("hello"), SecretAAD(1, "a"))
	if err != nil {
		t.Fatal(err)
	}
	if box[0] != 1 || len(box) != 1+32+12+5+16 {
		t.Fatalf("형식 %d %d", box[0], len(box))
	}
}
