package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/sign"
)

func testRelease(t *testing.T, sk sign.SecretKey, ver string) map[string]string {
	files := map[string]string{"douve-hub-linux-amd64": "hub", "douve-agent-linux-arm64": "agent", "VERSION": ver + "\n"}
	var sums strings.Builder
	for _, n := range []string{"douve-hub-linux-amd64", "douve-agent-linux-arm64"} {
		h := sha256.Sum256([]byte(files[n]))
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + n + "\n")
	}
	files["SHA256SUMS"] = sums.String()
	sig, err := sign.Sign(sk, []byte(sums.String()), sign.TrustedComment(ver, "SHA256SUMS", time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	files["SHA256SUMS.minisig"] = sig
	return files
}

func TestOpenAndGetOverHTTP(t *testing.T) {
	sk, pk, _ := sign.Generate()
	files := testRelease(t, sk, "v1.2.3")
	files["douve-agent-linux-arm64"] = "바꿔치기"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/rel/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	defer srv.Close()
	dir := t.TempDir()
	o := Options{URL: srv.URL + "/rel/", Keys: []sign.PublicKey{pk}, Dir: dir}
	r, err := Open(context.Background(), o)
	if err != nil || r.Version != "v1.2.3" || !r.Has("douve-hub-linux-amd64") || r.Has("VERSION") {
		t.Fatal(r, err)
	}
	if p, err := r.Get(context.Background(), "douve-hub-linux-amd64"); err != nil || p != filepath.Join(dir, "douve-hub-linux-amd64") {
		t.Fatal(p, err)
	}
	if _, err := r.Get(context.Background(), "VERSION"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(context.Background(), "douve-agent-linux-arm64"); err == nil || !strings.Contains(err.Error(), "체크섬") {
		t.Fatal("바꾼 파일을 받아들임", err)
	}
	if _, err := r.Get(context.Background(), "douve-linux-amd64"); err == nil {
		t.Fatal("목록에 없는 파일을 받아들임")
	}
	if _, err := r.Get(context.Background(), "../SHA256SUMS"); err == nil {
		t.Fatal("경로가 든 이름")
	}
	// 공식 키만 믿으면 시험 키 서명은 거부
	if _, err := Open(context.Background(), Options{URL: srv.URL + "/rel", Dir: t.TempDir()}); err == nil {
		t.Fatal("공식 키가 아닌 서명을 받아들임")
	}
}

func TestOpenFromFolderRejectsTamperedSums(t *testing.T) {
	sk, pk, _ := sign.Generate()
	from := t.TempDir()
	for n, b := range testRelease(t, sk, "v1.2.3") {
		os.WriteFile(filepath.Join(from, n), []byte(b), 0o644)
	}
	os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(strings.Repeat("0", 64)+"  douve-hub-linux-amd64\n"), 0o644)
	if _, err := Open(context.Background(), Options{From: from, Keys: []sign.PublicKey{pk}, Dir: t.TempDir()}); err == nil {
		t.Fatal("서명과 다른 체크섬 목록을 받아들임")
	}
}

func TestReadKeys(t *testing.T) {
	_, pk, _ := sign.Generate()
	_, pk2, _ := sign.Generate()
	p := filepath.Join(t.TempDir(), "keys")
	os.WriteFile(p, []byte("untrusted comment: minisign public key\n"+pk.String()+"\n# 메모\n\n"+pk2.String()+"\n"), 0o600)
	ks, err := ReadKeys(p)
	if err != nil || len(ks) != 2 || ks[1].IDHex() != pk2.IDHex() {
		t.Fatal(ks, err)
	}
	os.WriteFile(p, []byte("# 없음\n"), 0o600)
	if _, err := ReadKeys(p); err == nil {
		t.Fatal("빈 파일")
	}
	os.WriteFile(p, []byte("쓰레기\n"), 0o600)
	if _, err := ReadKeys(p); err == nil {
		t.Fatal("잘못된 키")
	}
}
