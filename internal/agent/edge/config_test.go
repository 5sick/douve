package edge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigProcess(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "edge.json")
	c, err := LoadConfig(p) // 파일 없음 → 기본값
	if err != nil || c.Process != "" || c.HTTPAddr != ":80" || c.HTTPSAddr != ":443" {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte(`{"process":"agent"}`), 0o600)
	if c, err := LoadConfig(p); err != nil || c.Process != "agent" {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte(`{"process":"inline"}`), 0o600)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("모르는 process 값을 받아들임")
	}
	a := &Config{HTTPAddr: ":80", HTTPSAddr: ":443", Process: "edge"}
	b := &Config{HTTPAddr: ":80", HTTPSAddr: ":443", FallbackPEM: []CertPEM{{Cert: []byte("x")}}}
	if !SameListen(a, b) {
		t.Fatal("포트가 같은데 다르다고 봄")
	}
	b.HTTPSAddr = ":8443"
	if SameListen(a, b) {
		t.Fatal("포트가 다른데 같다고 봄")
	}
}
