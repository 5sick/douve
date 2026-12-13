package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/config"
)

// C++ Hub의 init·옵션 시험을 옮긴 것

func TestInferCookieDomain(t *testing.T) {
	for in, want := range map[string]string{"https://douve.example.com": "example.com",
		"https://douve.example.com:8443/x": "example.com", "https://example.com": "example.com",
		"http://localhost:8700": "localhost"} {
		if got := inferCookieDomain(in); got != want {
			t.Errorf("%s → %s", in, got)
		}
	}
}

func quiet(t *testing.T) {
	t.Setenv("DOUVE_LANG", "ko")
	null, _ := os.Open(os.DevNull)
	so, se := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = null, null
	t.Cleanup(func() { os.Stdout, os.Stderr = so, se; null.Close() })
}

func TestInitWritesValidPrivateConfig(t *testing.T) {
	quiet(t)
	p := filepath.Join(t.TempDir(), "hub.json")
	if rc := runInit([]string{"--public-url", "https://douve.example.com", "--email", "A@B.com", "--listen",
		"10.200.0.2:8700", "--trusted-proxy", "10.200.0.1", "--output", p}); rc != 0 {
		t.Fatal(rc)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	c, err := config.Load(p)
	if err != nil || c.CookieDomain != "example.com" || c.ListenAddress != "10.200.0.2" || c.ListenPort != 8700 ||
		c.AllowedEmails[0] != "a@b.com" || len(c.TrustedProxies) != 3 || c.DatabasePath != "/var/lib/douve/hub.db" {
		t.Fatal(c, err)
	}
	if runInit([]string{"--public-url", "https://douve.x.com", "--email", "a@b.c", "--output", p}) == 0 {
		t.Fatal("--force 없이 덮어씀")
	}
	if runInit([]string{"--public-url", "https://douve.x.com", "--email", "a@b.c", "--output", p, "--force"}) != 0 {
		t.Fatal("--force")
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), "douve.x.com") {
		t.Fatal(string(b))
	}
}

func TestInitRejectsBadInput(t *testing.T) {
	quiet(t)
	p := filepath.Join(t.TempDir(), "x.json")
	for _, args := range [][]string{
		{"--email", "a@b.c", "--output", p},                                       // 공개 주소 없음
		{"--public-url", "http://douve.x.com", "--email", "a@b.c", "--output", p}, // https 아님
		{"--public-url", "https://douve.x.com", "--output", p},                    // 이메일 없음
	} {
		if runInit(args) == 0 {
			t.Error("accepted", args)
		}
	}
}

func TestParseListen(t *testing.T) {
	if h, p, ok := parseListen("10.200.0.2:8700"); !ok || h != "10.200.0.2" || p != 8700 {
		t.Fatal(h, p)
	}
	if h, p, ok := parseListen("[::1]:9000"); !ok || h != "::1" || p != 9000 {
		t.Fatal(h, p)
	}
	for _, bad := range []string{"10.0.0.1", "10.0.0.1:0", "10.0.0.1:70000", "10.0.0.1:80x", ":80"} {
		if _, _, ok := parseListen(bad); ok {
			t.Error(bad)
		}
	}
	quiet(t)
	for _, args := range [][]string{{"--listen"}, {"--config"}, {"--bogus"}, {"--listen", "x"}} {
		if runServer(args) != 2 {
			t.Error(args)
		}
	}
	if runServer([]string{"--version"}) != 0 {
		t.Fatal("version")
	}
}

func TestInstallServiceAndConfigure(t *testing.T) {
	quiet(t)
	dir := t.TempDir()
	unit := filepath.Join(dir, "douve-hub.service")
	if runInstallService([]string{"--output", unit}) != 0 {
		t.Fatal()
	}
	if b, _ := os.ReadFile(unit); !strings.Contains(string(b), "DynamicUser=yes") || !strings.Contains(string(b), "LoadCredential=hub.json:/etc/douve/hub.json") ||
		!strings.Contains(string(b), "ExecStart=/usr/local/bin/douve-hub --config") {
		t.Fatal(string(b))
	}
	if runInstallService([]string{"--output", unit, "--bin", "/usr/bin/douve-hub"}) != 0 {
		t.Fatal("--bin")
	}
	if b, _ := os.ReadFile(unit); !strings.Contains(string(b), "ExecStart=/usr/bin/douve-hub --config") {
		t.Fatal(string(b))
	}
	if runInstallService([]string{"--bin"}) != 2 || runInstallService([]string{"--bogus", "x"}) != 2 {
		t.Fatal("잘못된 인자")
	}
	cfg := filepath.Join(dir, "hub.json")
	os.WriteFile(cfg, []byte(`{"public_url":"http://localhost:1","cookie_domain":"localhost","database_path":"`+filepath.Join(dir, "hub.db")+`"}`), 0o600)
	if runConfigure([]string{"--config", cfg, "--features", `{"terminal":false}`, "--expose", "off"}) != 0 {
		t.Fatal("configure")
	}
	if runConfigure([]string{"--config", cfg, "--expose", "maybe"}) != 2 || runConfigure([]string{"--config", cfg, "--features", "[1]"}) != 2 {
		t.Fatal("잘못된 값")
	}
	if runNodeSet([]string{"--config", cfg, "--name", "ghost", "--edge", "on"}) != 1 {
		t.Fatal("없는 노드")
	}
	if runServiceAdd([]string{"--config", cfg, "--name", "kuma", "--host", "kuma.example.com", "--upstream", "10.0.0.3:3001"}) != 0 {
		t.Fatal("service-add")
	}
	if runServiceAdd([]string{"--config", cfg, "--name", "kuma2", "--host", "kuma.example.com", "--upstream", "10.0.0.3:3001"}) != 1 {
		t.Fatal("중복 도메인")
	}
}
