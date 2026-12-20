package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseSSHArgs(t *testing.T) {
	cases := []struct {
		args  []string
		env   string
		keep  time.Duration
		close bool
		rest  string
		bad   bool
	}{
		{args: []string{"node2"}, rest: "node2"},
		{args: []string{"root@node2", "-p", "22", "ls"}, rest: "root@node2 -p 22 ls"}, // 서버 뒤의 -p는 ssh 몫
		{args: []string{"--keep", "10m", "node2", "uptime"}, keep: 10 * time.Minute, rest: "node2 uptime"},
		{args: []string{"--keep=30s", "node2"}, keep: 30 * time.Second, rest: "node2"},
		{args: []string{"node2"}, env: "5m", keep: 5 * time.Minute, rest: "node2"},
		{args: []string{"--keep", "0", "node2"}, env: "5m", keep: 0, rest: "node2"}, // 환경 변수 기본값을 끔
		{args: []string{"--close", "node2"}, close: true, rest: "node2"},
		{args: []string{"--keep", "2h", "node2"}, bad: true}, // 상한 1시간
		{args: []string{"--keep", "abc", "node2"}, bad: true},
		{args: []string{"--keep", "-1m", "node2"}, bad: true},
		{args: []string{"--keep"}, bad: true},
		{args: []string{"-p", "22", "node2"}, bad: true}, // ssh 옵션을 서버 앞에 쓰면 거절 (예전과 같음)
		{args: []string{"--close", "node2", "ls"}, bad: true},
		{args: []string{}, bad: true},
		{args: []string{"node2"}, env: "forever", bad: true},
	}
	for _, c := range cases {
		o, err := parseSSHArgs(c.args, c.env)
		if c.bad {
			if err == nil {
				t.Errorf("%q env=%q: 거절해야 함, %+v", c.args, c.env, o)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q env=%q: %v", c.args, c.env, err)
			continue
		}
		if o.keep != c.keep || o.close != c.close || strings.Join(o.rest, " ") != c.rest {
			t.Errorf("%q env=%q: keep=%v close=%v rest=%q", c.args, c.env, o.keep, o.close, o.rest)
		}
	}
}

func TestControlPath(t *testing.T) {
	a := controlPath("/c/mux", "https://d.example", "root", "node2")
	if a != controlPath("/c/mux", "https://d.example", "root", "node2") {
		t.Fatal("같은 대상은 같은 소켓이어야 함")
	}
	for _, other := range []string{
		controlPath("/c/mux", "https://d.example", "admin", "node2"),
		controlPath("/c/mux", "https://d.example", "root", "node3"),
		controlPath("/c/mux", "https://e.example", "root", "node2"),
		controlPath("/c/mux", "https://d.example", "root\x00node", "2"), // 구분자를 넣어도 섞이지 않음
	} {
		if other == a {
			t.Fatalf("다른 Douve·계정·서버가 같은 소켓을 씀: %s", a)
		}
	}
	if filepath.Dir(a) != "/c/mux" || len(filepath.Base(a)) != 16 {
		t.Fatalf("경로: %s", a)
	}
	if p := controlPath("/c/100%", "h", "a", "s"); !strings.HasPrefix(p, "/c/100%%/") {
		t.Fatalf("ssh 토큰 %%는 %%%%로: %s", p)
	}
}

func TestMuxArgs(t *testing.T) {
	m := strings.Join(muxMasterArgs("/c/mux/x", 10*time.Minute), " ")
	for _, want := range []string{"ControlMaster=auto", "ControlPath=/c/mux/x", "ControlPersist=600"} {
		if !strings.Contains(m, want) {
			t.Errorf("master 인자에 %s 없음: %s", want, m)
		}
	}
	c := strings.Join(muxClientArgs("/c/mux/x", "root", "node2"), " ")
	// 둔 연결이 그사이 끊기면 ssh가 새로 접속하려 한다: 22번 포트나 내 키로 나가지 않아야 한다
	for _, want := range []string{"ControlMaster=no", "ControlPath=/c/mux/x", "ProxyCommand=false", "IdentityAgent=none", "PasswordAuthentication=no", "-l root node2"} {
		if !strings.Contains(c, want) {
			t.Errorf("client 인자에 %s 없음: %s", want, c)
		}
	}
}

// fakeSSH는 PATH 맨 앞에 받은 인자를 적고 code로 끝나는 가짜 ssh를 둔다.
func fakeSSH(t *testing.T, code string) (logPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("셸 스크립트")
	}
	bin := t.TempDir()
	logPath = filepath.Join(bin, "log")
	script := "#!/bin/sh\necho \"$*\" >> '" + logPath + "'\nexit " + code + "\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func TestMuxAliveAndCloseKept(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("DOUVE_CONFIG_DIR", cfg)
	dir, err := muxDir()
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("제어 소켓 폴더 권한 %v, 0700이어야 함", st.Mode().Perm())
	}
	ctl := controlPath(dir, "https://d.example", "root", "node2")

	log := fakeSSH(t, "0")
	if !muxAlive(ctl) {
		t.Fatal("ssh -O check가 0이면 살아 있음")
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "-o ControlPath="+ctl+" -O check") {
		t.Fatalf("check 인자: %s", b)
	}
	fakeSSH(t, "255")
	if muxAlive(ctl) {
		t.Fatal("ssh -O check가 실패하면 죽은 것")
	}

	// logout은 둔 연결마다 -O exit
	if err := os.WriteFile(ctl, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log = fakeSSH(t, "0")
	closeKept()
	b, _ = os.ReadFile(log)
	if !strings.Contains(string(b), "-o ControlPath="+ctl+" -O exit") {
		t.Fatalf("exit 인자: %s", b)
	}
}

func TestMuxDirTightensExisting(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("DOUVE_CONFIG_DIR", cfg)
	if err := os.MkdirAll(filepath.Join(cfg, "mux"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := muxDir()
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("이미 있던 폴더도 0700으로: %v", st.Mode().Perm())
	}
}
