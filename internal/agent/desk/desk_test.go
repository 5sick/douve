package desk

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/termauth"
)

type fakeChecker struct {
	node   int64
	action string
}

func (f *fakeChecker) CheckAccountAction(nodeID int64, account, action string, a *termauth.OpenAuth) (string, bool, error) {
	f.node, f.action = nodeID, action
	if a == nil {
		return "", false, errors.New("서명 없음")
	}
	return "me@example.com", false, nil
}

func TestAuthorizeSignsAccount(t *testing.T) {
	c := &fakeChecker{}
	who, _, err := Authorize(c, 7, "alice", &termauth.OpenAuth{})
	if err != nil || who != "me@example.com" || c.node != 7 || c.action != "desktop:alice" {
		t.Fatalf("who=%q err=%v node=%d action=%q", who, err, c.node, c.action)
	}
	if _, _, err := Authorize(c, 7, "alice", nil); err == nil {
		t.Fatal("서명 없이 통과")
	}
	for _, bad := range []string{"", "root;id", "a b", "../x", "A", "x\ny", strings.Repeat("a", 33), "-a"} {
		c.action = ""
		if _, _, err := Authorize(c, 7, bad, &termauth.OpenAuth{}); err == nil || c.action != "" {
			t.Errorf("잘못된 계정 %q 통과", bad)
		}
	}
}

type calls struct{ list [][]string }

func testManager(t *testing.T, onRun func(m *Manager, name string, args []string) ([]byte, error)) (*Manager, *calls) {
	t.Helper()
	c := &calls{}
	m := New()
	// 유닉스 소켓 경로 길이 제한(약 108바이트) 때문에 t.TempDir() 대신 짧은 경로를 쓴다
	dir, err := os.MkdirTemp("/tmp", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	m.RunDir = dir
	m.Self = "" // root Agent 경로(systemd-run)를 시험한다
	m.Poll = time.Millisecond
	m.LookPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	m.Run = func(name string, args ...string) ([]byte, error) {
		c.list = append(c.list, append([]string{name}, args...))
		if onRun != nil {
			return onRun(m, name, args)
		}
		return nil, nil
	}
	return m, c
}

func listen(t *testing.T, m *Manager, account string) net.Listener {
	t.Helper()
	if err := os.MkdirAll(m.dir(account), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", m.Socket(account))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestEnsureStartsUnitAsAccountWithoutTCP(t *testing.T) {
	m, c := testManager(t, func(m *Manager, name string, args []string) ([]byte, error) {
		if name == "systemd-run" {
			listen(t, m, "alice") // 세션 스크립트가 소켓을 만든 것처럼
		}
		return nil, nil
	})
	if err := m.Ensure("alice", "1280x800"); err != nil {
		t.Fatal(err)
	}
	var run []string
	for _, call := range c.list {
		if call[0] == "systemd-run" {
			run = call
		}
	}
	joined := strings.Join(run, "\x00")
	for _, want := range []string{"--unit=douve-desk-alice", "--uid=alice", "RuntimeDirectory=douve-desk-alice",
		"RuntimeDirectoryMode=0700", "--setenv=DOUVE_DESK_GEOMETRY=1280x800", "/bin/sh\x00-c\x00"} {
		if !strings.Contains(joined, want) {
			t.Errorf("systemd-run 인자에 %q 없음: %q", want, run)
		}
	}
	script := run[len(run)-1]
	for _, want := range []string{"-rfbport -1", "-rfbunixmode 0600", "-SecurityTypes None", "-nolisten tcp", `-auth "$XAUTHORITY"`} {
		if !strings.Contains(script, want) {
			t.Errorf("세션 스크립트에 %q 없음", want)
		}
	}
	// 이미 떠 있으면 다시 만들지 않는다
	n := len(c.list)
	if err := m.Ensure("alice", ""); err != nil || len(c.list) != n {
		t.Fatalf("떠 있는 세션을 다시 만듦: err=%v calls=%d→%d", err, n, len(c.list))
	}
	if s := m.Sessions(); len(s) != 1 || s[0].Account != "alice" {
		t.Fatalf("세션 목록: %+v", s)
	}
	conn, err := m.Dial("alice")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestEnsureRejectsBadInput(t *testing.T) {
	m, c := testManager(t, nil)
	for _, acc := range []string{"", "a;b", "../etc", "Root"} {
		if err := m.Ensure(acc, ""); err == nil {
			t.Errorf("계정 %q 통과", acc)
		}
	}
	for _, g := range []string{"1x1", "1600x900;id", "99999x100", "x", "1600 x900"} {
		if err := m.Ensure("alice", g); err == nil {
			t.Errorf("화면 크기 %q 통과", g)
		}
	}
	if len(c.list) != 0 {
		t.Fatalf("잘못된 입력으로 명령을 실행함: %q", c.list)
	}
	if _, err := m.Dial("../x"); err == nil {
		t.Error("잘못된 계정으로 Dial")
	}
	if err := m.Stop("a b"); err == nil {
		t.Error("잘못된 계정으로 Stop")
	}
}

func TestEnsureReportsWhy(t *testing.T) {
	m, _ := testManager(t, nil)
	m.LookPath = func(string) (string, error) { return "", errors.New("없음") }
	if err := m.Ensure("alice", ""); err == nil || !strings.Contains(err.Error(), "tigervnc") {
		t.Fatalf("Xvnc 없음 안내: %v", err)
	}
	m, _ = testManager(t, func(m *Manager, name string, args []string) ([]byte, error) {
		if name == "systemd-run" {
			_ = os.MkdirAll(m.dir("alice"), 0o700)
			_ = os.WriteFile(filepath.Join(m.dir("alice"), "error"), []byte("xvnc-exit\n"), 0o600)
		}
		return nil, nil
	})
	if err := m.Ensure("alice", ""); err == nil || !strings.Contains(err.Error(), "시작하자마자") {
		t.Fatalf("스크립트 실패 이유: %v", err)
	}
	m, _ = testManager(t, func(m *Manager, name string, args []string) ([]byte, error) {
		if name == "systemd-run" {
			return []byte("Failed to start transient service unit: no such user"), errors.New("exit 1")
		}
		return nil, nil
	})
	if err := m.Ensure("ghost", ""); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Fatalf("systemd-run 실패: %v", err)
	}
}

func TestStatusAndStop(t *testing.T) {
	m, c := testManager(t, nil)
	m.LookPath = func(n string) (string, error) {
		if n == "Xvnc" || n == "startxfce4" {
			return "/usr/bin/" + n, nil
		}
		return "", errors.New("없음")
	}
	listen(t, m, "bob")
	_ = os.MkdirAll(filepath.Join(m.RunDir, "douve-desk-dead"), 0o700) // 소켓 없는 폴더는 세션이 아니다
	st := m.Status()
	if !st.Xvnc || st.Xauth || st.Desktop != "startxfce4" || len(st.Sessions) != 1 || st.Sessions[0].Account != "bob" {
		t.Fatalf("상태: %+v", st)
	}
	if err := m.Stop("bob"); err != nil {
		t.Fatal(err)
	}
	last := c.list[len(c.list)-1]
	if strings.Join(last, " ") != "systemctl stop --no-block douve-desk-bob.service" {
		t.Fatalf("끝내기 명령: %q", last)
	}
}

func TestGrantsOneUseAndExpiry(t *testing.T) {
	g := NewGrants()
	now := time.Unix(1000, 0)
	g.Now = func() time.Time { return now }
	g.Put("s1", "alice")
	g.Put("s2", "bob")
	if a, ok := g.Take("s1"); !ok || a != "alice" {
		t.Fatalf("확인해 둔 접속: %q %v", a, ok)
	}
	if _, ok := g.Take("s1"); ok {
		t.Fatal("같은 접속을 두 번 이음")
	}
	if _, ok := g.Take("nope"); ok {
		t.Fatal("확인하지 않은 접속을 이음")
	}
	now = now.Add(GrantTTL + time.Second)
	if _, ok := g.Take("s2"); ok {
		t.Fatal("만료된 접속을 이음")
	}
	g.Put("", "x")
	if _, ok := g.Take(""); ok {
		t.Fatal("빈 sid")
	}
}

func TestPipe(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	go Pipe(a2, b1)
	go func() { _, _ = a1.Write([]byte("hello")) }()
	buf := make([]byte, 5)
	if _, err := b2.Read(buf); err != nil || string(buf) != "hello" {
		t.Fatalf("a→b: %q %v", buf, err)
	}
	go func() { _, _ = b2.Write([]byte("world")) }()
	if _, err := a1.Read(buf); err != nil || string(buf) != "world" {
		t.Fatalf("b→a: %q %v", buf, err)
	}
	a1.Close()
	_ = b2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := b2.Read(buf); err == nil {
		t.Fatal("한쪽이 끝나면 다른 쪽도 닫혀야 한다")
	}
}

// root가 아닌 Agent(개발·시험): systemd 없이 자기 계정의 화면만 띄운다.
func TestSelfModeOnlyOwnAccount(t *testing.T) {
	m, c := testManager(t, nil)
	m.Self = "me"
	started := ""
	m.Start = func(dir, geometry string) error {
		started = dir + " " + geometry
		listen(t, m, "me")
		return nil
	}
	if err := m.Ensure("other", ""); err == nil {
		t.Fatal("남의 계정 화면을 띄움")
	}
	if err := m.Ensure("me", "1024x768"); err != nil {
		t.Fatal(err)
	}
	if started != m.dir("me")+" 1024x768" || len(c.list) != 0 {
		t.Fatalf("started=%q systemd 호출=%q", started, c.list)
	}
	if err := m.Stop("other"); err == nil {
		t.Fatal("남의 세션 끝내기")
	}
}
