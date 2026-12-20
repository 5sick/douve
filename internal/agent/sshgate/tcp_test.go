package sshgate

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseCgroup(t *testing.T) {
	got, err := parseCgroup("0::/system.slice/douve-agent.service\n")
	if err != nil || got != "system.slice/douve-agent.service" {
		t.Fatalf("%q %v", got, err)
	}
	// cgroup v1이 섞인 줄은 건너뛴다
	if got, err := parseCgroup("12:pids:/system.slice\n0::/user.slice/user-1000.slice/session-3.scope\n"); err != nil || got != "user.slice/user-1000.slice/session-3.scope" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{
		"0::/\n",                           // 최상위: 모든 프로세스가 맞는다
		"1:name=systemd:/\n",               // v2 줄 없음
		"0::/system.slice/a\"b.service\n",  // nft 문자열을 깨는 따옴표
		"0::/system.slice/x\\x2dy.service", // 역슬래시
		"0::/a//b\n",
	} {
		if got, err := parseCgroup(bad); err == nil {
			t.Errorf("%q: 받아 줌 (%q)", bad, got)
		}
	}
}

func TestGateRules(t *testing.T) {
	r := GateRules("douve_sshgate_0123456789abcdef", 6013, "system.slice/douve-agent.service")
	for _, want := range []string{
		"add table inet douve_sshgate_0123456789abcdef",
		"type filter hook output priority 0; policy accept;",
		`ip daddr 127.0.0.1 tcp dport 6013 socket cgroupv2 level 2 "system.slice/douve-agent.service" accept`,
		"ip daddr 127.0.0.1 tcp dport 6013 reject with tcp reset",
		`tcp dport 6013 iif != "lo" drop`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("없음: %q\n%s", want, r)
		}
	}
	// 허용이 거절보다 먼저 와야 한다
	if strings.Index(r, "cgroupv2") > strings.Index(r, "reject") {
		t.Errorf("규칙 순서: %s", r)
	}
	if !strings.Contains(GateRules("t", 6010, "user.slice/user-1000.slice/session-3.scope"), "level 3 ") {
		t.Error("level은 경로 깊이")
	}
}

func TestTCPUnitArgs(t *testing.T) {
	key := sshKey(t)
	notAfter := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	args, err := TCPUnitArgs("0123456789abcdef", "rocky", key, notAfter, 6013, "system.slice/douve-agent.service", "/usr/sbin/nft")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	for _, want := range []string{"--unit=douve-ssh-0123456789abcdef", "Type=notify", "KillMode=process", "RuntimeMaxSec=150s",
		"RuntimeDirectory=douve-ssh-0123456789abcdef",
		"ExecStartPre=/usr/sbin/nft ${DOUVE_SSH_NFT}",
		"ExecStopPost=-/usr/sbin/nft delete table inet douve_sshgate_0123456789abcdef",
		"ListenAddress 127.0.0.1:6013\n", "MaxStartups 1\n", "AllowUsers rocky\n", "UsePAM yes\n", "AllowTcpForwarding no\n",
		"--setenv=DOUVE_SSH_NFT=add table inet douve_sshgate_0123456789abcdef;",
		`--setenv=DOUVE_SSH_KEYS=restrict,pty,expiry-time="20990102030405Z" ` + key + "\n"} {
		if !strings.Contains(joined, want) {
			t.Errorf("없음: %q", want)
		}
	}
	// 통로를 넘기지 않는다 (--pipe가 SELinux에서 막히는 길), 기다리지도 않는다 (데몬)
	if strings.Contains(joined, "--pipe") || strings.Contains(joined, "--wait") {
		t.Error("--pipe/--wait 없이")
	}
	// 표를 거는 것이 sshd(주 명령)보다 먼저: 설정을 쓴 뒤 nft
	var pres []string
	for _, a := range args {
		if strings.HasPrefix(a, "ExecStartPre=") {
			pres = append(pres, a)
		}
	}
	if len(pres) != 2 || !strings.HasPrefix(pres[0], "ExecStartPre=/bin/sh -c ") || !strings.HasPrefix(pres[1], "ExecStartPre=/usr/sbin/nft") {
		t.Errorf("ExecStartPre: %q", pres)
	}
	if tail := strings.Join(args[len(args)-4:], " "); tail != "-D -e -f /run/douve-ssh-0123456789abcdef/sshd_config" {
		t.Errorf("주 명령: %q", tail)
	}
	ok := func(id, account, k string, port int, cg, nft string) error {
		_, err := TCPUnitArgs(id, account, k, notAfter, port, cg, nft)
		return err
	}
	for name, err := range map[string]error{
		"계정 주입":     ok("0123456789abcdef", "a\nMatch all", key, 6013, "s/a", "/usr/sbin/nft"),
		"키 주입":      ok("0123456789abcdef", "rocky", key+"\n"+key, 6013, "s/a", "/usr/sbin/nft"),
		"id 주입":     ok("../../etc/passwd", "rocky", key, 6013, "s/a", "/usr/sbin/nft"),
		"낮은 포트":     ok("0123456789abcdef", "rocky", key, 22, "s/a", "/usr/sbin/nft"),
		"cgroup 주입": ok("0123456789abcdef", "rocky", key, 6013, `s/a" accept; add rule`, "/usr/sbin/nft"),
		"nft 경로":    ok("0123456789abcdef", "rocky", key, 6013, "s/a", "nft $X"),
	} {
		if err == nil {
			t.Errorf("%s: 받아 줌", name)
		}
	}
}

// fakeTCP는 systemd-run·systemctl·nft·cgroup을 바꾼다. sshd 대신 127.0.0.1의 아무 포트에서 듣는 짝을 쓴다.
type fakeTCP struct {
	mu      sync.Mutex
	runs    [][]string
	stopped []string
	failRun int // 앞에서 몇 번 실패할지
}

func (f *fakeTCP) install(t *testing.T, ln net.Listener) {
	oldRun, oldStop, oldDial, oldNft, oldCg, oldPorts := runUnit, stopUnit, dialPort, lookNft, agentCgroup, tcpPorts
	t.Cleanup(func() {
		runUnit, stopUnit, dialPort, lookNft, agentCgroup, tcpPorts = oldRun, oldStop, oldDial, oldNft, oldCg, oldPorts
	})
	runUnit = func(ctx context.Context, args []string) (string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.runs = append(f.runs, args)
		if len(f.runs) <= f.failRun {
			return "Job for douve-ssh-x.service failed", errors.New("exit status 1")
		}
		return "", nil
	}
	stopUnit = func(unit string) { f.mu.Lock(); f.stopped = append(f.stopped, unit); f.mu.Unlock() }
	dialPort = func(ctx context.Context, port int) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
	lookNft = func() (string, error) { return "/usr/sbin/nft", nil }
	agentCgroup = func() (string, error) { return "system.slice/douve-agent.service", nil }
	tcpPorts = func() []int { return []int{6010, 6011, 6012, 6013, 6014} }
}

func TestStartTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// "sshd": 받은 것을 그대로 돌려주고, 입력이 끝나면 닫는다
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	f := &fakeTCP{failRun: 1} // 첫 포트는 실패(다른 프로세스가 잡음) → 다음 포트
	f.install(t, ln)
	conn, err := startTCP(context.Background(), "rocky", sshKey(t), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.runs) != 2 || len(f.stopped) != 1 {
		t.Fatalf("시도 %d번, 정리 %v", len(f.runs), f.stopped)
	}
	ours, theirs := net.Pipe()
	done := make(chan struct{})
	go func() { conn.Serve(theirs, nil); close(done) }()
	if _, err := ours.Write([]byte("SSH-2.0-test\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 14)
	if _, err := io.ReadFull(ours, buf); err != nil || string(buf) != "SSH-2.0-test\r\n" {
		t.Fatalf("통로: %q %v", buf, err)
	}
	ours.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("통로를 닫아도 끝나지 않음")
	}
	if len(f.stopped) != 2 || !strings.HasPrefix(f.stopped[1], "douve-ssh-") {
		t.Fatalf("접속이 끝나면 유닛을 멈춰야 한다: %v", f.stopped)
	}
}

func TestStartTCPRefuses(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	key := sshKey(t)
	// nft가 없으면 sshd를 띄우지 않는다 (12-13 사용자 결정: 제한을 못 걸면 거절)
	f := &fakeTCP{}
	f.install(t, ln)
	lookNft = func() (string, error) { return "", errors.New("없음") }
	if _, err := startTCP(context.Background(), "rocky", key, time.Now().Add(time.Minute)); err == nil || !strings.Contains(err.Error(), "nft") || len(f.runs) != 0 {
		t.Fatalf("nft 없음: %v, 시도 %d", err, len(f.runs))
	}
	// cgroup을 모르면 띄우지 않는다
	f = &fakeTCP{}
	f.install(t, ln)
	agentCgroup = func() (string, error) { return "", errors.New("cgroup v2가 아닌 서버") }
	if _, err := startTCP(context.Background(), "rocky", key, time.Now().Add(time.Minute)); err == nil || len(f.runs) != 0 {
		t.Fatalf("cgroup: %v, 시도 %d", err, len(f.runs))
	}
	// 유닛이 거듭 실패하면(표를 못 걸었거나 sshd가 못 뜸) 3번까지만 해 보고 거절
	f = &fakeTCP{failRun: 99}
	f.install(t, ln)
	if _, err := startTCP(context.Background(), "rocky", key, time.Now().Add(time.Minute)); err == nil || len(f.runs) != tcpTries || !strings.Contains(err.Error(), "journalctl -u douve-ssh-") {
		t.Fatalf("실패: %v, 시도 %d", err, len(f.runs))
	}
	// 빈 포트가 없으면
	f = &fakeTCP{}
	f.install(t, ln)
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port
	tcpPorts = func() []int { return []int{port} }
	if _, err := startTCP(context.Background(), "rocky", key, time.Now().Add(time.Minute)); err == nil || len(f.runs) != 0 {
		t.Fatalf("빈 포트 없음: %v", err)
	}
}
