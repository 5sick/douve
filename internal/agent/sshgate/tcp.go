package sshgate

// SELinux 강제 모드 서버(Rocky 등)의 douve ssh: 127.0.0.1 임시 포트 + nftables (docs/douve-ssh.md S5, 12-13 사용자 결정 (가)).
//
// 이런 서버에서는 Agent(unconfined_service_t)가 만든 소켓 쌍을 sshd_t가 쓰지 못해 sshd -i를 통로에 바로 이을 수 없다.
// 그래서 접속 한 번마다 일회용 유닛으로 sshd를 127.0.0.1:<포트>에서 데몬으로 띄우고 Agent가 TCP로 붙는다.
//
// 기다리는 동안 그 포트에 다른 프로세스가 붙지 못하게, 유닛이 sshd를 띄우기 전(ExecStartPre)에 nftables 표를 건다:
// 그 포트로 가는 연결은 Agent의 cgroup(system.slice/douve-agent.service)에서 나온 소켓만 통과하고 나머지는 바로 거절한다.
// 다른 계정, 호스트 네트워크 컨테이너, Agent 밖의 root 프로세스가 막힌다. 표를 못 걸면 sshd도 뜨지 않는다 (닫힌 쪽으로 실패).
// 유닛이 끝나면(ExecStopPost) 표를 지운다. 막지 못하는 것: 그 서버의 root(규칙을 지울 수 있다), Agent 자신과 그 자식 프로세스.
//
// sshd가 포트를 다 연 뒤에만 붙는다: 유닛을 Type=notify로 띄우므로 systemd-run은 sshd가 준비를 알린 뒤에 돌아온다
// (RHEL·Debian 계열 sshd는 systemd 알림을 보낸다). 포트를 다른 프로세스가 먼저 잡고 있으면 sshd가 실패하므로
// 남의 포트에 붙는 일은 없다 (sshd는 SO_REUSEPORT를 쓰지 않는다).

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/5sick/douve/internal/agent/sockexec"
)

// tcpPorts는 sshd를 띄울 후보 포트다. SELinux 정책에서 sshd_t가 열 수 있는 포트는 ssh(22)·X11(6000~6020)·VNC뿐이라
// X11 전달이 쓰는 범위(6010~)를 쓴다. 쓰이고 있는 포트는 건너뛴다.
var tcpPorts = func() []int {
	var ps []int
	for p := 6010; p <= 6019; p++ {
		ps = append(ps, p)
	}
	return ps
}

// tcpTries는 포트를 바꿔 sshd를 띄워 보는 횟수다.
const tcpTries = 3

// tcpUnitLife는 리스너 유닛의 최대 수명이다: 임시 키가 만료되고 인증 대기(LoginGraceTime)가 끝나면 아무도 들어올 수 없다.
// 이미 로그인한 세션은 KillMode=process라 이 뒤에도 이어진다 (배포판 sshd.service와 같은 방식).
const tcpUnitLife = KeyLifetime + 30*time.Second

var cgroupRe = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+(/[A-Za-z0-9_.@:-]+)*$`)

// agentCgroup은 Agent 프로세스의 cgroup v2 경로다 (앞의 / 없이, 예: system.slice/douve-agent.service).
var agentCgroup = func() (string, error) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return "", errors.New("cgroup v2가 아닌 서버라 접속 포트를 Agent만 쓰게 막을 수 없습니다")
	}
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	return parseCgroup(string(b))
}

func parseCgroup(procCgroup string) (string, error) {
	for _, line := range strings.Split(procCgroup, "\n") {
		if p, ok := strings.CutPrefix(line, "0::/"); ok {
			p = strings.TrimSpace(p)
			if p == "" || !cgroupRe.MatchString(p) {
				return "", fmt.Errorf("Agent의 cgroup(%q)으로는 접속 포트를 좁힐 수 없습니다", "/"+p)
			}
			return p, nil
		}
	}
	return "", errors.New("Agent의 cgroup v2 경로를 찾지 못했습니다")
}

// GateRules는 이 접속의 nftables 명령이다 (nft에 인자 하나로 준다). port로 가는 연결은 cgroup에서 나온 소켓만 받는다.
// 루프백 밖에서 그 포트로 들어오는 것도 버린다 (127.0.0.1로 오는 외부 패킷은 원래 버려지지만 한 번 더).
func GateRules(table string, port int, cgroup string) string {
	level := strings.Count(cgroup, "/") + 1
	t := "inet " + table
	return strings.Join([]string{
		"add table " + t,
		"add chain " + t + " out { type filter hook output priority 0; policy accept; }",
		fmt.Sprintf("add rule %s out ip daddr 127.0.0.1 tcp dport %d socket cgroupv2 level %d %q accept", t, port, level, cgroup),
		fmt.Sprintf("add rule %s out ip daddr 127.0.0.1 tcp dport %d reject with tcp reset", t, port),
		"add chain " + t + " in { type filter hook input priority 0; policy accept; }",
		fmt.Sprintf("add rule %s in tcp dport %d iif != \"lo\" drop", t, port),
	}, "; ")
}

// TCPUnitArgs는 127.0.0.1:port에서 account·publicKey 하나만 받는 sshd 데몬을 띄우는 systemd-run 인자다.
// nftables 표(이름은 douve_sshgate_<id>)는 sshd보다 먼저 걸리고 유닛이 끝나면 지워진다.
func TCPUnitArgs(id, account, publicKey string, notAfter time.Time, port int, cgroup, nft string) ([]string, error) {
	if !ValidAccount(account) {
		return nil, errors.New("잘못된 계정 이름입니다")
	}
	if err := ValidPublicKey(publicKey); err != nil {
		return nil, err
	}
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, errors.New("잘못된 접속 id")
	}
	if port < 1024 || port > 65535 {
		return nil, errors.New("잘못된 포트")
	}
	if !cgroupRe.MatchString(cgroup) {
		return nil, errors.New("잘못된 cgroup 경로")
	}
	if !strings.HasPrefix(nft, "/") || strings.ContainsAny(nft, " \t\n\"'$%\\") {
		return nil, errors.New("잘못된 nft 경로")
	}
	unit := "douve-ssh-" + id
	table := "douve_sshgate_" + id
	keyPath := "/run/" + unit + "/authorized_keys"
	listen := "127.0.0.1:" + strconv.Itoa(port)
	return []string{"--quiet", "--collect", "--unit=" + unit,
		"--description=Douve ssh (" + account + ", " + listen + ")",
		"-p", "Type=notify", // sshd가 포트를 연 뒤에야 systemd-run이 돌아온다
		"-p", "TimeoutStartSec=15s",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(tcpUnitLife/time.Second)) + "s",
		"-p", "RuntimeDirectory=" + unit, "-p", "RuntimeDirectoryMode=0755",
		"-p", "KillMode=process", // 로그인한 세션은 리스너가 끝나도 이어진다
		"-p", "ExecStartPre=/bin/sh -c " + systemdQuote(prepScript),
		// ${…}는 systemd가 한 인자로 풀어 준다 (셸을 거치지 않음)
		"-p", "ExecStartPre=" + nft + " ${DOUVE_SSH_NFT}",
		"-p", "ExecStopPost=-" + nft + " delete table inet " + table,
		"--setenv=DOUVE_SSH_CONFIG=" + sshdConfig(account, keyPath, "/etc/ssh/ssh_host_ed25519_key", true, listen),
		"--setenv=DOUVE_SSH_KEYS=" + authorizedKeyLine(publicKey, notAfter),
		"--setenv=DOUVE_SSH_NFT=" + GateRules(table, port, cgroup),
		"--", sshdPath(), "-D", "-e", "-f", "/run/" + unit + "/sshd_config"}, nil
}

// freePorts는 지금 비어 있는 후보 포트를 섞어서 돌려준다.
func freePorts() []int {
	var free []int
	for _, p := range tcpPorts() {
		if l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p)); err == nil {
			l.Close()
			free = append(free, p)
		}
	}
	rand.Shuffle(len(free), func(i, j int) { free[i], free[j] = free[j], free[i] })
	return free
}

// runUnit·stopUnit·dialPort는 시험에서 바꾼다.
var (
	runUnit = func(ctx context.Context, args []string) (string, error) {
		return sockexec.Output(ctx, nil, "systemd-run", args...)
	}
	stopUnit = func(unit string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, _ = sockexec.Output(ctx, nil, "systemctl", "stop", unit)
	}
	dialPort = func(ctx context.Context, port int) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	}
	lookNft = func() (string, error) { return exec.LookPath("nft") }
)

// startTCP는 SELinux 강제 모드 서버에서 이 접속 전용 sshd를 127.0.0.1 임시 포트에 띄우고 붙는다.
// nftables 제한을 걸 수 없으면 열지 않는다.
func startTCP(ctx context.Context, account, publicKey string, notAfter time.Time) (*Conn, error) {
	nft, err := lookNft()
	if err != nil {
		return nil, errors.New("nftables(nft)가 없어 접속 포트를 Agent만 쓰게 막을 수 없습니다. SELinux 서버에서 douve ssh를 쓰려면 nftables를 설치하세요 (dnf install nftables)")
	}
	cgroup, err := agentCgroup()
	if err != nil {
		return nil, err
	}
	ports := freePorts()
	if len(ports) == 0 {
		return nil, fmt.Errorf("sshd를 띄울 빈 포트가 없습니다 (127.0.0.1:%d~%d)", tcpPorts()[0], tcpPorts()[len(tcpPorts())-1])
	}
	if len(ports) > tcpTries {
		ports = ports[:tcpTries]
	}
	var lastErr error
	for _, port := range ports {
		id, err := randomID()
		if err != nil {
			return nil, err
		}
		args, err := TCPUnitArgs(id, account, publicKey, notAfter, port, cgroup, nft)
		if err != nil {
			return nil, err
		}
		unit := "douve-ssh-" + id
		if out, err := runUnit(ctx, args); err != nil {
			// 포트를 그사이 다른 프로세스가 잡았거나, nftables 규칙을 걸지 못했거나, sshd가 시작하지 못했다
			lastErr = fmt.Errorf("%v %s (자세한 이유: journalctl -u %s)", err, firstLine(out), unit)
			stopUnit(unit) // 실패한 유닛이 남아 있으면 정리 (없으면 아무 일 없음)
			continue
		}
		c, err := dialPort(ctx, port)
		if err != nil {
			stopUnit(unit)
			return nil, fmt.Errorf("127.0.0.1:%d의 sshd에 붙지 못했습니다: %v", port, err)
		}
		return tcpConn(c, func() { stopUnit(unit) }), nil
	}
	return nil, fmt.Errorf("SELinux 서버용 sshd를 띄우지 못했습니다: %v", lastErr)
}

// tcpConn은 sshd에 붙은 TCP 연결을 Conn으로 감싼다. 입력을 닫으면 쓰기 쪽만 닫는다 (sshd가 EOF를 보고 정리).
func tcpConn(c net.Conn, cleanup func()) *Conn {
	in := halfClose{c}
	return &Conn{
		in: in, out: c,
		wait:    func() error { return c.Close() },
		kill:    func() { _ = c.Close() },
		cleanup: cleanup,
	}
}

type halfClose struct{ net.Conn }

func (h halfClose) Close() error {
	if cw, ok := h.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return h.Conn.Close()
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
