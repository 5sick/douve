package sshgate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/5sick/douve/internal/agent/sockexec"
)

// KeyLifetime은 임시 키를 sshd가 받아 주는 시간이다 (인증은 접속 직후 한 번이다. 이미 열린 접속은 이 시각 뒤에도 이어진다).
const KeyLifetime = 2 * time.Minute

// prepScript는 root Agent가 띄우는 systemd 유닛의 ExecStartPre다 (S0에서 확인, docs/douve-ssh.md).
// 설정과 키는 환경 변수로 받아 유닛의 RuntimeDirectory에 쓴다 — 유닛이 끝나면 systemd가 지우므로 Agent가 죽어도 남지 않는다.
// Debian 계열은 sshd가 돌고 있지 않으면 권한 분리 폴더(/run/sshd)가 없다.
// sshd는 셸 없이 유닛의 주 명령으로 바로 띄운다: SELinux(Rocky 등)에서는 그래야 initrc_t → sshd_t 전환이 일어나고
// sshd가 정해진 영역들(sshd_net_t 등)로 옮겨 갈 수 있다 (12-11 node3 실기: 셸 안에서 exec하면 키 교환·세션에서 거부).
// 그때 sshd_t는 ExecStartPre(initrc_t)가 만든 파일(initrc_var_run_t)을 읽지 못하므로 폴더를 sshd_var_run_t로 바꾼다 (etc_t는 systemd가 유닛 끝에 지우지 못해 남는다).
const prepScript = `umask 022; d=${RUNTIME_DIRECTORY:?}; printf '%s' "$DOUVE_SSH_KEYS" > "$d/authorized_keys" && printf '%s' "$DOUVE_SSH_CONFIG" > "$d/sshd_config" || exit 1; [ -d /run/sshd ] || mkdir -p /run/sshd 2>/dev/null; if [ -e /sys/fs/selinux/enforce ]; then chcon -R -t sshd_var_run_t "$d" || exit 1; fi; exit 0`

// systemdQuote는 systemd-run -p Exec…= 명령줄의 한 인자다: 따옴표로 감싸고 \ " $를 풀리지 않게 바꾼다.
// systemd-run은 %지정자를 풀지 않고 그대로 보낸다 (node3 실기: "%%"를 쓰면 "%%"가 그대로 간다).
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$")
	return `"` + r.Replace(s) + `"`
}

// selinuxEnforcing은 SELinux가 강제 모드인지다.
var selinuxEnforcing = func() bool {
	b, err := os.ReadFile("/sys/fs/selinux/enforce")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// useTCP는 127.0.0.1 임시 포트 방식을 쓸지다: SELinux 강제 모드 서버만 (시험에서 바꾼다).
var useTCP = func() bool { return selinuxEnforcing() }

// sshdPath는 sshd 실행 파일이다 (Debian·Rocky는 /usr/sbin, Arch 등은 /usr/bin).
var sshdPath = func() string {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/usr/sbin/sshd"
}

// Conn은 접속 한 번을 맡는 sshd 쪽 끝이다. 보통은 sshd -i 프로세스의 표준 입출력이고,
// SELinux 강제 모드 서버에서는 127.0.0.1 임시 포트의 sshd에 붙은 TCP 연결이다 (tcp.go).
type Conn struct {
	in      io.WriteCloser // Close하면 sshd가 입력 끝(EOF)을 본다
	out     io.Reader
	errOut  io.Reader    // sshd 표준 오류 (없으면 nil)
	wait    func() error // sshd 쪽이 끝나기를 기다린다
	kill    func()       // 기다려도 안 끝나면
	cleanup func()
}

func randomID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// UnitArgs는 account로 들어올 publicKey 하나만 받는 sshd -i를 띄우는 systemd-run 인자다.
// 값은 모두 형식을 확인한 것만 들어간다 (계정 이름·ssh-ed25519 공개키).
func UnitArgs(id, account, publicKey string, notAfter time.Time) ([]string, error) {
	if !ValidAccount(account) {
		return nil, errors.New("잘못된 계정 이름입니다")
	}
	if err := ValidPublicKey(publicKey); err != nil {
		return nil, err
	}
	if len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, errors.New("잘못된 접속 id")
	}
	unit := "douve-ssh-" + id
	keyPath := "/run/" + unit + "/authorized_keys"
	args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit=" + unit,
		"--description=Douve ssh (" + account + ")",
		"-p", "RuntimeDirectory=" + unit, "-p", "RuntimeDirectoryMode=0755",
		"-p", "KillMode=process", // 로그인한 세션의 프로그램은 sshd가 정리한다
	}
	return append(args,
		"-p", "ExecStartPre=/bin/sh -c "+systemdQuote(prepScript),
		"--setenv=DOUVE_SSH_CONFIG="+sshdConfig(account, keyPath, "/etc/ssh/ssh_host_ed25519_key", true, ""),
		"--setenv=DOUVE_SSH_KEYS="+authorizedKeyLine(publicKey, notAfter),
		"--", sshdPath(), "-i", "-e", "-f", "/run/"+unit+"/sshd_config"), nil
}

// Start는 account·publicKey용 sshd -i를 띄운다. root면 systemd 유닛으로(샌드박스 밖), 아니면(개발·시험) 자기 계정으로 직접.
func Start(ctx context.Context, account, publicKey, stateDir string) (*Conn, error) {
	notAfter := time.Now().Add(KeyLifetime)
	if os.Geteuid() == 0 {
		if useTCP() { // 소켓 쌍을 sshd_t가 쓰지 못한다 → 127.0.0.1 임시 포트 (tcp.go, docs/douve-ssh.md S5)
			return startTCP(ctx, account, publicKey, notAfter)
		}
		id, err := randomID()
		if err != nil {
			return nil, err
		}
		args, err := UnitArgs(id, account, publicKey, notAfter)
		if err != nil {
			return nil, err
		}
		cmd, err := sockexec.Command(ctx, true, "systemd-run", args...)
		if err != nil {
			return nil, err
		}
		return startConn(cmd, func() {})
	}
	// root가 아닌 Agent: 자기 계정만, PAM 없이, 임시 호스트 키로
	cur, err := user.Current()
	if err != nil || cur.Username != account {
		return nil, fmt.Errorf("root가 아닌 Agent는 자기 계정으로만 접속을 받습니다: %s", account)
	}
	sshd := ""
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			sshd = p
			break
		}
	}
	if sshd == "" {
		return nil, errors.New("sshd가 없습니다")
	}
	hostKey := filepath.Join(stateDir, "ssh_host_ed25519_key")
	if _, err := os.Stat(hostKey); err != nil {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("호스트 키 만들기 실패: %s", strings.TrimSpace(string(out)))
		}
	}
	s, err := Prepare(filepath.Join(stateDir, "ssh"), account, publicKey, notAfter, hostKey, false)
	if err != nil {
		return nil, err
	}
	cmd, err := sockexec.Command(ctx, true, sshd, "-i", "-e", "-f", s.ConfigPath)
	if err != nil {
		s.Cleanup()
		return nil, err
	}
	return startConn(cmd, s.Cleanup)
}

func startConn(cmd *sockexec.Cmd, cleanup func()) (*Conn, error) {
	if err := cmd.Start(); err != nil {
		cleanup()
		return nil, err
	}
	return &Conn{
		in: cmd.StdinWriter(), out: cmd.StdoutReader(), errOut: cmd.StderrReader(),
		wait: cmd.Wait,
		kill: func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		},
		cleanup: cleanup,
	}, nil
}

// Serve는 통로(up)와 sshd를 한쪽이 끝날 때까지 잇는다. sshd의 표준 오류(기록)는 logLine으로 준다.
func (c *Conn) Serve(up net.Conn, logLine func(string)) {
	defer c.cleanup()
	if c.errOut != nil {
		go c.readLog(logLine)
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(c.in, up); c.in.Close(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(up, c.out); done <- struct{}{} }()
	<-done
	up.Close()
	// 통로가 끊겼는데 sshd가 남아 있으면 잠깐 기다렸다 끝낸다 (입력 EOF로 스스로 끝나는 것이 보통)
	waited := make(chan struct{})
	go func() { _ = c.wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		c.kill()
		<-waited
	}
}

func (c *Conn) readLog(logLine func(string)) {
	buf := make([]byte, 4096)
	for {
		n, err := c.errOut.Read(buf)
		if n > 0 && logLine != nil {
			for _, l := range strings.Split(strings.TrimSpace(string(buf[:n])), "\n") {
				logLine(strings.TrimSpace(l))
			}
		}
		if err != nil {
			return
		}
	}
}
