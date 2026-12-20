package sshgate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// 실제 서버에서 root로 돌리는 확인: systemd 유닛의 sshd -i가 소켓 쌍으로 이어지고(SELinux 강제 모드면 127.0.0.1 임시 포트로),
// 그 계정으로 명령이 실행되는지.
// 평소 시험에서는 건너뛴다.
//
//	go test -c -o /tmp/sshgate.test ./internal/agent/sshgate
//	sudo DOUVE_SSHGATE_ROOT_TEST=<계정> /tmp/sshgate.test -test.run RootUnit -test.v
//
// SELinux가 없는 서버에서 포트 방식만 따로 보려면 DOUVE_SSHGATE_TCP=1을 더한다.
func TestRootUnit(t *testing.T) {
	account := os.Getenv("DOUVE_SSHGATE_ROOT_TEST")
	if account == "" || os.Geteuid() != 0 {
		t.Skip("root와 DOUVE_SSHGATE_ROOT_TEST=<계정>이 있을 때만")
	}
	if os.Getenv("DOUVE_SSHGATE_TCP") == "1" {
		useTCP = func() bool { return true }
		t.Cleanup(func() { useTCP = func() bool { return selinuxEnforcing() } })
	}
	if useTCP() {
		t.Log("SELinux 강제 모드: 127.0.0.1 임시 포트 + nftables 경로로 시험한다")
	}
	run := func(signer ssh.Signer, authorized ssh.PublicKey, user string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := Start(ctx, account, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(authorized))), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ours, theirs := net.Pipe()
		done := make(chan struct{})
		go func() { conn.Serve(theirs, func(l string) { t.Log("sshd: " + l) }); close(done) }()
		defer func() { ours.Close(); <-done }()
		cc, chans, reqs, err := ssh.NewClientConn(ours, "douve-test", &ssh.ClientConfig{
			User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 15 * time.Second, // 호스트 키 고정은 CLI·E2E에서 본다
		})
		if err != nil {
			return "", err
		}
		client := ssh.NewClient(cc, chans, reqs)
		defer client.Close()
		sess, err := client.NewSession()
		if err != nil {
			return "", err
		}
		out, err := sess.CombinedOutput("id -un; touch ~/.douve-sshgate-test && rm ~/.douve-sshgate-test && echo home-writable; sudo -n true 2>/dev/null && echo sudo-ok")
		// 포트 전달은 막혀 있어야 한다
		if c, derr := client.Dial("tcp", "127.0.0.1:22"); derr == nil {
			c.Close()
			t.Error("포트 전달이 열려 있다")
		}
		return string(out), err
	}
	newKey := func() (ssh.Signer, ssh.PublicKey) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s, s.PublicKey()
	}
	signer, pub := newKey()
	out, err := run(signer, pub, account)
	if err != nil || !strings.Contains(out, account+"\n") || !strings.Contains(out, "home-writable") {
		t.Fatalf("접속: %q %v", out, err)
	}
	t.Logf("접속 결과: %q", out)
	other, _ := newKey()
	if out, err := run(other, pub, account); err == nil {
		t.Fatalf("다른 키로 접속됨: %q", out)
	}
	if out, err := run(signer, pub, "root"); err == nil {
		t.Fatalf("다른 계정으로 접속됨: %q", out)
	}
	if left, _ := os.ReadDir("/run"); true {
		for _, e := range left {
			if strings.HasPrefix(e.Name(), "douve-ssh-") && !useTCP() { // 포트 경로는 유닛 멈춤을 기다리지 않는다
				t.Errorf("임시 설정이 남음: /run/%s", e.Name())
			}
		}
	}
}
