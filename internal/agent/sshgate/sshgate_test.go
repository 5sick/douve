package sshgate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/termauth"
)

const (
	origin = "https://douve.example.com"
	rpID   = "example.com"
	node   = int64(7)
)

var b64 = base64.RawURLEncoding

func sshKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return string(encodeKey(keyType, pub))
}

func encodeKey(typ string, pub []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(typ)))
	b = append(b, typ...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(pub)))
	b = append(b, pub...)
	return []byte(typ + " " + base64.StdEncoding.EncodeToString(b))
}

func TestValidPublicKey(t *testing.T) {
	good := sshKey(t)
	if err := ValidPublicKey(good); err != nil {
		t.Fatal(err)
	}
	encoded := strings.TrimPrefix(good, keyType+" ")
	short := make([]byte, 31)
	bad := map[string]string{
		"빈 값":         "",
		"rsa":         "ssh-rsa " + encoded,
		"주석":          good + " me@pc",
		"끝 줄바꿈":       good + "\n",
		"옵션 앞에":       `command="id" ` + good,
		"두 번째 줄":      good + "\n" + good,
		"base64에 줄바꿈": keyType + " " + encoded[:8] + "\n" + encoded[8:],
		"짧은 키":        string(encodeKey(keyType, short)),
		"안쪽 형식 다름":    keyType + " " + strings.TrimPrefix(string(encodeKey("ssh-dss_xx1", make([]byte, 32))), "ssh-dss_xx1 "),
		"공백 두 칸":      keyType + "  " + encoded,
	}
	for name, k := range bad {
		if err := ValidPublicKey(k); err == nil {
			t.Errorf("%s: 받아 줌 %q", name, k)
		}
	}
}

func TestValidAccount(t *testing.T) {
	for _, a := range []string{"root", "rocky", "_svc", "deploy-1", "a.b"} {
		if !ValidAccount(a) {
			t.Errorf("거부: %q", a)
		}
	}
	for _, a := range []string{"", "Root", "-x", "a b", "a\nMatch all", "a,b", "*", "a@b", strings.Repeat("a", 33)} {
		if ValidAccount(a) {
			t.Errorf("받아 줌: %q", a)
		}
	}
}

// 시험용 패스키와 신뢰 목록을 가진 실제 termauth.Store
type passkey struct {
	id   string
	priv ed25519.PrivateKey
}

func trustStore(t *testing.T, nodes []int64) (*termauth.Store, *passkey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := termauth.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &passkey{id: b64.EncodeToString([]byte("pk")), priv: priv}
	snap, _ := json.Marshal(termauth.Trust{V: 1, Version: 1, Origin: origin, RPID: rpID, Keys: []termauth.Key{
		{ID: p.id, Alg: termauth.AlgEdDSA, X: b64.EncodeToString(pub), User: "me@x", Nodes: nodes}}})
	if _, err := s.Apply([]termauth.Record{{Snapshot: string(snap)}}); err != nil {
		t.Fatal(err)
	}
	return s, p
}

func (p *passkey) sign(nodeID int64, action, nonce string, ts int64) *termauth.OpenAuth {
	sum := sha256.Sum256([]byte(termauth.ActionStatement(nodeID, action, ts, nonce)))
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64.EncodeToString(sum[:]), "origin": origin})
	rp := sha256.Sum256([]byte(rpID))
	ad := append(rp[:], 0x05, 0, 0, 0, 7)
	cdh := sha256.Sum256(cd)
	msg := append(append([]byte{}, ad...), cdh[:]...)
	return &termauth.OpenAuth{TS: ts, Nonce: nonce, Assertion: termauth.Assertion{ID: p.id,
		ClientData: b64.EncodeToString(cd), AuthData: b64.EncodeToString(ad),
		Signature: b64.EncodeToString(ed25519.Sign(p.priv, msg))}}
}

func TestAuthorize(t *testing.T) {
	s, p := trustStore(t, []int64{node})
	key, other := sshKey(t), sshKey(t)
	now := time.Now().Unix()
	const n = "nonce-0123456789abcdef"
	sign := func(suffix string) *termauth.OpenAuth {
		return p.sign(node, actions.SSHKey("rocky", key), n+suffix, now)
	}

	who, _, err := Authorize(s, node, "rocky", key, sign("1"))
	if err != nil || who != "me@x" {
		t.Fatal(who, err)
	}
	if _, _, err := Authorize(s, node, "rocky", other, sign("2")); err == nil {
		t.Error("서명하지 않은 다른 키를 허락")
	}
	if _, _, err := Authorize(s, node, "root", key, sign("3")); err == nil {
		t.Error("서명하지 않은 다른 계정을 허락")
	}
	if _, _, err := Authorize(s, node+1, "rocky", key, sign("4")); err == nil {
		t.Error("다른 서버에서 허락")
	}
	if _, _, err := Authorize(s, node, "rocky", key, nil); err == nil {
		t.Error("서명 없는 요청을 허락")
	}
	replay := sign("5")
	if _, _, err := Authorize(s, node, "rocky", key, replay); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Authorize(s, node, "rocky", key, replay); err == nil {
		t.Error("같은 서명을 다시 허락")
	}
	expired := p.sign(node, actions.SSHKey("rocky", key), n+"6", now-int64((termauth.MaxSkew+time.Minute)/time.Second))
	if _, _, err := Authorize(s, node, "rocky", key, expired); err == nil {
		t.Error("오래된 서명을 허락")
	}
	// 다른 종류의 서명으로는 안 된다
	if _, _, err := Authorize(s, node, "rocky", key, p.sign(node, "fix:ssh_password", n+"7", now)); err == nil {
		t.Error("다른 작업 서명을 허락")
	}
}

func TestAuthorizeChecksFormatBeforeSignature(t *testing.T) {
	called := false
	c := checkerFunc(func() { called = true })
	if _, _, err := Authorize(c, node, "a\nMatch all", sshKey(t), &termauth.OpenAuth{}); err == nil {
		t.Error("잘못된 계정을 허락")
	}
	if _, _, err := Authorize(c, node, "rocky", "ssh-rsa AAAA", &termauth.OpenAuth{}); err == nil {
		t.Error("잘못된 키를 허락")
	}
	if called {
		t.Error("형식 확인 전에 서명을 확인함")
	}
}

type checkerFunc func()

func (f checkerFunc) CheckAccountAction(int64, string, string, *termauth.OpenAuth) (string, bool, error) {
	f()
	return "x", false, nil
}

const hostKey = "/etc/ssh/ssh_host_ed25519_key"

func TestPrepare(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "ssh")
	key := sshKey(t)
	notAfter := time.Date(2099, 1, 2, 3, 4, 5, 0, time.FixedZone("KST", 9*3600))
	s, err := Prepare(parent, "rocky", key, notAfter, hostKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(filepath.Base(s.Dir)) {
		t.Fatal(s.Dir)
	}
	got, _ := os.ReadFile(s.KeyPath)
	want := `restrict,pty,expiry-time="20990101180405Z" ` + key + "\n"
	if string(got) != want {
		t.Fatalf("%q\n%q", got, want)
	}
	cfg, _ := os.ReadFile(s.ConfigPath)
	for _, line := range []string{"AuthorizedKeysFile " + s.KeyPath, "AllowUsers rocky", "PasswordAuthentication no",
		"AllowTcpForwarding no", "AllowAgentForwarding no", "X11Forwarding no", "PermitTunnel no",
		"HostKey /etc/ssh/ssh_host_ed25519_key", "Subsystem sftp internal-sftp"} {
		if !strings.Contains("\n"+string(cfg), "\n"+line+"\n") {
			t.Errorf("설정에 없음: %s", line)
		}
	}
	if strings.Contains(string(cfg), "Include") {
		t.Error("다른 설정을 읽으면 안 된다")
	}
	for path, mode := range map[string]os.FileMode{s.Dir: 0o755, s.KeyPath: 0o644, s.ConfigPath: 0o644} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, fi, err)
		}
	}
	s2, err := Prepare(parent, "rocky", key, notAfter, hostKey, true)
	if err != nil || s2.Dir == s.Dir {
		t.Fatal("접속마다 다른 폴더여야 한다", err)
	}
	s.Cleanup()
	if _, err := os.Stat(s.Dir); !os.IsNotExist(err) {
		t.Error("정리되지 않음")
	}
	if _, err := os.Stat(s2.Dir); err != nil {
		t.Error("다른 접속의 설정까지 지움")
	}
}

func TestPrepareRejects(t *testing.T) {
	parent := t.TempDir()
	key := sshKey(t)
	later := time.Now().Add(time.Minute)
	cases := map[string]func() (*Session, error){
		"계정 주입":    func() (*Session, error) { return Prepare(parent, "a\nMatch all", key, later, hostKey, true) },
		"키 주입":     func() (*Session, error) { return Prepare(parent, "rocky", key+"\n"+key, later, hostKey, true) },
		"상대 경로":    func() (*Session, error) { return Prepare("run/x", "rocky", key, later, hostKey, true) },
		"공백 경로":    func() (*Session, error) { return Prepare(parent+"/a b", "rocky", key, later, hostKey, true) },
		"토큰 경로":    func() (*Session, error) { return Prepare(parent+"/%u", "rocky", key, later, hostKey, true) },
		"호스트 키 경로": func() (*Session, error) { return Prepare(parent, "rocky", key, later, "/etc/ssh/a b", true) },
		"지난 시각": func() (*Session, error) {
			return Prepare(parent, "rocky", key, time.Now().Add(-time.Second), hostKey, true)
		},
	}
	for name, f := range cases {
		if s, err := f(); err == nil {
			s.Cleanup()
			t.Errorf("%s: 받아 줌", name)
		}
	}
}

// root Agent: systemd 유닛으로 띄우는 sshd -i. 설정·키는 유닛의 RuntimeDirectory에만 있고 유닛이 끝나면 사라진다.
func TestUnitArgs(t *testing.T) {
	key := sshKey(t)
	notAfter := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	args, err := UnitArgs("0123456789abcdef", "rocky", key, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\x00")
	for _, want := range []string{"--unit=douve-ssh-0123456789abcdef", "RuntimeDirectory=douve-ssh-0123456789abcdef", "--pipe", "--wait",
		"AuthorizedKeysFile /run/douve-ssh-0123456789abcdef/authorized_keys\n", "AllowUsers rocky\n", "UsePAM yes\n",
		"AllowTcpForwarding no\n", "PasswordAuthentication no\n",
		`--setenv=DOUVE_SSH_KEYS=restrict,pty,expiry-time="20990102030405Z" ` + key + "\n"} {
		if !strings.Contains(joined, want) {
			t.Errorf("없음: %q", want)
		}
	}
	if strings.Contains(joined, "--uid=") {
		t.Error("sshd는 root로 떠서 스스로 계정으로 내려가야 한다")
	}
	// sshd는 셸 없이 주 명령으로 (SELinux 영역 전환), 설정·키 쓰기는 ExecStartPre에서
	tail := strings.Join(args[len(args)-4:], " ")
	if tail != "-i -e -f /run/douve-ssh-0123456789abcdef/sshd_config" || !strings.HasSuffix(args[len(args)-5], "sshd") {
		t.Errorf("주 명령: %q", args[len(args)-6:])
	}
	pre := ""
	for _, a := range args {
		if strings.HasPrefix(a, "ExecStartPre=") {
			pre = a
		}
	}
	if !strings.HasPrefix(pre, `ExecStartPre=/bin/sh -c "umask 022; d=$${RUNTIME_DIRECTORY:?}; printf '%s' \"$$DOUVE_SSH_KEYS\"`) ||
		!strings.Contains(pre, `chcon -R -t sshd_var_run_t \"$$d\"`) || strings.Contains(pre, key) {
		t.Errorf("ExecStartPre: %q", pre)
	}
	for name, f := range map[string]func() ([]string, error){
		"계정 주입": func() ([]string, error) { return UnitArgs("0123456789abcdef", "a\nMatch all", key, notAfter) },
		"키 주입":  func() ([]string, error) { return UnitArgs("0123456789abcdef", "rocky", key+"\n"+key, notAfter) },
		"id 주입": func() ([]string, error) { return UnitArgs("../../etc/passwd", "rocky", key, notAfter) },
		"짧은 id": func() ([]string, error) { return UnitArgs("abc", "rocky", key, notAfter) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: 받아 줌", name)
		}
	}
}
