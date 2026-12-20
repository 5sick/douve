// Package sshgate는 douve ssh 접속 한 번을 허락할지 판단하고, 그 접속에만 쓸 sshd 설정을 만든다.
//
// 사용자는 패스키로 "이 서버, 이 계정, 이 임시 공개키"에 서명한다 (actions.SSHKey). Agent는 터미널과 같은
// 신뢰 목록으로 서명을 직접 확인하므로, 사용자의 터치 없이는 Hub가 자기 키를 넣을 수 없다.
// 다만 승인 화면을 Hub가 내주므로, 장악된 Hub가 사용자를 속여 다른 키에 서명받는 것은 막지 못한다 (docs/douve-ssh.md).
//
// 공개키와 계정 이름은 Hub를 거쳐 오는 값이고 sshd 설정·authorized_keys에 들어가므로 형식을 엄격히 확인한다.
package sshgate

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/termauth"
)

const (
	keyType        = "ssh-ed25519"
	ed25519KeySize = 32
)

var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// Checker는 패스키 서명을 확인한다 (termauth.Store).
type Checker interface {
	CheckAccountAction(nodeID int64, account, action string, a *termauth.OpenAuth) (who string, member bool, err error)
}

// ValidAccount는 sshd 설정에 넣어도 되는 계정 이름인지 확인한다.
func ValidAccount(account string) bool { return accountRe.MatchString(account) }

// ValidPublicKey는 "ssh-ed25519 <base64>" 형식만 받는다. 주석·옵션·줄바꿈은 허용하지 않는다.
// base64 해독기는 줄바꿈을 건너뛰므로, 다시 인코딩한 값과 같은지까지 본다.
func ValidPublicKey(key string) error {
	typ, encoded, ok := strings.Cut(key, " ")
	if !ok || typ != keyType {
		return errors.New("ssh-ed25519 공개키만 받습니다")
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(blob) != encoded {
		return errors.New("공개키 인코딩이 잘못되었습니다")
	}
	want := 4 + len(keyType) + 4 + ed25519KeySize
	if len(blob) != want ||
		int(binary.BigEndian.Uint32(blob)) != len(keyType) ||
		string(blob[4:4+len(keyType)]) != keyType ||
		int(binary.BigEndian.Uint32(blob[4+len(keyType):])) != ed25519KeySize {
		return errors.New("공개키 구조가 잘못되었습니다")
	}
	return nil
}

// Authorize는 이 서버에서 account 계정으로 publicKey의 접속을 허락해도 되는지 패스키 서명으로 확인한다.
// 성공하면 서명한 사람과, 일반 사용자 키인지(member)를 돌려준다.
func Authorize(c Checker, nodeID int64, account, publicKey string, auth *termauth.OpenAuth) (who string, member bool, err error) {
	if !ValidAccount(account) {
		return "", false, errors.New("잘못된 계정 이름입니다")
	}
	if err := ValidPublicKey(publicKey); err != nil {
		return "", false, err
	}
	return c.CheckAccountAction(nodeID, account, actions.SSHKey(account, publicKey), auth)
}

// Session은 접속 한 번에 쓰는 임시 설정이다. 접속이 끝나면 Cleanup을 부른다.
type Session struct {
	Dir        string
	ConfigPath string
	KeyPath    string
}

// Prepare는 parent 아래에 이 접속 전용 sshd 설정과 authorized_keys를 만든다 (root가 아닌 Agent용 — root는 UnitArgs).
// sshd는 authorized_keys를 그 계정 권한으로 읽으므로 폴더 0755·파일 0644이고, 공개키만 들어 있다.
// notAfter는 sshd가 이 키를 받아 주는 마지막 시각이다 (Agent가 죽어 정리하지 못해도 키가 계속 유효하지 않게).
func Prepare(parent, account, publicKey string, notAfter time.Time, hostKey string, usePAM bool) (*Session, error) {
	if !ValidAccount(account) {
		return nil, errors.New("잘못된 계정 이름입니다")
	}
	if err := ValidPublicKey(publicKey); err != nil {
		return nil, err
	}
	for _, path := range []string{parent, hostKey} {
		if !filepath.IsAbs(path) || strings.ContainsAny(path, " \t\r\n\"#%") {
			return nil, errors.New("임시 폴더·호스트 키 경로가 잘못되었습니다")
		}
	}
	if !notAfter.After(time.Now()) {
		return nil, errors.New("이미 지난 만료 시각입니다")
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, err
	}
	dir := filepath.Join(parent, hex.EncodeToString(id))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Session{Dir: dir, ConfigPath: filepath.Join(dir, "sshd_config"), KeyPath: filepath.Join(dir, "authorized_keys")}
	if err := writeFile(s.KeyPath, authorizedKeyLine(publicKey, notAfter)); err != nil {
		s.Cleanup()
		return nil, err
	}
	if err := writeFile(s.ConfigPath, sshdConfig(account, s.KeyPath, hostKey, usePAM, "")); err != nil {
		s.Cleanup()
		return nil, err
	}
	return s, nil
}

// Cleanup은 임시 설정을 지운다.
func (s *Session) Cleanup() { _ = os.RemoveAll(s.Dir) }

// writeFile은 umask와 상관없이 0644로 쓴다 (sshd가 계정 권한으로 읽는다).
func writeFile(path, content string) error {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Chmod(path, 0o644)
}

// authorizedKeyLine: restrict로 전달을 모두 끄고 터미널만 허용한다 (sshd 설정과 겹쳐 두 번 막는다).
func authorizedKeyLine(publicKey string, notAfter time.Time) string {
	return fmt.Sprintf("restrict,pty,expiry-time=%q %s\n", notAfter.UTC().Format("20060102150405Z"), publicKey)
}

// sshdConfig는 서버의 sshd 설정을 읽지 않는 독립된 설정이다 (`sshd -f`는 기본 설정 파일을 대신한다).
// sftp는 배포판마다 경로가 달라 internal-sftp를 쓴다.
// listen이 비어 있지 않으면 그 주소에서 듣는 데몬 설정이다 (SELinux 서버, tcp.go). 비어 있으면 sshd -i용.
func sshdConfig(account, keyPath, hostKey string, usePAM bool, listen string) string {
	// root가 아닌 Agent(개발·시험)는 PAM을 쓸 수 없고, 임시 폴더가 /tmp 아래일 수 있어 경로 권한 검사를 끈다
	// (authorized_keys는 Agent가 방금 만든 것이다). root는 /run 아래 유닛 폴더라 검사를 통과한다.
	pam, strict := "no", "no"
	if usePAM {
		pam, strict = "yes", "yes"
	}
	lines := []string{
		"HostKey " + hostKey,
		"AuthorizedKeysFile " + keyPath,
		"AuthorizedPrincipalsFile none",
		"AuthorizedKeysCommand none",
		"AllowUsers " + account,
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"HostbasedAuthentication no",
		"GSSAPIAuthentication no",
		"PermitRootLogin prohibit-password",
		"PermitUserEnvironment no",
		"UsePAM " + pam,
		"StrictModes " + strict,
		"MaxAuthTries 2",
		"LoginGraceTime 30",
		"AllowTcpForwarding no",
		"AllowAgentForwarding no",
		"AllowStreamLocalForwarding no",
		"GatewayPorts no",
		"X11Forwarding no",
		"PermitTunnel no",
		"PidFile none",
		"Subsystem sftp internal-sftp",
	}
	if listen != "" {
		// 접속은 Agent의 연결 하나뿐이다. 인증 전 연결을 하나 넘게 받을 이유가 없다
		lines = append(lines, "ListenAddress "+listen, "MaxStartups 1")
	}
	return strings.Join(lines, "\n") + "\n"
}
