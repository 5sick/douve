// Package desk는 원격 화면(계정별 가상 X 화면)을 맡는다. docs/desktop.md
//
// 사용자는 패스키로 "이 서버, 이 계정의 화면"에 서명한다 (actions.Desktop). Agent는 터미널과 같은 신뢰 목록으로
// 서명을 직접 확인한 뒤에만 화면 세션을 만들고 붙인다. 세션은 그 계정 권한의 systemd 유닛에서 도는 Xvnc이고,
// TCP 포트 없이 유닉스 소켓(0600)으로만 듣는다 — 붙을 수 있는 것은 그 계정과 root(Agent)뿐이다.
// 화면 내용과 입력은 Hub를 지나므로, 열려 있는 동안 장악된 Hub가 보고 끼어드는 것은 막지 못한다.
package desk

import (
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/termauth"
)

//go:embed session.sh
var sessionScript string

const (
	unitPrefix = "douve-desk-"
	startWait  = 15 * time.Second
)

var (
	accountRe  = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	geometryRe = regexp.MustCompile(`^[1-9][0-9]{2,3}x[1-9][0-9]{2,3}$`)
)

// Checker는 패스키 서명을 확인한다 (termauth.Store).
type Checker interface {
	CheckAccountAction(nodeID int64, account, action string, a *termauth.OpenAuth) (who string, member bool, err error)
}

// ValidAccount는 유닛 이름·경로에 넣어도 되는 계정 이름인지 확인한다 (Hub를 거쳐 오는 값이다).
func ValidAccount(account string) bool { return accountRe.MatchString(account) }

// Authorize는 이 서버에서 account의 화면을 열어도 되는지 패스키 서명으로 확인한다. 성공하면 서명한 사람과, 일반 사용자 키인지(member)를 돌려준다.
func Authorize(c Checker, nodeID int64, account string, auth *termauth.OpenAuth) (who string, member bool, err error) {
	if !ValidAccount(account) {
		return "", false, errors.New("잘못된 계정 이름")
	}
	return c.CheckAccountAction(nodeID, account, actions.Desktop(account), auth)
}

// Manager는 화면 세션을 만들고 끝낸다. 시험에서는 Run·LookPath·RunDir를 바꾼다.
type Manager struct {
	Run      func(name string, args ...string) ([]byte, error) // systemd-run·systemctl
	LookPath func(string) (string, error)
	RunDir   string // 유닛의 RuntimeDirectory가 생기는 곳 (/run)
	Poll     time.Duration
	Now      func() time.Time
	// Self가 있으면 root가 아닌 Agent다(개발·시험): systemd 없이 자기 계정의 화면만, 자기 프로세스로 띄운다.
	Self  string
	Start func(dir, geometry string) error // Self 모드에서 세션 스크립트를 띄운다 (시험에서 바꾼다)
}

func New() *Manager {
	m := &Manager{
		Run:      func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).CombinedOutput() },
		LookPath: exec.LookPath,
		RunDir:   "/run",
		Poll:     100 * time.Millisecond,
		Now:      time.Now,
		Start:    startSelf,
	}
	if os.Geteuid() != 0 {
		if u, err := user.Current(); err == nil {
			m.Self = u.Username
		}
		m.RunDir = filepath.Join(os.TempDir(), "douve-desk-"+strconv.Itoa(os.Getuid()))
		if d := os.Getenv("DOUVE_DESK_RUNDIR"); d != "" {
			m.RunDir = d
		}
	}
	return m
}

// startSelf는 세션 스크립트를 이 프로세스의 계정으로, 따로 떨어진 세션에서 띄운다 (Agent가 끝나도 남는다).
func startSelf(dir, geometry string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cmd := exec.Command("/bin/sh", "-c", sessionScript)
	cmd.Env = append(os.Environ(), "RUNTIME_DIRECTORY="+dir)
	if geometry != "" {
		cmd.Env = append(cmd.Env, "DOUVE_DESK_GEOMETRY="+geometry)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	go func() { _ = cmd.Wait() }()
	return nil
}

func unitName(account string) string { return unitPrefix + account }

func (m *Manager) dir(account string) string { return filepath.Join(m.RunDir, unitName(account)) }

// Socket은 account 화면의 VNC 유닉스 소켓 경로다.
func (m *Manager) Socket(account string) string { return filepath.Join(m.dir(account), "vnc.sock") }

// Status는 이 서버에서 원격 화면을 쓸 수 있는지다 (인벤토리에 실어 Hub 화면이 설치 안내를 보여 준다).
type Status struct {
	Xvnc     bool      `json:"xvnc"`
	Xauth    bool      `json:"xauth"`
	Desktop  string    `json:"desktop"` // 찾은 데스크톱 시작 명령 (없으면 빈 값 — 계정이 따로 정해 둘 수도 있다)
	Sessions []Session `json:"sessions"`
}

// Session은 떠 있는 화면 세션이다.
type Session struct {
	Account string `json:"account"`
	Since   int64  `json:"since"`
}

var desktops = []string{"gnome-session", "startxfce4", "startplasma-x11", "mate-session", "xterm"} // session.sh와 같은 순서

func (m *Manager) Status() Status {
	st := Status{Sessions: m.Sessions()}
	_, err := m.LookPath("Xvnc")
	st.Xvnc = err == nil
	_, err = m.LookPath("xauth")
	st.Xauth = err == nil
	for _, d := range desktops {
		if _, err := m.LookPath(d); err == nil {
			st.Desktop = d
			break
		}
	}
	return st
}

// Sessions는 떠 있는 세션 목록이다 (소켓이 있는 것만, 계정 이름순).
func (m *Manager) Sessions() []Session {
	out := []Session{}
	entries, err := os.ReadDir(m.RunDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		account, ok := strings.CutPrefix(e.Name(), unitPrefix)
		if !ok || !e.IsDir() || !ValidAccount(account) {
			continue
		}
		fi, err := os.Stat(m.Socket(account))
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			continue
		}
		out = append(out, Session{Account: account, Since: fi.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out
}

func (m *Manager) running(account string) bool {
	fi, err := os.Stat(m.Socket(account))
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// 세션 스크립트가 남기는 실패 이유 → 사람에게 보여 줄 말
var reasons = map[string]string{
	"no-xvnc":      "이 서버에 Xvnc가 없습니다 (tigervnc-server를 설치하세요)",
	"no-xauth":     "이 서버에 xauth가 없습니다 (xauth 패키지를 설치하세요)",
	"no-display":   "빈 화면 번호가 없습니다",
	"xauth":        "X 접속 쿠키를 만들지 못했습니다",
	"xvnc-exit":    "Xvnc가 시작하자마자 끝났습니다",
	"xvnc-timeout": "Xvnc가 시간 안에 뜨지 않았습니다",
	"no-session":   "화면에 띄울 데스크톱이 없습니다 (xfce 같은 데스크톱이나 xterm을 설치하세요)",
}

func (m *Manager) failure(account string) string {
	b, err := os.ReadFile(filepath.Join(m.dir(account), "error"))
	if err != nil {
		return ""
	}
	code := strings.TrimSpace(string(b))
	if r, ok := reasons[code]; ok {
		return r
	}
	return "화면 세션을 시작하지 못했습니다"
}

// Ensure는 account의 화면 세션이 없으면 만들고 소켓이 뜰 때까지 기다린다. 이미 있으면 그대로 둔다.
// geometry는 새로 만들 때의 화면 크기다 ("1600x900", 빈 값이면 기본).
func (m *Manager) Ensure(account, geometry string) error {
	if !ValidAccount(account) {
		return errors.New("잘못된 계정 이름")
	}
	if geometry != "" && !geometryRe.MatchString(geometry) {
		return errors.New("잘못된 화면 크기")
	}
	if m.running(account) {
		return nil
	}
	if _, err := m.LookPath("Xvnc"); err != nil {
		return errors.New(reasons["no-xvnc"])
	}
	if m.Self != "" {
		if account != m.Self {
			return errors.New("root가 아닌 Agent는 자기 계정의 화면만 열 수 있습니다")
		}
		_ = os.Remove(filepath.Join(m.dir(account), "error"))
		if err := m.Start(m.dir(account), geometry); err != nil {
			return fmt.Errorf("화면 세션 시작 실패: %v", err)
		}
		return m.waitUp(account)
	}
	unit := unitName(account)
	_, _ = m.Run("systemctl", "reset-failed", unit+".service") // 지난번에 실패한 유닛이 남아 있으면 같은 이름으로 못 만든다
	args := []string{"--quiet", "--collect", "--unit=" + unit, "--uid=" + account,
		"--description=Douve 원격 화면 (" + account + ")",
		"-p", "RuntimeDirectory=" + unit, "-p", "RuntimeDirectoryMode=0700",
		"-p", "WorkingDirectory=~",
		"-p", "SendSIGHUP=yes", "-p", "TimeoutStopSec=10s"}
	if geometry != "" {
		args = append(args, "--setenv=DOUVE_DESK_GEOMETRY="+geometry)
	}
	args = append(args, "--", "/bin/sh", "-c", sessionScript)
	if out, err := m.Run("systemd-run", args...); err != nil {
		return fmt.Errorf("화면 세션 시작 실패: %s", strings.TrimSpace(string(out)))
	}
	return m.waitUp(account)
}

func (m *Manager) waitUp(account string) error {
	deadline := m.Now().Add(startWait)
	for {
		if m.running(account) {
			return nil
		}
		if why := m.failure(account); why != "" && why != reasons["no-session"] {
			return errors.New(why)
		}
		if m.Now().After(deadline) {
			return errors.New(reasons["xvnc-timeout"])
		}
		time.Sleep(m.Poll)
	}
}

// Warning은 세션은 떴지만 알려야 할 문제다 (예: 띄울 데스크톱이 없어 빈 화면).
func (m *Manager) Warning(account string) string {
	if !ValidAccount(account) {
		return ""
	}
	return m.failure(account)
}

// Dial은 account 화면의 VNC 소켓에 붙는다 (인증 없는 RFB — 서명 확인은 호출자가 먼저 한다).
func (m *Manager) Dial(account string) (net.Conn, error) {
	if !ValidAccount(account) {
		return nil, errors.New("잘못된 계정 이름")
	}
	return net.DialTimeout("unix", m.Socket(account), 5*time.Second)
}

// Stop은 account의 화면 세션을 끝낸다 (그 안의 프로그램까지). 끝나기를 기다리지 않는다.
func (m *Manager) Stop(account string) error {
	if !ValidAccount(account) {
		return errors.New("잘못된 계정 이름")
	}
	if m.Self != "" { // 세션 스크립트와 그 자식들(프로세스 그룹)을 끝낸다
		b, err := os.ReadFile(filepath.Join(m.dir(account), "pid"))
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if account != m.Self || err != nil || pid <= 1 {
			return errors.New("끝낼 화면 세션이 없습니다")
		}
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		_ = os.Remove(m.Socket(account))
		return nil
	}
	if out, err := m.Run("systemctl", "stop", "--no-block", unitName(account)+".service"); err != nil {
		return fmt.Errorf("화면 세션 끝내기 실패: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
