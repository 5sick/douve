package main

// douve-hub update: 서명된 릴리스로 이 서버의 Hub와 서버 추가용 Agent 파일을 바꾼다 (root).
//
// 순서: 서명 확인(공식 릴리스 키 + 설정의 release_keys + 설치 때 준 키) → 낮은 판 거절 → 받은 Hub가 실행되는지 확인
// → DB 백업(/var/lib/douve/backups/pre-update-…) → 지금 판을 .prev로 보관 → 교체 → 다시 시작
// → 1분 안에 새 판으로 응답하는지 확인. 실패하면 이전 Hub·Agent 파일·유닛으로 되돌리고
// (새 Hub가 한 번이라도 떴으면 DB도 백업으로) 다시 시작한다.
// 자동 갱신·웹 버튼은 없다: Hub는 DynamicUser로 돌아 자기 실행 파일을 바꿀 수 없다.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/release"
	"github.com/5sick/douve/internal/sign"
)

const updateUse = "사용: sudo douve-hub update [--check] [--from 폴더] [--yes] [--force] [--trusted-key 파일] [--config /etc/douve/hub.json]\n" +
	"  최신 공식 릴리스를 받아 서명을 확인하고 Hub와 서버 추가용 Agent 파일을 바꿉니다.\n" +
	"  DB를 먼저 백업하고, 새 판이 1분 안에 응답하지 않으면 이전 판과 백업으로 되돌립니다.\n" +
	"  --check        새 판이 있는지만 보기\n" +
	"  --from 폴더    인터넷 없이: 릴리스 파일(douve-hub-linux-*, douve-agent-linux-*, SHA256SUMS, SHA256SUMS.minisig, VERSION)을 둔 폴더\n" +
	"  --yes          묻지 않고 진행\n" +
	"  --force        같은 판이어도 다시 설치\n" +
	"  --trusted-key  공식 키 말고도 믿을 릴리스 서명 공개키 파일 (직접 빌드한 릴리스)\n" +
	"  --release 주소 릴리스 주소 (기본 GitHub 최신 릴리스)\n"

// agentFiles는 Hub가 서버 추가·Agent 갱신 때 내려 주는 파일이다 (설치기·install-hub.sh와 같은 목록).
var agentFiles = []string{"douve-agent-linux-amd64", "douve-agent-linux-arm64", "SHA256SUMS", "SHA256SUMS.minisig", "VERSION"}

type updater struct {
	out        io.Writer
	in         *bufio.Reader
	cfgPath    string
	hubPath    string // /usr/local/bin/douve-hub
	agentDir   string // 비우면 설정의 agent_dir (기본 /usr/local/share/douve/agent)
	unitPath   string // /etc/systemd/system/douve-hub.service
	agentKeys  string // 설치 때 --trusted-key로 준 키 (/etc/douve-agent/trusted-keys)
	arch       string
	from       string
	url        string
	trustedKey string
	check      bool
	force      bool
	yes        bool
	wait       time.Duration // 다시 시작한 뒤 새 판 응답을 기다리는 시간
	systemctl  func(args ...string) error
	health     func(ctx context.Context, cfg *config.Config) (string, error)
}

func runUpdate(args []string) int {
	o, pos, ok := parseArgs(args, map[string]bool{"--check": true, "--yes": true, "--force": true}, updateUse)
	if !ok {
		return 0
	}
	if len(pos) > 0 {
		fmt.Fprint(os.Stderr, T(updateUse))
		return 2
	}
	// --root: 시험용 (E2E). 시스템 경로 앞에 붙인다. 사용법에는 없다.
	root := o["--root"]
	at := func(p string) string { return filepath.Join("/", root, p) }
	// 패키지로 설치한 Hub는 패키지 관리자가 파일을 맡는다
	if exe, err := os.Executable(); err == nil && root == "" && strings.HasPrefix(exe, "/usr/bin/") {
		fmt.Fprintln(os.Stderr, T(debMessage))
		return 1
	}
	if _, err := os.Stat(at("/usr/local/bin/douve-hub")); err != nil {
		if _, err2 := os.Stat(at("/usr/bin/douve-hub")); err2 == nil {
			fmt.Fprintln(os.Stderr, T(debMessage))
			return 1
		}
	}
	if o["--check"] == "" && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, T("root 권한이 필요합니다 (sudo douve-hub update)"))
		return 1
	}
	if _, err := exec.LookPath("systemctl"); err != nil && o["--check"] == "" {
		fmt.Fprintln(os.Stderr, T("systemd가 필요합니다"))
		return 1
	}
	in := bufio.NewReader(os.Stdin)
	if tty, err := os.Open("/dev/tty"); err == nil {
		defer tty.Close()
		in = bufio.NewReader(tty)
	}
	u := &updater{
		out: os.Stdout, in: in, cfgPath: configPath(o),
		hubPath:  at("/usr/local/bin/douve-hub"),
		unitPath: at("/etc/systemd/system/douve-hub.service"), agentKeys: at("/etc/douve-agent/trusted-keys"),
		arch: runtime.GOARCH, from: o["--from"], url: o["--release"], trustedKey: o["--trusted-key"],
		check: o["--check"] != "", force: o["--force"] != "", yes: o["--yes"] != "",
		wait:      updateWait(o["--wait"]),
		systemctl: func(a ...string) error { _, err := runCmd("systemctl", a...); return err },
		health:    hubHealth,
	}
	if err := u.run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, T(err.Error()))
		return 1
	}
	return 0
}

// updateWait: 새 판 응답을 기다리는 시간 (기본 1분; --wait 초는 시험용, 사용법에는 없다)
func updateWait(v string) time.Duration {
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return time.Minute
}

const debMessage = "패키지(.deb)로 설치한 Hub입니다. 릴리스의 새 .deb로 갱신하세요: sudo apt install ./douve-hub_<판>_<arch>.deb"

func (u *updater) say(s string) { fmt.Fprintln(u.out, T(s)) }

// runCmd는 명령을 돌리고 실패하면 출력을 붙인 오류를 돌려준다.
func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return string(out), fmt.Errorf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, msg)
	}
	return string(out), nil
}

// hubVersion은 실행 파일이 말하는 판이다 ("douve-hub v0.4.0").
func hubVersion(bin string) (string, error) {
	out, err := runCmd(bin, "--version")
	if err != nil {
		return "", err
	}
	f := strings.Fields(out)
	if len(f) < 2 || f[0] != "douve-hub" {
		return "", errors.New("douve-hub --version 출력을 알 수 없습니다: " + strings.TrimSpace(out))
	}
	return f[1], nil
}

// keys: 공식 키 + 설정의 release_keys + 설치 때 준 키 + --trusted-key
func (u *updater) keys(cfg *config.Config) ([]sign.PublicKey, error) {
	keys := sign.OfficialKeys()
	for _, k := range cfg.ReleaseKeys {
		if p, err := sign.ParsePublicKey(k); err == nil {
			keys = append(keys, p)
		}
	}
	if u.agentKeys != "" {
		if _, err := os.Stat(u.agentKeys); err == nil {
			if ks, err := release.ReadKeys(u.agentKeys); err == nil {
				keys = append(keys, ks...)
			}
		}
	}
	if u.trustedKey != "" {
		ks, err := release.ReadKeys(u.trustedKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, ks...)
	}
	return keys, nil
}

func (u *updater) confirm(q string) bool {
	if u.yes {
		return true
	}
	fmt.Fprint(u.out, T(q)+" [Y/n] ")
	line, err := u.in.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(u.out)
		return false
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "" || a == "y" || a == "yes" || a == "예" || a == "네"
}

func (u *updater) run(ctx context.Context) error {
	cfg, err := config.Load(u.cfgPath)
	if err != nil {
		return err
	}
	if u.agentDir == "" {
		u.agentDir = cfg.AgentDir
	}
	cur, err := hubVersion(u.hubPath)
	if err != nil {
		return err
	}
	keys, err := u.keys(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "douve-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	dl := filepath.Join(tmp, "release")
	if err := os.Mkdir(dl, 0o700); err != nil {
		return err
	}
	if u.from == "" {
		u.say("최신 릴리스 확인 중…")
	}
	rel, err := release.Open(ctx, release.Options{From: u.from, URL: u.url, Keys: keys, Dir: dl, T: T})
	if err != nil {
		return err
	}
	next := rel.Version
	if next == "" {
		return errors.New("릴리스 서명에 판이 적혀 있지 않습니다")
	}
	u.say("지금 판 " + cur + ", 릴리스 판 " + next + " (서명 확인됨)")
	older, newer := sign.Older(next, cur), sign.Older(cur, next)
	switch {
	case u.check:
		switch {
		case cur == next:
			u.say("이미 최신 판입니다.")
		case older:
			u.say("릴리스 판이 지금 판보다 낮습니다. 바꿀 것이 없습니다.")
		default:
			u.say("새 판이 있습니다. 갱신: sudo douve-hub update")
		}
		return nil
	case cur == next && !u.force:
		u.say("이미 최신 판입니다. (같은 판을 다시 설치하려면 --force)")
		return nil
	case older:
		return errors.New("릴리스 판(" + next + ")이 지금 판(" + cur + ")보다 낮아 바꾸지 않습니다. 이전 판으로 돌아가려면 docs/deploy.md의 되돌리기를 보세요")
	case cur != next && !newer:
		u.say("지금 판(" + cur + ")은 릴리스 판과 비교할 수 없습니다 (직접 빌드한 판). 릴리스 판으로 바꿉니다.")
	}
	if !u.confirm("Hub를 " + next + "(으)로 갱신할까요? (DB를 먼저 백업하고, 갱신 중 Hub가 잠깐 멈춥니다)") {
		return errors.New("취소했습니다")
	}

	// 1. 받기 (체크섬 확인)
	hubName := "douve-hub-linux-" + u.arch
	names := append([]string{hubName}, agentFiles...)
	cliDir := filepath.Join(u.agentDir, "cli")
	var cli []string
	if st, err := os.Stat(cliDir); err == nil && st.IsDir() {
		for n := range rel.Sums {
			if strings.HasPrefix(n, "douve-linux-") || strings.HasPrefix(n, "douve-darwin-") || strings.HasPrefix(n, "douve-windows-") {
				cli = append(cli, n)
			}
		}
	}
	for _, n := range names {
		if n == "SHA256SUMS" || n == "SHA256SUMS.minisig" {
			continue // Open이 받아 확인했다
		}
		if _, err := rel.Get(ctx, n); err != nil {
			return err
		}
		u.say("  " + n + " ✓")
	}
	var gotCLI []string
	for _, n := range cli {
		if _, err := rel.Get(ctx, n); err != nil {
			u.say("  " + n + ": 받지 못해 지금 것을 그대로 둡니다")
			continue
		}
		gotCLI = append(gotCLI, n)
	}

	// 2. 받은 Hub가 이 서버에서 실행되고 서명된 판인지
	staged := u.hubPath + ".new"
	if err := copyFile(rel.Path(hubName), staged, 0o755); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			os.Remove(staged)
		}
	}()
	if v, err := hubVersion(staged); err != nil {
		return errors.New("받은 Hub를 이 서버에서 실행할 수 없습니다: " + err.Error())
	} else if v != next {
		return errors.New("받은 Hub의 판(" + v + ")이 서명된 판(" + next + ")과 다릅니다")
	}

	// 3. DB 백업
	backup := ""
	if _, err := os.Stat(cfg.DatabasePath); err == nil {
		dir := filepath.Join(filepath.Dir(cfg.DatabasePath), "backups")
		if err := backupDir(dir); err != nil {
			return err
		}
		backup = filepath.Join(dir, "pre-update-"+safeName(cur)+"-"+time.Now().UTC().Format("20060102-150405")+".backup")
		if _, err := runCmd(u.hubPath, "backup", "--config", u.cfgPath, "--output", backup); err != nil {
			return errors.New("DB 백업 실패 — 갱신하지 않았습니다: " + err.Error())
		}
		u.say("DB 백업: " + backup)
	} else {
		u.say("DB 파일(" + cfg.DatabasePath + ")이 없어 백업을 건너뜁니다")
	}

	// 4. 되돌리기용 보관: 이번 갱신용(임시) + 다음에 손으로 되돌릴 .prev(판이 바뀔 때만)
	keep := filepath.Join(tmp, "keep")
	if err := os.Mkdir(keep, 0o700); err != nil {
		return err
	}
	if err := copyFile(u.hubPath, filepath.Join(keep, "douve-hub"), 0o755); err != nil {
		return err
	}
	hadAgent := false
	if st, err := os.Stat(u.agentDir); err == nil && st.IsDir() {
		hadAgent = true
		if err := copyDir(u.agentDir, filepath.Join(keep, "agent")); err != nil {
			return err
		}
	}
	unit, unitErr := os.ReadFile(u.unitPath)
	if cur != next {
		if err := copyFile(u.hubPath, u.hubPath+".prev", 0o755); err != nil {
			return err
		}
		if hadAgent {
			os.RemoveAll(u.agentDir + ".prev")
			if err := copyDir(u.agentDir, u.agentDir+".prev"); err != nil {
				return err
			}
		}
		u.say("되돌리기용 보관: " + u.hubPath + ".prev, " + u.agentDir + ".prev (" + cur + ")")
	}

	// 5. 교체하고 다시 시작
	started := false
	fail := func(why error) error {
		return u.rollback(ctx, cfg, why, keep, hadAgent, unit, unitErr == nil, backup, started, cur)
	}
	if err := os.Rename(staged, u.hubPath); err != nil {
		return fail(err)
	}
	committed = true
	relabel(u.hubPath)
	if err := os.MkdirAll(u.agentDir, 0o755); err != nil {
		return fail(err)
	}
	for _, f := range agentFiles {
		if err := installCopy(rel.Path(f), filepath.Join(u.agentDir, f), 0o644); err != nil {
			return fail(err)
		}
	}
	for _, f := range gotCLI {
		if err := installCopy(rel.Path(f), filepath.Join(cliDir, f), 0o644); err != nil {
			return fail(err)
		}
	}
	if unitErr == nil { // 유닛도 새 판 것으로 (보안 설정이 바뀔 수 있다)
		if _, err := runCmd(u.hubPath, "install-service", "--output", u.unitPath, "--bin", u.hubPath); err != nil {
			return fail(err)
		}
		if err := u.systemctl("daemon-reload"); err != nil {
			return fail(err)
		}
	}
	u.say("Hub 다시 시작…")
	started = true
	if err := u.systemctl("restart", "douve-hub"); err != nil {
		return fail(err)
	}
	if err := u.waitVersion(ctx, cfg, next); err != nil {
		return fail(err)
	}
	u.say("갱신했습니다: " + cur + " → " + next + ". 서버들의 Agent는 Hub가 차례로 갱신합니다 (서버 화면).")
	if backup != "" {
		u.say("(문제가 있으면 이전 판: " + u.hubPath + ".prev, DB 백업: " + backup + ")")
	}
	return nil
}

// waitVersion은 Hub가 want 판으로 응답할 때까지 기다린다.
func (u *updater) waitVersion(ctx context.Context, cfg *config.Config, want string) error {
	deadline := time.Now().Add(u.wait)
	var last error
	for {
		v, err := u.health(ctx, cfg)
		if err == nil && v == want {
			return nil
		}
		if err == nil {
			err = errors.New("응답한 판이 " + v + "입니다")
		}
		last = err
		if !time.Now().Before(deadline) {
			return errors.New("Hub가 " + want + "(으)로 응답하지 않습니다 (journalctl -u douve-hub): " + last.Error())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// rollback은 이전 Hub·Agent 파일·유닛으로 되돌린다. 새 Hub가 한 번이라도 떴으면 DB도 백업으로 (DB를 바꿨을 수 있다).
func (u *updater) rollback(ctx context.Context, cfg *config.Config, why error, keep string, hadAgent bool,
	unit []byte, hadUnit bool, backup string, started bool, cur string) error {
	u.say("갱신 실패: " + T(why.Error()))
	u.say("이전 판(" + cur + ")으로 되돌립니다…")
	var errs []string
	note := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if started {
		_ = u.systemctl("stop", "douve-hub")
	}
	note(installCopy(filepath.Join(keep, "douve-hub"), u.hubPath, 0o755))
	if hadAgent {
		tmp := u.agentDir + ".restore"
		os.RemoveAll(tmp)
		if err := copyDir(filepath.Join(keep, "agent"), tmp); err != nil {
			note(err)
		} else {
			os.RemoveAll(u.agentDir)
			note(os.Rename(tmp, u.agentDir))
		}
	}
	if hadUnit {
		cur, _ := os.ReadFile(u.unitPath)
		if string(cur) != string(unit) {
			note(os.WriteFile(u.unitPath, unit, 0o644))
			note(u.systemctl("daemon-reload"))
		}
	}
	if started && backup != "" {
		if _, err := runCmd(u.hubPath, "restore", backup, "--config", u.cfgPath, "--keep-config", "--force"); err != nil {
			note(err)
		} else {
			u.say("DB를 갱신 전 백업으로 되돌렸습니다 (" + backup + ")")
		}
	}
	if started {
		note(u.systemctl("restart", "douve-hub"))
		if len(errs) == 0 {
			note(u.waitVersion(ctx, cfg, cur))
		}
	}
	if len(errs) > 0 {
		return errors.New("되돌리기도 일부 실패했습니다. 확인하세요: " + strings.Join(errs, "; "))
	}
	return errors.New("갱신하지 못해 이전 판(" + cur + ")으로 되돌렸습니다: " + T(why.Error()))
}

// hubHealth는 설정의 수신 주소로 /healthz를 불러 판을 읽는다.
func hubHealth(ctx context.Context, cfg *config.Config) (string, error) {
	host := cfg.ListenAddress
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::", "[::]":
		host = "::1"
	}
	url := "http://" + net.JoinHostPort(host, strconv.Itoa(cfg.ListenPort)) + "/healthz"
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var v struct{ Version string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v); err != nil {
		return "", err
	}
	return v.Version, nil
}

// backupDir는 Hub(DynamicUser)도 자동 백업을 쓰는 폴더라, 없으면 상태 폴더와 같은 주인으로 만든다.
func backupDir(dir string) error {
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return nil
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Dir(dir)); err == nil {
		if s, ok := st.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			return os.Chown(dir, int(s.Uid), int(s.Gid))
		}
	}
	return nil
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, s)
}

func relabel(p string) {
	if _, err := exec.LookPath("restorecon"); err == nil {
		_, _ = runCmd("restorecon", p) // SELinux 레이블
	}
}

// copyFile은 src를 dst로 복사한다 (dst.tmp에 쓴 뒤 이름 바꾸기).
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// installCopy는 copyFile에 디렉터리 만들기와 SELinux 레이블을 더한 것이다.
func installCopy(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := copyFile(src, dst, mode); err != nil {
		return err
	}
	relabel(dst)
	return nil
}

// copyDir는 일반 파일·디렉터리만 복사한다 (권한 유지).
func copyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		switch {
		case info.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		case info.Mode().IsRegular():
			return copyFile(p, target, info.Mode().Perm())
		}
		return nil
	})
}
