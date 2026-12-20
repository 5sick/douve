// douve는 내 컴퓨터에서 쓰는 명령줄 도구다 (docs/douve-ssh.md).
//
//	douve login https://douve.example.com   브라우저에서 승인해 이 컴퓨터를 내 계정에 연결 (한 번)
//	douve ssh [계정@]서버 [ssh 인자…]        서버에 접속. 접속마다 브라우저에서 패스키로 승인한다
//	douve ssh --keep 10m [계정@]서버 …       승인한 연결을 마지막 사용 뒤 10분 두고 다음 douve ssh가 다시 쓴다 (윈도우 제외)
//	douve ssh --close [계정@]서버            --keep으로 둔 연결을 바로 끊는다
//	douve logout                             이 컴퓨터의 연결 정보를 지운다
//
// 접속마다 임시 키를 만들고, 그 키의 지문을 브라우저 승인 화면에서 확인한 뒤 패스키로 서명한다.
// 서버(Agent)가 그 서명을 직접 확인하고 이 접속에만 쓰는 sshd를 띄운다. 22번 포트는 쓰지 않는다.
// SSH 자체는 OpenSSH 클라이언트(ssh)가 하고, 이 도구는 통로(ProxyCommand)만 맡는다.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/5sick/douve/internal/version"
)

var korean = func() bool {
	for _, k := range []string{"DOUVE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" {
			return strings.HasPrefix(v, "ko")
		}
	}
	return false
}()

func t(ko, en string) string {
	if korean {
		return ko
	}
	return en
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "douve: "+format+"\n", a...)
	os.Exit(1)
}

type config struct {
	Hub   string `json:"hub"`
	Token string `json:"token"`
	Email string `json:"email"`
}

func configDir() string {
	if d := os.Getenv("DOUVE_CONFIG_DIR"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		die("%v", err)
	}
	return filepath.Join(d, "douve")
}

func loadConfig() config {
	var c config
	b, err := os.ReadFile(filepath.Join(configDir(), "cli.json"))
	if err != nil || json.Unmarshal(b, &c) != nil || c.Hub == "" || c.Token == "" {
		die(t("먼저 연결하세요: douve login https://<Douve 주소>", "Connect first: douve login https://<your Douve address>"))
	}
	return c
}

func saveConfig(c config) error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(dir, "cli.json"), b, 0o600)
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

// call은 Hub API를 부른다. 오류면 Hub가 준 말을 그대로 돌려준다.
func call(hub, token, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequest(http.MethodPost, hub+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "douve/"+version.Version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if korean {
		req.Header.Set("Accept-Language", "ko")
	} else {
		req.Header.Set("Accept-Language", "en")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func normalizeHub(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		die(t("Douve 주소가 잘못되었습니다: %s", "Not a Douve address: %s"), raw)
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		die(t("https 주소가 필요합니다 (토큰이 평문으로 지나갑니다)", "An https address is required (the token would travel in clear text)"))
	}
	return u.Scheme + "://" + u.Host
}

func cmdLogin(args []string) {
	if len(args) != 1 {
		die(t("사용: douve login https://<Douve 주소>", "Usage: douve login https://<your Douve address>"))
	}
	hub := normalizeHub(args[0])
	host, _ := os.Hostname()
	var start struct {
		Poll, Code, URL string
		ExpiresIn       int `json:"expires_in"`
	}
	if err := call(hub, "", "/api/cli/login/start", map[string]string{"name": host}, &start); err != nil {
		die("%v", err)
	}
	fmt.Fprintf(os.Stderr, "%s\n\n  %s\n\n%s %s\n", t("로그인된 브라우저에서 이 주소를 열어 연결을 승인하세요:", "Open this address in a browser where you are signed in and approve:"),
		start.URL, t("화면의 코드가 이것과 같은지 확인하세요:", "Check that the page shows this code:"), start.Code)
	deadline := time.Now().Add(time.Duration(start.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		var res struct{ Status, Token, Email string }
		if err := call(hub, "", "/api/cli/login/poll", map[string]string{"poll": start.Poll}, &res); err != nil {
			die("%v", err)
		}
		if res.Status == "ok" {
			if err := saveConfig(config{Hub: hub, Token: res.Token, Email: res.Email}); err != nil {
				die("%v", err)
			}
			fmt.Fprintf(os.Stderr, "%s %s\n", t("연결했습니다:", "Connected as"), res.Email)
			return
		}
	}
	die(t("시간 안에 승인되지 않았습니다", "Not approved in time"))
}

// newKey는 이 접속에만 쓰는 ed25519 키를 dir에 만든다 (개인키는 이 컴퓨터를 떠나지 않고, 접속이 끝나면 지운다).
func newKey(dir string) (keyPath, publicKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", "", err
	}
	keyPath = filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return keyPath, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))), nil
}

// keepMax는 --keep의 상한이다. 연결을 오래 둘수록 같은 계정의 다른 프로그램이 승인 없이 쓸 수 있는 시간이 길어진다.
const keepMax = time.Hour

type sshOpts struct {
	keep  time.Duration // 0이면 예전처럼 접속 하나에 승인 하나
	close bool
	rest  []string // [계정@]서버 [ssh 인자…]
}

// parseSSHArgs는 서버 이름 앞의 douve 옵션(--keep, --close)을 읽는다. 서버 이름 뒤는 모두 ssh 인자다.
// DOUVE_SSH_KEEP 환경 변수가 있으면 --keep의 기본값이 된다 (--keep 0으로 끌 수 있다).
func parseSSHArgs(args []string, env string) (sshOpts, error) {
	var o sshOpts
	if env != "" {
		d, err := parseKeep(env)
		if err != nil {
			return o, fmt.Errorf("DOUVE_SSH_KEEP: %w", err)
		}
		o.keep = d
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		a := args[0]
		switch {
		case a == "--close":
			o.close = true
			args = args[1:]
		case a == "--keep":
			if len(args) < 2 {
				return o, errors.New(t("--keep 뒤에 시간이 필요합니다 (예: --keep 10m)", "--keep needs a duration (e.g. --keep 10m)"))
			}
			d, err := parseKeep(args[1])
			if err != nil {
				return o, err
			}
			o.keep, args = d, args[2:]
		case strings.HasPrefix(a, "--keep="):
			d, err := parseKeep(strings.TrimPrefix(a, "--keep="))
			if err != nil {
				return o, err
			}
			o.keep, args = d, args[1:]
		default:
			return o, fmt.Errorf(t("모르는 옵션: %s (ssh 옵션은 서버 이름 뒤에 씁니다)", "Unknown option: %s (put ssh options after the server name)"), a)
		}
	}
	if len(args) < 1 {
		return o, errors.New(t("사용: douve ssh [--keep 10m] [--close] [계정@]서버 [ssh 인자…]", "Usage: douve ssh [--keep 10m] [--close] [account@]server [ssh arguments…]"))
	}
	if o.close && len(args) > 1 {
		return o, errors.New(t("--close에는 서버 이름만 씁니다", "--close takes only the server name"))
	}
	o.rest = args
	return o, nil
}

func parseKeep(v string) (time.Duration, error) {
	if v == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf(t("시간 형식이 잘못되었습니다: %s (예: 10m, 30s, 1h)", "Bad duration: %s (e.g. 10m, 30s, 1h)"), v)
	}
	if d > 0 && d < time.Second {
		d = time.Second
	}
	if d > keepMax {
		return 0, fmt.Errorf(t("--keep은 최대 %s입니다", "--keep is at most %s"), keepMax)
	}
	return d, nil
}

// controlPath는 Douve 주소·계정·서버마다 하나인 OpenSSH 제어 소켓 경로다. dir은 0700이어야 한다.
// ssh는 ControlPath의 %를 토큰으로 읽으므로 %%로 바꾼다.
func controlPath(dir, hub, account, server string) string {
	h := sha256.Sum256([]byte(hub + "\x00" + account + "\x00" + server))
	return strings.ReplaceAll(filepath.Join(dir, hex.EncodeToString(h[:8])), "%", "%%")
}

// muxDir는 제어 소켓을 둘 폴더를 만들고 나만 들어갈 수 있게 한다 (같은 계정의 프로그램은 막지 못한다).
func muxDir() (string, error) {
	dir := filepath.Join(configDir(), "mux")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// muxAlive는 제어 소켓 뒤에 승인된 연결이 살아 있는지 ssh에게 묻는다.
func muxAlive(ctl string) bool {
	cmd := exec.Command("ssh", "-o", "ControlPath="+ctl, "-O", "check", "douve")
	return cmd.Run() == nil
}

// muxClientArgs는 살아 있는 연결을 다시 쓰는 ssh 인자다. 그사이 연결이 끊겼으면 ssh가 새로 접속하려 하는데,
// ProxyCommand=false로 22번 포트나 다른 길로 나가지 않고 실패하게 한다.
func muxClientArgs(ctl, account, server string) []string {
	return []string{"-o", "ControlPath=" + ctl, "-o", "ControlMaster=no", "-o", "ProxyCommand=false",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no", "-o", "ForwardAgent=no", "-l", account, server}
}

// muxMasterArgs는 새로 승인받는 연결을 마지막 사용 뒤 keep 동안 두게 하는 ssh 인자다.
func muxMasterArgs(ctl string, keep time.Duration) []string {
	return []string{"-o", "ControlMaster=auto", "-o", "ControlPath=" + ctl,
		"-o", fmt.Sprintf("ControlPersist=%d", int(keep/time.Second)), "-o", "ServerAliveInterval=30"}
}

// closeKept는 --keep으로 둔 연결을 모두 끊는다 (douve logout).
func closeKept() {
	if runtime.GOOS == "windows" {
		return
	}
	ents, err := os.ReadDir(filepath.Join(configDir(), "mux"))
	if err != nil {
		return
	}
	for _, e := range ents {
		ctl := strings.ReplaceAll(filepath.Join(configDir(), "mux", e.Name()), "%", "%%")
		_ = exec.Command("ssh", "-o", "ControlPath="+ctl, "-O", "exit", "douve").Run()
	}
}

func runSSH(args []string) {
	cmd := exec.Command("ssh", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl+C는 ssh와 그 안의 프로그램이 받는다
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		die("%v", err)
	}
}

func cmdSSH(args []string) {
	o, err := parseSSHArgs(args, os.Getenv("DOUVE_SSH_KEEP"))
	if err != nil {
		die("%v", err)
	}
	args = o.rest
	if runtime.GOOS == "windows" && (o.keep > 0 || o.close) {
		if o.close {
			die(t("윈도우 OpenSSH는 연결 다시 쓰기를 지원하지 않습니다", "Windows OpenSSH does not support reusing connections"))
		}
		fmt.Fprintln(os.Stderr, t("윈도우 OpenSSH는 연결 다시 쓰기를 지원하지 않아 --keep 없이 접속합니다",
			"Windows OpenSSH does not support reusing connections; connecting without --keep"))
		o.keep = 0
	}
	c := loadConfig()
	account, server, found := strings.Cut(args[0], "@")
	if !found {
		server, account = account, ""
		if u, err := user.Current(); err == nil {
			account = u.Username
			if i := strings.LastIndexAny(account, `\/`); i >= 0 { // Windows의 DOMAIN\user
				account = account[i+1:]
			}
		}
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		die(t("ssh(OpenSSH 클라이언트)가 필요합니다", "ssh (the OpenSSH client) is required"))
	}
	ctl := ""
	if o.keep > 0 || o.close {
		md, err := muxDir()
		if err != nil {
			die("%v", err)
		}
		ctl = controlPath(md, c.Hub, account, server)
		if len(ctl) > 90 { // 유닉스 소켓 경로 한도(맥 104바이트)에 ssh가 붙이는 임시 접미사 몫을 남긴다
			die(t("설정 폴더 경로가 길어 연결을 둘 수 없습니다. DOUVE_CONFIG_DIR을 짧은 경로로 정하세요",
				"The config folder path is too long to keep connections. Set DOUVE_CONFIG_DIR to a shorter path"))
		}
	}
	if o.close {
		if !muxAlive(ctl) {
			fmt.Fprintln(os.Stderr, t("둔 연결이 없습니다", "No kept connection"))
			return
		}
		if err := exec.Command("ssh", "-o", "ControlPath="+ctl, "-O", "exit", "douve").Run(); err != nil {
			die("%v", err)
		}
		fmt.Fprintln(os.Stderr, t("둔 연결을 끊었습니다", "Closed the kept connection"))
		return
	}
	if o.keep > 0 && muxAlive(ctl) {
		fmt.Fprintf(os.Stderr, "%s\n", fmt.Sprintf(t("이미 승인한 연결을 다시 씁니다 (끊기: douve ssh --close %s)", "Reusing the connection you already approved (to close: douve ssh --close %s)"), args[0]))
		runSSH(append(muxClientArgs(ctl, account, server), args[1:]...))
		return
	}
	dir, err := os.MkdirTemp("", "douve-ssh-")
	if err != nil {
		die("%v", err)
	}
	defer os.RemoveAll(dir)
	keyPath, pub, err := newKey(dir)
	if err != nil {
		os.RemoveAll(dir)
		die("%v", err)
	}
	var req struct {
		ID, URL, Node, User, Fingerprint string
		NodeID                           int64 `json:"node_id"`
	}
	if err := call(c.Hub, c.Token, "/api/ssh/request", map[string]string{"node": server, "user": account, "public_key": pub}, &req); err != nil {
		os.RemoveAll(dir)
		die("%v", err)
	}
	fmt.Fprintf(os.Stderr, "%s\n\n  %s\n\n%s %s@%s   %s %s\n", t("브라우저에서 이 주소를 열어 패스키로 승인하세요:", "Open this address in your browser and approve with your passkey:"),
		req.URL, t("접속:", "Connecting to"), req.User, req.Node, t("키 지문:", "key fingerprint:"), req.Fingerprint)
	exe, err := os.Executable()
	if err != nil {
		os.RemoveAll(dir)
		die("%v", err)
	}
	hubHost := strings.NewReplacer(":", "-", "/", "").Replace(strings.SplitN(c.Hub, "://", 2)[1])
	sshArgs := []string{
		"-o", "ProxyCommand=" + quote(exe) + " proxy " + req.ID,
		"-o", "IdentityFile=" + keyPath, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		// Hub가 알려 주는 호스트 키는 믿지 않는다: 처음 접속에서 이 컴퓨터에 고정하고, 바뀌면 ssh가 거부한다
		"-o", fmt.Sprintf("HostKeyAlias=douve-%s-%d", hubHost, req.NodeID),
		"-o", "UserKnownHostsFile=" + filepath.Join(configDir(), "known_hosts"), "-o", "StrictHostKeyChecking=accept-new",
		"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "ForwardAgent=no",
		"-l", req.User, req.Node,
	}
	if o.keep > 0 {
		// 임시 키는 인증에만 쓰므로 둔 연결이 있어도 접속이 끝나면 지운다
		sshArgs = append(muxMasterArgs(ctl, o.keep), sshArgs...)
		fmt.Fprintf(os.Stderr, "%s\n", fmt.Sprintf(t("승인하면 이 연결을 마지막 사용 뒤 %s 둡니다. 그동안 이 컴퓨터의 같은 계정 프로그램은 승인 없이 이 서버에 들어갈 수 있습니다.",
			"Once approved, this connection is kept for %s after last use. Meanwhile, programs running as you on this computer can reach this server without approval."), o.keep))
	}
	cmd := exec.Command("ssh", append(sshArgs, args[1:]...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl+C는 ssh와 그 안의 프로그램이 받는다
	err = cmd.Run()
	os.RemoveAll(dir)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		die("%v", err)
	}
}

// quote는 ProxyCommand 안에 넣을 경로를 감싼다 (ssh가 셸로 실행한다).
func quote(s string) string {
	if !strings.ContainsAny(s, " \t'\"\\$`") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cmdProxy는 ssh의 ProxyCommand다: 승인을 기다렸다가 표준 입출력을 Hub의 통로와 잇는다.
func cmdProxy(args []string) {
	if len(args) != 1 {
		die("proxy: 요청 id가 필요합니다")
	}
	c := loadConfig()
	ws := "ws" + strings.TrimPrefix(c.Hub, "http") + "/api/ssh/stream?id=" + url.QueryEscape(args[0])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialCtx, dialCancel := context.WithTimeout(ctx, 20*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, ws, &websocket.DialOptions{HTTPHeader: http.Header{
		"Authorization": {"Bearer " + c.Token}, "User-Agent": {"douve/" + version.Version}}})
	dialCancel()
	if err != nil {
		if resp != nil && resp.Body != nil {
			var e struct {
				Error string `json:"error"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e) == nil && e.Error != "" {
				die("%s", e.Error)
			}
		}
		die("%v", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	// 첫 메시지: 승인되고 서버가 이어지면 ready, 아니면 이유
	typ, data, err := conn.Read(ctx)
	if err != nil {
		die(t("승인을 기다리다 끊겼습니다: %v", "Disconnected while waiting for approval: %v"), err)
	}
	var st struct{ T, Error string }
	if typ != websocket.MessageText || json.Unmarshal(data, &st) != nil || st.T != "ready" {
		if st.Error == "" {
			st.Error = t("접속하지 못했습니다", "Could not connect")
		}
		die("%s", st.Error)
	}
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if conn.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		cancel()
	}()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if typ == websocket.MessageBinary {
			if _, err := os.Stdout.Write(data); err != nil {
				return
			}
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, t("사용: douve login <주소> | douve ssh [--keep 10m] [--close] [계정@]서버 [ssh 인자…] | douve logout | douve version",
			"Usage: douve login <address> | douve ssh [--keep 10m] [--close] [account@]server [ssh arguments…] | douve logout | douve version"))
		os.Exit(2)
	}
	switch os.Args[1] {
	case "login":
		cmdLogin(os.Args[2:])
	case "ssh":
		cmdSSH(os.Args[2:])
	case "proxy":
		cmdProxy(os.Args[2:])
	case "logout":
		_ = os.Remove(filepath.Join(configDir(), "cli.json"))
		closeKept()
		fmt.Fprintln(os.Stderr, t("이 컴퓨터의 연결 정보를 지웠습니다. Douve 계정 화면에서도 연결을 끊으세요.",
			"Removed this computer's connection. Also disconnect it on your Douve account page."))
	case "version", "--version":
		fmt.Println("douve " + version.Version)
	default:
		die(t("모르는 명령: %s", "Unknown command: %s"), os.Args[1])
	}
}
