// douve는 내 컴퓨터에서 쓰는 명령줄 도구다 (docs/douve-ssh.md).
//
//	douve login https://douve.example.com   브라우저에서 승인해 이 컴퓨터를 내 계정에 연결 (한 번)
//	douve ssh [계정@]서버 [ssh 인자…]        서버에 접속. 접속마다 브라우저에서 패스키로 승인한다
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

func cmdSSH(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		die(t("사용: douve ssh [계정@]서버 [ssh 인자…]", "Usage: douve ssh [account@]server [ssh arguments…]"))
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
		fmt.Fprintln(os.Stderr, t("사용: douve login <주소> | douve ssh [계정@]서버 [ssh 인자…] | douve logout | douve version",
			"Usage: douve login <address> | douve ssh [account@]server [ssh arguments…] | douve logout | douve version"))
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
		fmt.Fprintln(os.Stderr, t("이 컴퓨터의 연결 정보를 지웠습니다. Douve 계정 화면에서도 연결을 끊으세요.",
			"Removed this computer's connection. Also disconnect it on your Douve account page."))
	case "version", "--version":
		fmt.Println("douve " + version.Version)
	default:
		die(t("모르는 명령: %s", "Unknown command: %s"), os.Args[1])
	}
}
