package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strings"
	"time"
)

// 컨테이너 가리키기: root 컨테이너는 이름, 계정(rootless Podman) 컨테이너는 "계정/이름".
// 컨테이너 이름에는 "/"가 없으므로 계정마다 같은 이름이 있어도 섞이지 않는다.

var ownerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`) // apps.ValidOwner와 같다

// ValidOwner는 계정 백업으로 다룰 수 있는 계정 이름이다.
func ValidOwner(s string) bool { return ownerRe.MatchString(s) }

// Ref는 컨테이너를 가리키는 값이다 (Spec.Container, Docker 인터페이스의 container 인자).
func Ref(c Container) string {
	if c.Owner != "" {
		return c.Owner + "/" + c.Name
	}
	return c.Name
}

func splitRef(ref string) (owner, name string) {
	if o, n, ok := strings.Cut(ref, "/"); ok {
		return o, n
	}
	return "", ref
}

// CLI는 docker·podman 명령으로 하는 Docker다 (Agent 샌드박스 밖 도우미가 root로 쓴다).
// Engines는 컨테이너 Ref → 엔진(podman)이다. 없으면 docker. 두 명령은 여기서 쓰는 하위 명령·출력이 같다.
// 계정 컨테이너는 그 계정의 systemd 안에서 그 계정 권한으로 podman을 부른다 (systemd-run --machine=<계정>@ --user).
type CLI struct {
	Engines map[string]string
}

// NewCLI는 컨테이너 목록에서 엔진을 기억한 CLI다.
func NewCLI(cs []Container) CLI {
	m := map[string]string{}
	for _, c := range cs {
		if c.Engine == "podman" || c.Owner != "" {
			m[Ref(c)] = "podman"
		}
	}
	return CLI{Engines: m}
}

func (c CLI) bin(ref string) string {
	if owner, _ := splitRef(ref); owner != "" || c.Engines[ref] == "podman" {
		return "podman"
	}
	return "docker"
}

// command는 ref 컨테이너에 대한 명령이다. args는 컨테이너 이름(계정 없이)을 받아 인자를 만든다.
func (c CLI) command(ctx context.Context, ref string, args func(name string) []string) (*exec.Cmd, error) {
	owner, name := splitRef(ref)
	a := args(name)
	if owner == "" {
		return exec.CommandContext(ctx, c.bin(ref), a...), nil
	}
	if !ValidOwner(owner) {
		return nil, fmt.Errorf("잘못된 계정 이름: %q", owner)
	}
	if os.Geteuid() != 0 { // 개발·시험: 자기 계정만 직접
		if u, err := user.Current(); err != nil || u.Username != owner {
			return nil, fmt.Errorf("root가 아니면 자기 계정 컨테이너만: %s", owner)
		}
		return exec.CommandContext(ctx, "podman", a...), nil
	}
	return exec.CommandContext(ctx, "systemd-run", userArgs(owner, a)...), nil
}

// userArgs는 계정의 systemd 안에서 podman을 부르는 systemd-run 인자다.
func userArgs(owner string, podmanArgs []string) []string {
	return append([]string{"--machine=" + owner + "@", "--user", "--pipe", "--wait", "--quiet", "--collect", "--", "podman"}, podmanArgs...)
}

func (c CLI) Exec(ctx context.Context, container string, cmd []string) (string, error) {
	x, err := c.command(ctx, container, func(n string) []string { return append([]string{"exec", n}, cmd...) })
	if err != nil {
		return "", err
	}
	out, err := x.CombinedOutput()
	return string(out), err
}

func (c CLI) Copy(ctx context.Context, container, p string, fn func(io.Reader) error) error {
	cmd, err := c.command(ctx, container, func(n string) []string { return []string{"cp", n + ":" + p, "-"} })
	if err != nil {
		return err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	ferr := fn(r)
	_, _ = io.Copy(io.Discard, r)
	werr := cmd.Wait()
	if werr != nil {
		return fmt.Errorf("%s cp: %v %s", c.bin(container), werr, firstLine(stderr.String()))
	}
	return ferr
}

func (c CLI) Mounts(ctx context.Context, container string) ([]Mount, error) {
	cmd, err := c.command(ctx, container, func(n string) []string { return []string{"inspect", "-f", "{{json .Mounts}}", n} })
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s inspect: %v", c.bin(container), err)
	}
	var ms []Mount
	if err := json.Unmarshal(out, &ms); err != nil {
		return nil, fmt.Errorf("%s inspect 결과: %v", c.bin(container), err)
	}
	return ms, nil
}

func (c CLI) CopyIn(ctx context.Context, container string, tarStream io.Reader) error {
	cmd, err := c.command(ctx, container, func(n string) []string { return []string{"cp", "-a", "-", n + ":/"} })
	if err != nil {
		return err
	}
	cmd.Stdin = tarStream
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s cp: %v %s", c.bin(container), err, firstLine(string(out)))
	}
	return nil
}

func (c CLI) Stop(ctx context.Context, container string) error {
	return c.run(ctx, "stop", container)
}
func (c CLI) Start(ctx context.Context, container string) error {
	return c.run(ctx, "start", container)
}
func (c CLI) Restart(ctx context.Context, container string) error {
	return c.run(ctx, "restart", container)
}

// run: Podman의 멈추기·시작은 명령 대신 API 소켓으로 한다. `podman start`를 도우미(systemd-run 임시 유닛)나
// systemd-run --user 안에서 부르면 컨테이너를 지키는 conmon이 그 유닛에 남아 유닛이 끝나지 않는다
// (node2에서 확인: 컨테이너는 뜨지만 systemd-run이 90초 기다린 뒤 실패). API로 하면 Podman 서비스가 띄운다.
func (c CLI) run(ctx context.Context, op, container string) error {
	if c.bin(container) == "podman" {
		return podmanAPI(ctx, container, op)
	}
	return c.runCLI(ctx, op, container)
}

func (c CLI) runCLI(ctx context.Context, op, container string) error {
	cmd, err := c.command(ctx, container, func(n string) []string { return []string{op, n} })
	if err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %v %s", c.bin(container), op, err, firstLine(string(out)))
	}
	return nil
}

// podmanSocket은 Podman API 소켓이다: root는 /run/podman/podman.sock, 계정은 /run/user/<uid>/podman/podman.sock.
// 시험: DOUVE_TEST_PODMAN_SOCKET(root), DOUVE_TEST_RUN_USER(계정 런타임 폴더).
func podmanSocket(owner string) (string, error) {
	if owner == "" {
		if s := os.Getenv("DOUVE_TEST_PODMAN_SOCKET"); s != "" && s != "none" {
			return s, nil
		}
		return "/run/podman/podman.sock", nil
	}
	if !ValidOwner(owner) {
		return "", fmt.Errorf("잘못된 계정 이름: %q", owner)
	}
	u, err := user.Lookup(owner)
	if err != nil {
		return "", fmt.Errorf("계정 %s: %v", owner, err)
	}
	dir := "/run/user"
	if d := os.Getenv("DOUVE_TEST_RUN_USER"); d != "" {
		dir = d
	}
	return dir + "/" + u.Uid + "/podman/podman.sock", nil
}

// podmanAPI는 Docker 호환 API로 컨테이너를 멈추거나 시작한다 (204: 함, 304: 이미 그 상태).
func podmanAPI(ctx context.Context, ref, op string) error {
	owner, name := splitRef(ref)
	sock, err := podmanSocket(owner)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://podman/v1.41/containers/"+url.PathEscape(name)+"/"+op, nil)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("podman %s: %v", op, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	return fmt.Errorf("podman %s: HTTP %d %s", op, resp.StatusCode, firstLine(string(b)))
}
