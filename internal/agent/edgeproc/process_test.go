package edgeproc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// echoUpstream은 받은 Host를 돌려준다.
func echoUpstream(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("up:" + r.Host))
	}))
	t.Cleanup(s.Close)
	return s
}

func testTable(up string) *edge.Table {
	return &edge.Table{VerifyURL: "http://127.0.0.1:1/auth/verify", LoginURL: "http://127.0.0.1:1/login",
		Routes: []edge.Route{{Host: "app.localhost", Upstream: up, Auth: "public"}}}
}

type runningEdge struct {
	cancel context.CancelFunc
	done   chan error // Run의 결과 (한 번)
	ended  chan struct{}
	client *Client
	sock   string
}

func startEdge(t *testing.T, state string) *runningEdge {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "control.sock")
	ctx, cancel := context.WithCancel(context.Background())
	e := &runningEdge{cancel: cancel, done: make(chan error, 1), ended: make(chan struct{}), client: NewClient(sock), sock: sock}
	go func() {
		e.done <- Run(ctx, Options{State: state, Socket: sock, Log: quietLog()})
		close(e.ended)
	}()
	t.Cleanup(func() { e.stop() })
	waitFor(t, "제어 소켓", func() bool { _, err := e.client.Status(context.Background()); return err == nil })
	return e
}

func (e *runningEdge) stop() {
	e.cancel()
	select {
	case <-e.ended:
	case <-time.After(5 * time.Second):
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s: 시간 초과", what)
}

func get(t *testing.T, addr, host string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "err:" + err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return strconv.Itoa(resp.StatusCode) + " " + string(b)
}

func plainConfig(addr string) *ConfigMsg {
	return &ConfigMsg{Config: edge.Config{HTTPAddr: addr, ServePlain: true}}
}

// 예전 Agent 안 입구의 상태(기기 키·경로표·인증서)를 넘겨받아 같은 공개키로 서비스한다.
func TestProcessSeedThenServe(t *testing.T) {
	ctx := context.Background()
	up := echoUpstream(t)
	state := t.TempDir()
	e := startEdge(t, state)
	st, err := e.client.Status(ctx)
	if err != nil || !st.Fresh || st.Built || st.Listening || st.Rev != edge.Rev {
		t.Fatalf("처음 상태 %+v %v", st, err)
	}
	addr := freePort(t)
	if r, err := e.client.PutConfig(ctx, plainConfig(addr)); err != nil || r.Restart {
		t.Fatalf("설정: %+v %v", r, err)
	}

	old := t.TempDir() // 예전 Agent 상태
	if err := edge.SaveTable(filepath.Join(old, "routes.json"), testTable(up.Listener.Addr().String())); err != nil {
		t.Fatal(err)
	}
	wantPub, err := devnet.PublicKeyFromState(old)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(filepath.Join(old, devnet.KeyFile))
	routes, _ := os.ReadFile(filepath.Join(old, "routes.json"))
	seed := &SeedMsg{Files: map[string][]byte{"routes.json": routes, devnet.KeyFile: key, "acme/acme_account+key": []byte("acct")}}
	if err := e.client.Seed(ctx, &SeedMsg{Files: map[string][]byte{"../escape": []byte("x")}}); err == nil {
		t.Fatal("경로 밖 파일을 받음")
	}
	if err := e.client.Seed(ctx, seed); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(state, "acme", "acme_account+key")); err != nil || string(b) != "acct" {
		t.Fatalf("인증서 계정 %q %v", b, err)
	}
	if err := e.client.Seed(ctx, seed); err == nil {
		t.Fatal("상태가 있는데 다시 받음")
	}
	if err := e.client.PutTable(ctx, mustJSON(testTable(up.Listener.Addr().String()))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "포트", func() bool { s, _ := e.client.Status(ctx); return s != nil && s.Listening })
	st, _ = e.client.Status(ctx)
	if !st.Built || st.Fresh || !st.Active || st.Devnet == nil || st.Devnet.PubKey != wantPub {
		t.Fatalf("상태 %+v (공개키 %s)", st, wantPub)
	}
	if got := get(t, addr, "app.localhost"); got != "200 up:app.localhost" {
		t.Fatalf("프록시: %s", got)
	}

	// 다시 띄우면 Agent 없이도 저장된 설정·경로표로 바로 서비스
	e.stop()
	waitFor(t, "포트 닫힘", func() bool { return get(t, addr, "app.localhost") != "200 up:app.localhost" })
	e2 := startEdge(t, state)
	waitFor(t, "다시 시작한 입구", func() bool { return get(t, addr, "app.localhost") == "200 up:app.localhost" })
	if st, _ := e2.client.Status(ctx); st.Devnet == nil || st.Devnet.PubKey != wantPub {
		t.Fatalf("다시 시작 뒤 공개키가 바뀜 %+v", st.Devnet)
	}
}

// 포트·인증서 발급 설정이 바뀌면 입구가 끝나고(systemd가 다시 띄움), 대체 인증서만 바뀌면 그대로 적용한다.
func TestProcessConfigChange(t *testing.T) {
	ctx := context.Background()
	up := echoUpstream(t)
	e := startEdge(t, t.TempDir())
	addr := freePort(t)
	if _, err := e.client.PutConfig(ctx, plainConfig(addr)); err != nil {
		t.Fatal(err)
	}
	if err := e.client.PutTable(ctx, mustJSON(testTable(up.Listener.Addr().String()))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "포트", func() bool { s, _ := e.client.Status(ctx); return s != nil && s.Listening })
	same := plainConfig(addr)
	same.Fallback = []edge.CertPEM{{Cert: []byte("x"), Key: []byte("y")}} // 읽을 수 없는 인증서도 입구를 멈추지 않는다
	if r, err := e.client.PutConfig(ctx, same); err != nil || r.Restart {
		t.Fatalf("같은 포트: %+v %v", r, err)
	}
	if r, err := e.client.PutConfig(ctx, plainConfig(freePort(t))); err != nil || !r.Restart {
		t.Fatalf("다른 포트: %+v %v", r, err)
	}
	select {
	case err := <-e.done:
		if !errors.Is(err, ErrRestart) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("끝나지 않음")
	}
}

func TestProcessRejectsBadTable(t *testing.T) {
	ctx := context.Background()
	e := startEdge(t, t.TempDir())
	bad := testTable("127.0.0.1:1")
	bad.Routes[0].Auth = "nope"
	if err := e.client.PutTable(ctx, mustJSON(bad)); err == nil {
		t.Fatal("잘못된 표를 받음")
	}
	var raw json.RawMessage = []byte(`{"routes":`)
	if err := e.client.PutTable(ctx, raw); err == nil {
		t.Fatal("깨진 JSON을 받음")
	}
}

func TestSeedName(t *testing.T) {
	for name, ok := range map[string]bool{
		"routes.json": true, "devnet.key": true, "acme/acme_account+key": true, "acme/app.example.com": true,
		"acme/": false, "acme/..": false, "acme/a/b": false, "config.json": false, "../routes.json": false, "acme/.": false,
	} {
		if seedName(name) != ok {
			t.Errorf("%q: %v", name, !ok)
		}
	}
}

func TestPeerUID(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := listenControl(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("소켓 권한 %v %v", fi.Mode(), err)
	}
	go func() {
		c, err := net.Dial("unix", sock)
		if err == nil {
			defer c.Close()
			time.Sleep(100 * time.Millisecond)
		}
	}()
	c, err := ln.Accept() // 같은 계정이라 받는다
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if uid, ok := peerUID(c); !ok || uid != os.Getuid() {
		t.Fatalf("상대 계정 %d %v", uid, ok)
	}
}
