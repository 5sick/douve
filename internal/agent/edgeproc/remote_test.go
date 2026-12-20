package edgeproc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
)

// fakeSys는 systemd 대신 입구 프로세스(진짜 Run)를 이 시험 프로세스 안에서 띄운다.
type fakeSys struct {
	t        *testing.T
	state    string // 입구 상태 디렉터리
	sock     string
	unit     string
	failEnab bool
	noStart  bool // Enable은 되지만 입구가 뜨지 않음

	mu        sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{}
	enabled   atomic.Int32
	disable   atomic.Int32
	restart   atomic.Int32
	onRestart func()
}

func (f *fakeSys) Install(context.Context) error {
	return os.WriteFile(f.unit, []byte("[Unit]\n"), 0o644)
}

func (f *fakeSys) start() {
	if f.noStart {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	f.cancel, f.done = cancel, done
	go func() {
		_ = Run(ctx, Options{State: f.state, Socket: f.sock, Log: quietLog()})
		close(done)
	}()
}

func (f *fakeSys) stopLocked() {
	if f.cancel != nil {
		f.cancel()
		<-f.done
		f.cancel = nil
	}
}

func (f *fakeSys) Enable(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled.Add(1)
	if f.failEnab {
		return errors.New("유닛 시작 실패")
	}
	if f.cancel == nil {
		f.start()
	}
	return nil
}

func (f *fakeSys) Disable(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disable.Add(1)
	f.stopLocked()
	return nil
}

func (f *fakeSys) Restart(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restart.Add(1)
	if f.onRestart != nil {
		f.onRestart()
		return nil
	}
	f.stopLocked()
	f.start()
	return nil
}

func (f *fakeSys) Active(context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cancel != nil
}

func (f *fakeSys) shutdown() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopLocked()
}

type remoteEnv struct {
	r      *Remote
	sys    *fakeSys
	agent  string // Agent 상태 디렉터리
	edgeSt string
	bin    string
	exe    string
	addr   string
}

func newRemoteEnv(t *testing.T, mod func(*RemoteOptions, *fakeSys)) *remoteEnv {
	t.Helper()
	dir := t.TempDir()
	e := &remoteEnv{agent: filepath.Join(dir, "agent"), edgeSt: filepath.Join(dir, "edge"), bin: filepath.Join(dir, "bin", "douve-edge"),
		exe: filepath.Join(dir, "bin", "douve-agent"), addr: freePort(t)}
	for _, d := range []string{e.agent, filepath.Dir(e.bin)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(e.exe, []byte("agent-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.sys = &fakeSys{t: t, state: e.edgeSt, sock: filepath.Join(dir, "control.sock"), unit: filepath.Join(dir, "douve-edge.service")}
	t.Cleanup(e.sys.shutdown)
	o := RemoteOptions{Socket: e.sys.sock, AgentState: e.agent, Exe: e.exe, EdgeBin: e.bin, EdgeUnitPath: e.sys.unit,
		PendingFile: "edge-update-pending.json", BadFile: "edge-update-bad.json",
		Cfg: &edge.Config{HTTPAddr: e.addr, ServePlain: true}, Sys: e.sys, Log: quietLog(),
		Interval: 20 * time.Millisecond, BringUpWait: 300 * time.Millisecond, UpdateWait: 500 * time.Millisecond, DownAlert: 300 * time.Millisecond}
	o.NewInline = func(reason string) *Inline {
		in := NewInline(o.Cfg, e.agent, quietLog())
		in.SetReason(reason)
		return in
	}
	if mod != nil {
		mod(&o, e.sys)
	}
	e.r = NewRemote(o)
	t.Cleanup(e.r.Close)
	return e
}

func (e *remoteEnv) ticksUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		e.r.tick(ctx)
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s: 시간 초과 (상태 %+v)", what, e.r.Stats())
}

// 예전에 Agent 안에서 돌던 입구(node1)를 처음 따로 띄울 때: 실행 파일·유닛을 깔고, 기기 키·인증서·경로표를 넘긴다.
func TestRemoteMigratesInlineState(t *testing.T) {
	up := echoUpstream(t)
	e := newRemoteEnv(t, nil)
	if err := edge.SaveTable(filepath.Join(e.agent, "routes.json"), testTable(up.Listener.Addr().String())); err != nil {
		t.Fatal(err)
	}
	pub, err := devnet.PublicKeyFromState(e.agent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.agent, "acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(e.agent, "acme", "app.localhost"), []byte("cert"), 0o600)
	var devCalls atomic.Int32
	e.r.OnDevnet(func() { devCalls.Add(1) })
	e.r.Start()
	e.ticksUntil(t, "입구가 포트를 잡음", e.r.Serving)
	if got := get(t, e.addr, "app.localhost"); got != "200 up:app.localhost" {
		t.Fatalf("프록시: %s", got)
	}
	if b, _ := os.ReadFile(e.bin); string(b) != "agent-v2" {
		t.Fatalf("입구 실행 파일 %q", b)
	}
	if _, err := os.Stat(e.sys.unit); err != nil {
		t.Fatal("유닛을 깔지 않음")
	}
	if b, _ := os.ReadFile(filepath.Join(e.edgeSt, "acme", "app.localhost")); string(b) != "cert" {
		t.Fatal("인증서를 넘기지 않음")
	}
	if d := e.r.Devnet(); d == nil || d.PubKey != pub {
		t.Fatalf("기기 공개키가 바뀜 %+v (원래 %s)", d, pub)
	}
	if devCalls.Load() == 0 {
		t.Fatal("내부 길 상태를 Hub에 알리지 않음")
	}
	// Agent 쪽 원본은 남긴다 (예전 판으로 되돌릴 때)
	for _, f := range []string{"routes.json", devnet.KeyFile, "acme/app.localhost"} {
		if _, err := os.Stat(filepath.Join(e.agent, f)); err != nil {
			t.Errorf("원본 %s를 지움", f)
		}
	}
	s := e.r.Stats()
	if s == nil || s.Mode != "edge" || s.Rev != edge.Rev || s.Error != "" || s.RSS == 0 {
		t.Fatalf("상태 %+v", s)
	}
	if e.r.Conns() != 0 {
		t.Fatal("따로 도는 입구의 연결을 Agent 자원으로 셈")
	}

	// 경로표 바꾸기는 바로 입구로
	tb := testTable(up.Listener.Addr().String())
	tb.Routes = append(tb.Routes, edge.Route{Host: "two.localhost", Upstream: up.Listener.Addr().String(), Auth: "public"})
	if err := e.r.Apply(tb); err != nil {
		t.Fatal(err)
	}
	if got := get(t, e.addr, "two.localhost"); got != "200 up:two.localhost" {
		t.Fatalf("새 경로: %s", got)
	}

	// Agent가 다시 시작해도(새 Remote) 입구는 그대로, 상태 폴더도 다시 넘기지 않는다
	r2 := NewRemote(e.r.o)
	r2.Start()
	for i := 0; i < 5 && !r2.Serving(); i++ {
		r2.tick(context.Background())
	}
	if !r2.Serving() || e.sys.enabled.Load() != 1 {
		t.Fatalf("다시 시작한 Agent: 포트 %v, 유닛 시작 %d번", r2.Serving(), e.sys.enabled.Load())
	}

	// 입구 역할이 끝나면 유닛을 멈춘다
	off := testTable("")
	off.Disabled = true
	if err := e.r.Apply(off); err != nil {
		t.Fatal(err)
	}
	e.r.tick(context.Background())
	if e.sys.Active(context.Background()) || e.sys.disable.Load() != 1 || e.r.Stats() != nil {
		t.Fatal("입구 역할이 끝났는데 유닛이 돈다")
	}
	e.r.tick(context.Background())
	if e.sys.disable.Load() != 1 {
		t.Fatal("꺼짐 표를 매번 처리함")
	}
}

// 따로 띄우지 못하면 예전처럼 Agent 안에서 돌고, 이유를 Hub에 알린다.
func TestRemoteFallsBackToInline(t *testing.T) {
	for name, mod := range map[string]func(*fakeSys){
		"유닛 시작 실패":  func(f *fakeSys) { f.failEnab = true },
		"입구가 응답 없음": func(f *fakeSys) { f.noStart = true },
	} {
		t.Run(name, func(t *testing.T) {
			up := echoUpstream(t)
			e := newRemoteEnv(t, func(_ *RemoteOptions, f *fakeSys) { mod(f) })
			if err := edge.SaveTable(filepath.Join(e.agent, "routes.json"), testTable(up.Listener.Addr().String())); err != nil {
				t.Fatal(err)
			}
			e.r.Start()
			e.ticksUntil(t, "Agent 안 입구", func() bool { s := e.r.Stats(); return s != nil && s.Mode == "agent" })
			if s := e.r.Stats(); !strings.Contains(s.Error, "Agent 안에서") {
				t.Fatalf("이유 %q", s.Error)
			}
			e.ticksUntil(t, "Agent 안 입구가 포트를 잡음", e.r.Serving)
			if got := get(t, e.addr, "app.localhost"); got != "200 up:app.localhost" {
				t.Fatalf("프록시: %s", got)
			}
			if e.sys.disable.Load() == 0 {
				t.Fatal("유닛을 멈추지 않음 (포트가 겹칠 수 있음)")
			}
		})
	}
}

// fakeControl은 입구 업데이트 시험용 가짜 입구다 (판·웹소켓 수를 정한다).
type fakeControl struct {
	mu       sync.Mutex
	rev      int
	upgraded int
	pid      int
}

func (f *fakeControl) serve(t *testing.T, sock string) {
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(&Status{Rev: f.rev, PID: f.pid, Built: true, Active: true, Listening: true, Upgraded: f.upgraded})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
}

func (f *fakeControl) set(rev, upgraded int) {
	f.mu.Lock()
	f.rev, f.upgraded = rev, upgraded
	f.pid++
	f.mu.Unlock()
}

func updateEnv(t *testing.T, hour int, restartWorks bool) (*remoteEnv, *fakeControl) {
	t.Helper()
	fc := &fakeControl{}
	e := newRemoteEnv(t, func(o *RemoteOptions, f *fakeSys) {
		o.Now = func() time.Time { return time.Date(2026, 12, 13, hour, 30, 0, 0, time.Local) }
		f.onRestart = func() {
			if restartWorks {
				fc.set(edge.Rev, 0)
			}
		}
	})
	fc.set(edge.Rev-1, 2) // 옛 입구, 웹소켓 2개
	fc.serve(t, e.sys.sock)
	_ = os.WriteFile(e.bin, []byte("edge-old"), 0o755)
	_ = os.WriteFile(e.sys.unit, []byte("[Unit]\n"), 0o644)
	if err := edge.SaveTable(filepath.Join(e.agent, "routes.json"), testTable("127.0.0.1:1")); err != nil {
		t.Fatal(err)
	}
	e.r.Start()
	return e, fc
}

// 웹소켓이 열려 있으면 그 서버 시각 새벽 4시까지 기다린다.
func TestRemoteUpdateWaitsForQuietTime(t *testing.T) {
	e, fc := updateEnv(t, 10, true)
	e.r.tick(context.Background())
	if s := e.r.Stats(); !s.UpdateWaiting || e.sys.restart.Load() != 0 {
		t.Fatalf("낮에 웹소켓이 있는데 업데이트함 %+v", s)
	}
	fc.set(edge.Rev-1, 0) // 웹소켓이 모두 닫힘 → 바로
	e.r.tick(context.Background())
	if e.sys.restart.Load() != 1 {
		t.Fatal("웹소켓이 없는데 업데이트하지 않음")
	}
	if b, _ := os.ReadFile(e.bin); string(b) != "agent-v2" {
		t.Fatalf("입구 실행 파일 %q", b)
	}
	if b, _ := os.ReadFile(e.bin + ".prev"); string(b) != "edge-old" {
		t.Fatalf("이전 판 %q", b)
	}
	if _, err := os.Stat(filepath.Join(e.agent, "edge-update-pending.json")); err == nil {
		t.Fatal("확인한 업데이트 기록이 남음")
	}
	if s := e.r.Stats(); s.UpdateWaiting || s.Error != "" {
		t.Fatalf("상태 %+v", s)
	}
}

func TestRemoteUpdateAtFourAM(t *testing.T) {
	e, _ := updateEnv(t, 4, true)
	e.r.tick(context.Background())
	if e.sys.restart.Load() != 1 {
		t.Fatal("새벽 4시인데 업데이트하지 않음")
	}
}

// 새 판이 포트를 잡지 못하면 이전 판으로 되돌리고, 같은 판을 다시 시도하지 않는다.
func TestRemoteUpdateRollsBack(t *testing.T) {
	e, fc := updateEnv(t, 4, false)
	e.r.tick(context.Background())
	if b, _ := os.ReadFile(e.bin); string(b) != "edge-old" {
		t.Fatalf("되돌리지 않음 %q", b)
	}
	if _, err := os.Stat(filepath.Join(e.agent, "edge-update-bad.json")); err != nil {
		t.Fatal("되돌린 판 기록 없음")
	}
	if s := e.r.Stats(); !strings.Contains(s.Error, "이전 판으로 되돌렸습니다") {
		t.Fatalf("알림 %q", s.Error)
	}
	n := e.sys.restart.Load()
	fc.set(edge.Rev-1, 0)
	e.r.tick(context.Background())
	if e.sys.restart.Load() != n {
		t.Fatal("되돌린 판을 다시 시도함")
	}
}

// Agent를 업데이트하는 동안 남은 기록: 새 입구가 돌면 지운다 (시작 가드가 되돌리지 않게).
func TestRemoteConfirmsLeftoverPending(t *testing.T) {
	e, fc := updateEnv(t, 10, true)
	fc.set(edge.Rev, 3)
	_ = os.WriteFile(filepath.Join(e.agent, "edge-update-pending.json"), mustJSON(pendingRecord{Rev: edge.Rev}), 0o600)
	e.r.tick(context.Background())
	if _, err := os.Stat(filepath.Join(e.agent, "edge-update-pending.json")); err == nil {
		t.Fatal("기록이 남음")
	}
	if e.sys.restart.Load() != 0 {
		t.Fatal("같은 판인데 다시 시작함")
	}
}

func TestMode(t *testing.T) {
	t.Setenv("DOUVE_TEST_EDGE_SOCKET", "")
	t.Setenv("INVOCATION_ID", "")
	for proc, want := range map[string]string{"agent": "agent", "edge": "edge", "": "agent", "auto": "agent"} {
		if got := Mode(&edge.Config{Process: proc}); got != want {
			t.Errorf("process=%q: %s (원하는 값 %s)", proc, got, want)
		}
	}
	t.Setenv("DOUVE_TEST_EDGE_SOCKET", "/tmp/x.sock")
	if got := Mode(&edge.Config{Process: "agent"}); got != "external" {
		t.Errorf("시험용 소켓: %s", got)
	}
}
