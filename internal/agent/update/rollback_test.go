package update

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

type fixture struct {
	dir, exe, state string
	p               Pending
}

// 새 판으로 교체되어 확정을 기다리는 상태
func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{dir: dir, exe: filepath.Join(dir, "douve-agent"), state: filepath.Join(dir, "state")}
	if err := os.MkdirAll(f.state, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f.exe, "new")
	mustWrite(t, f.exe+PrevSuffix, "old")
	sum, err := fileSHA256(f.exe)
	if err != nil {
		t.Fatal(err)
	}
	f.p = Pending{From: "v1", To: "v2", SHA256: sum, Started: time.Now()}
	if err := writeJSONFile(filepath.Join(f.state, PendingFile), f.p); err != nil {
		t.Fatal(err)
	}
	return f
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) content(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.exe)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) pendingGone() bool {
	_, err := os.Stat(filepath.Join(f.state, PendingFile))
	return os.IsNotExist(err)
}

func (f *fixture) isBad(t *testing.T) bool {
	t.Helper()
	var g guard
	b, err := os.ReadFile(filepath.Join(f.state, guardFile))
	if err != nil {
		return false
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g.Bad && g.SHA256 == f.p.SHA256
}

func opts(hubUp bool) WatchOptions {
	return WatchOptions{Stable: 20 * time.Millisecond, Deadline: 60 * time.Millisecond, HardDeadline: 150 * time.Millisecond,
		Poll: 2 * time.Millisecond, HubUp: func(context.Context) bool { return hubUp }}
}

func runWithin(t *testing.T, w *Watcher) Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := w.Run(ctx)
	if ctx.Err() != nil {
		t.Fatal("시간 안에 끝나지 않음")
	}
	return got
}

func TestWatcherCommitsWhenStable(t *testing.T) {
	f := newFixture(t)
	w := NewWatcher(f.p, f.exe, f.state, opts(true), quietLog)
	w.SetConnected(true)
	if got := runWithin(t, w); got != Committed {
		t.Fatal(got)
	}
	if !f.pendingGone() || f.content(t) != "new" {
		t.Fatal("확정 상태가 아님")
	}
	if _, err := os.Stat(f.exe + PrevSuffix); err != nil {
		t.Error("수동 되돌리기용 이전 판을 지움")
	}
}

func TestWatcherRollsBackWhenHubUpButNotConnected(t *testing.T) {
	f := newFixture(t)
	if got := runWithin(t, NewWatcher(f.p, f.exe, f.state, opts(true), quietLog)); got != RolledBack {
		t.Fatal(got)
	}
	if f.content(t) != "old" || !f.pendingGone() || !f.isBad(t) {
		t.Fatal(f.content(t), f.pendingGone(), f.isBad(t))
	}
}

// 실기 시험 스위치: 값이 확정 전인 판의 해시와 같을 때만 연결을 세지 않는다.
func TestWatcherTestNoHubEnv(t *testing.T) {
	f := newFixture(t)
	t.Setenv(TestNoHubEnv, f.p.SHA256)
	w := NewWatcher(f.p, f.exe, f.state, opts(true), quietLog)
	w.SetConnected(true)
	if got := runWithin(t, w); got != RolledBack {
		t.Fatal(got)
	}
	if f.content(t) != "old" || !f.pendingGone() || !f.isBad(t) {
		t.Fatal(f.content(t), f.pendingGone(), f.isBad(t))
	}

	for _, v := range []string{"", "0000", f.p.SHA256 + "x"} { // 다른 판(이전 판 포함)에는 영향 없음
		g := newFixture(t)
		t.Setenv(TestNoHubEnv, v)
		w := NewWatcher(g.p, g.exe, g.state, opts(true), quietLog)
		w.SetConnected(true)
		if got := runWithin(t, w); got != Committed {
			t.Fatalf("%q: %v", v, got)
		}
	}
}

func TestWatcherFlappingConnectionIsNotStable(t *testing.T) {
	f := newFixture(t)
	o := opts(true)
	o.Stable = time.Hour
	w := NewWatcher(f.p, f.exe, f.state, o, quietLog)
	w.SetConnected(true)
	w.SetConnected(false)
	w.SetConnected(true)
	if got := runWithin(t, w); got != RolledBack {
		t.Fatal(got)
	}
	if f.isBad(t) {
		t.Error("붙었다 끊겼다 한 판을 나쁜 판으로 기록함")
	}
}

// Hub 재시작처럼 기한 직전에 끊겼다 다시 붙으면 되돌리지 않고 안정 시간을 채운다.
func TestWatcherRecentReconnectGetsToCommit(t *testing.T) {
	f := newFixture(t)
	o := opts(true)
	o.Stable = 100 * time.Millisecond
	o.Deadline = 50 * time.Millisecond
	o.HardDeadline = time.Hour
	w := NewWatcher(f.p, f.exe, f.state, o, quietLog)
	w.SetConnected(true)
	go func() {
		time.Sleep(40 * time.Millisecond)
		w.SetConnected(false)
		w.SetConnected(true)
	}()
	if got := runWithin(t, w); got != Committed || f.content(t) != "new" {
		t.Fatal(got, f.content(t))
	}
}

func TestWatcherDisconnectedAfterConnectingIsNotBlamed(t *testing.T) {
	f := newFixture(t)
	w := NewWatcher(f.p, f.exe, f.state, opts(true), quietLog)
	w.SetConnected(true)
	w.SetConnected(false)
	if got := runWithin(t, w); got != RolledBack || f.isBad(t) {
		t.Fatal(got, f.isBad(t))
	}
}

func TestWatcherUnhealthyEntryRollsBack(t *testing.T) {
	f := newFixture(t)
	o := opts(true)
	o.Healthy = func() bool { return false }
	w := NewWatcher(f.p, f.exe, f.state, o, quietLog)
	w.SetConnected(true)
	if got := runWithin(t, w); got != RolledBack || f.content(t) != "old" || !f.isBad(t) {
		t.Fatal(got, f.content(t), f.isBad(t))
	}
}

// Hub가 죽어 있으면 새 판 탓이 아니다: 오래 기다리고, 되돌려도 나쁜 판으로 표시하지 않는다.
func TestWatcherHubDownWaitsThenRollsBackWithoutBlame(t *testing.T) {
	f := newFixture(t)
	start := time.Now()
	if got := runWithin(t, NewWatcher(f.p, f.exe, f.state, opts(false), quietLog)); got != RolledBack {
		t.Fatal(got)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Error("Hub가 죽어 있는데 일찍 되돌림")
	}
	if f.content(t) != "old" || f.isBad(t) {
		t.Fatal(f.content(t), f.isBad(t))
	}
}

func TestWatcherHubComesBackAndCommits(t *testing.T) {
	f := newFixture(t)
	o := opts(false)
	o.HardDeadline = time.Hour
	w := NewWatcher(f.p, f.exe, f.state, o, quietLog)
	go func() {
		time.Sleep(100 * time.Millisecond)
		w.SetConnected(true)
	}()
	if got := runWithin(t, w); got != Committed || f.content(t) != "new" {
		t.Fatal(got, f.content(t))
	}
}

func TestWatcherInterruptKeepsPending(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := NewWatcher(f.p, f.exe, f.state, opts(true), quietLog).Run(ctx); got != Interrupted {
		t.Fatal(got)
	}
	if f.pendingGone() || f.content(t) != "new" {
		t.Fatal("종료 신호에 상태를 바꿈")
	}
}

func TestWatcherNoPrevFileKeepsRunning(t *testing.T) {
	f := newFixture(t)
	os.Remove(f.exe + PrevSuffix)
	if got := runWithin(t, NewWatcher(f.p, f.exe, f.state, opts(true), quietLog)); got != Interrupted || f.content(t) != "new" {
		t.Fatal(got, f.content(t))
	}
}

func TestStartup(t *testing.T) {
	f := newFixture(t)
	if p := Startup(f.state, f.exe, quietLog); p == nil || p.To != "v2" {
		t.Fatal("확정 전인 새 판을 찾지 못함", p)
	}
	// 지금 실행 파일이 새 판이 아니면(이미 되돌렸거나 교체 전) 지운다
	mustWrite(t, f.exe, "old")
	if p := Startup(f.state, f.exe, quietLog); p != nil || !f.pendingGone() {
		t.Fatal(p)
	}
	if p := Startup(f.state, f.exe, quietLog); p != nil {
		t.Fatal(p)
	}
}

func TestStartupCorruptPending(t *testing.T) {
	f := newFixture(t)
	mustWrite(t, filepath.Join(f.state, PendingFile), "{")
	if p := Startup(f.state, f.exe, quietLog); p != nil || !f.pendingGone() {
		t.Fatal(p)
	}
}

// 셸 가드가 되돌리면 그 판을 다시 받지 않는다.
func TestStartupRecordsShellRollback(t *testing.T) {
	f := newFixture(t)
	if err := os.Rename(filepath.Join(f.state, PendingFile), filepath.Join(f.state, BadFile)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f.exe, "old")
	Startup(f.state, f.exe, quietLog)
	if !f.isBad(t) {
		t.Fatal("나쁜 판으로 기록하지 않음")
	}
	if _, err := os.Stat(filepath.Join(f.state, BadFile)); !os.IsNotExist(err) {
		t.Error("기록을 지우지 않음")
	}
}
