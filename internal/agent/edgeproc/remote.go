package edgeproc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
	"github.com/5sick/douve/internal/version"
)

// Systemd는 douve-edge 유닛을 다룬다 (시험에서는 가짜).
type Systemd interface {
	Install(ctx context.Context) error // 유닛 파일 쓰기 + daemon-reload (샌드박스 밖에서)
	Enable(ctx context.Context) error  // enable --now
	Disable(ctx context.Context) error // disable --now
	Restart(ctx context.Context) error
	Active(ctx context.Context) bool
}

// RemoteOptions는 따로 도는 입구를 다루는 Agent 쪽 설정이다.
type RemoteOptions struct {
	Socket       string
	AgentState   string // Agent 상태 디렉터리 (경로표 사본, 예전 입구 상태, 입구 업데이트 기록)
	Exe          string // 지금 Agent 실행 파일 (입구 실행 파일은 이것의 복사본)
	EdgeBin      string // 입구 실행 파일 (/usr/local/bin/douve-edge)
	EdgeUnitPath string // 입구 유닛 파일 (없으면 Install)
	PendingFile  string // 입구 업데이트 기록 이름 (service.EdgePendingFile)
	BadFile      string // 되돌린 입구 판 기록 이름 (service.EdgeBadFile)
	Cfg          *edge.Config
	// Sys가 nil이면 입구 프로세스는 다른 누군가가 띄운다 (시험: DOUVE_TEST_EDGE_SOCKET). 설치·업데이트·되돌리기를 하지 않는다.
	Sys Systemd
	Log *slog.Logger
	Now func() time.Time
	// NewInline은 따로 띄우지 못했을 때 Agent 안에서 돌릴 입구를 만든다.
	NewInline func(reason string) *Inline

	// 시험에서 줄인다
	Interval     time.Duration // 상태 확인 간격 (기본 5초)
	BringUpWait  time.Duration // 처음 띄울 때 소켓이 응답하기를 기다리는 시간 (기본 30초)
	UpdateWait   time.Duration // 새 입구 판이 포트를 잡기를 기다리는 시간 (기본 30초)
	DownAlert    time.Duration // 잘 돌던 입구가 이만큼 응답하지 않으면 알림 (기본 60초)
	UpdateHour   int           // 웹소켓이 열려 있을 때 입구를 업데이트하는 시각 (기본 4, 그 서버 시각)
	ConfigResend time.Duration // 대체 인증서(certbot이 갱신) 다시 보내기 (기본 12시간)
}

// Remote는 따로 도는 입구(douve-edge 유닛)를 다룬다.
type Remote struct {
	o RemoteOptions
	c *Client

	mu         sync.Mutex
	table      *edge.Table // 마지막 경로표 (nil = 아직 모름)
	st         *Status
	stAt       time.Time
	pushedPID  int
	configAt   time.Time
	inline     *Inline
	errMsg     string
	waiting    bool
	bringUp    time.Time // 입구를 띄우기 시작한 시각
	listened   bool      // 이 Agent가 도는 동안 입구가 포트를 잡은 적이 있음
	downSince  time.Time
	lastGen    int64
	lastDevPID int
	onDev      func()
	pub        string
	stopped    bool // 꺼짐 표를 처리함 (표가 바뀌면 다시)
	kick       chan struct{}
}

func NewRemote(o RemoteOptions) *Remote {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Interval == 0 {
		o.Interval = 5 * time.Second
	}
	if o.BringUpWait == 0 {
		o.BringUpWait = 30 * time.Second
	}
	if o.UpdateWait == 0 {
		o.UpdateWait = 30 * time.Second
	}
	if o.DownAlert == 0 {
		o.DownAlert = time.Minute
	}
	if o.UpdateHour == 0 {
		o.UpdateHour = 4
	}
	if o.ConfigResend == 0 {
		o.ConfigResend = 12 * time.Hour
	}
	return &Remote{o: o, c: NewClient(o.Socket), kick: make(chan struct{}, 1), lastGen: -1}
}

func (r *Remote) routesPath() string { return filepath.Join(r.o.AgentState, "routes.json") }

// Start는 Agent에 저장된 경로표를 읽는다 (입구 역할인지 알기 위해). 입구는 Run이 띄운다.
func (r *Remote) Start() {
	if t, err := edge.LoadTable(r.routesPath()); err == nil {
		r.mu.Lock()
		r.table = t
		r.mu.Unlock()
	}
	r.poke()
}

func (r *Remote) poke() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *Remote) OnDevnet(f func()) { r.onDev = f }

// Apply는 경로표를 Agent에도 저장하고(입구 역할 판단·예전 판으로 되돌릴 때) 입구에 넘긴다.
func (r *Remote) Apply(t *edge.Table) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if err := edge.SaveTable(r.routesPath(), t); err != nil {
		r.o.Log.Warn("라우팅 표 저장 실패", "err", err)
	}
	r.mu.Lock()
	r.table, r.stopped = t, false
	in := r.inline
	r.mu.Unlock()
	if in != nil {
		return in.Apply(t)
	}
	// 꺼짐 표도 넘긴다: 입구가 포트를 바로 닫는다 (유닛은 tick에서 멈춘다)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err := r.c.PutTable(ctx, mustJSON(t))
	cancel()
	if err != nil && !t.Disabled {
		r.o.Log.Debug("입구에 경로표를 바로 넘기지 못함 (다시 시도)", "err", err)
		r.mu.Lock()
		r.pushedPID = 0
		r.mu.Unlock()
	}
	r.poke()
	r.o.Log.Info("라우팅 표 적용 (입구 프로세스)", "hosts", strings.Join(t.Hosts(), ","), "disabled", t.Disabled)
	return nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func (r *Remote) active() bool { return r.table != nil && !r.table.Disabled }

func (r *Remote) Conns() int {
	r.mu.Lock()
	in := r.inline
	r.mu.Unlock()
	if in != nil {
		return in.Conns()
	}
	return 0
}

func (r *Remote) Tunnels() []int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inline != nil {
		return r.inline.Tunnels()
	}
	if !r.active() || r.st == nil {
		return nil
	}
	return r.st.Tunnels
}

func (r *Remote) Serving() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inline != nil {
		return r.inline.Serving()
	}
	if !r.active() {
		return true
	}
	return r.st != nil && r.st.Listening && r.o.Now().Sub(r.stAt) < 30*time.Second
}

func (r *Remote) Devnet() *DevnetStatus {
	r.mu.Lock()
	in, st := r.inline, r.st
	r.mu.Unlock()
	if in != nil {
		return in.Devnet()
	}
	if st != nil && st.Devnet != nil {
		return st.Devnet
	}
	// 입구가 아직 없으면 Agent 상태의 키로 공개키만 (입구를 처음 띄울 때 이 키를 넘긴다)
	if r.pub == "" {
		pub, err := devnet.PublicKeyFromState(r.o.AgentState)
		if err != nil {
			return nil
		}
		r.pub = pub
	}
	return &DevnetStatus{PubKey: r.pub}
}

func (r *Remote) Stats() *collect.EdgeStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inline != nil {
		return r.inline.Stats()
	}
	if !r.active() && r.errMsg == "" {
		return nil
	}
	s := &collect.EdgeStats{Mode: "edge", UpdateWaiting: r.waiting, Error: r.errMsg}
	if st := r.st; st != nil {
		s.Rev, s.Version, s.Conns, s.Upgraded = st.Rev, st.Version, st.Conns, st.Upgraded
		if st.Self != nil {
			s.RSS, s.Swap, s.FDs, s.Goroutines = st.Self.RSS, st.Self.Swap, st.Self.FDs, st.Self.Goroutines
		}
	}
	return s
}

// Close: 따로 도는 입구는 Agent가 끝나도 그대로 둔다. Agent 안으로 돌아왔으면 그것만 멈춘다.
func (r *Remote) Close() {
	r.mu.Lock()
	in := r.inline
	r.mu.Unlock()
	if in != nil {
		in.Close()
	}
}

// Run은 입구를 띄우고(처음이면 설치·예전 상태 넘기기) 상태를 지켜보며, 입구 판이 바뀐 Agent면 입구를 업데이트한다.
func (r *Remote) Run(ctx context.Context) {
	t := time.NewTicker(r.o.Interval)
	defer t.Stop()
	for {
		r.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
		}
	}
}

func (r *Remote) setErr(msg string) {
	r.mu.Lock()
	if r.errMsg != msg && msg != "" {
		r.o.Log.Warn(msg)
	}
	r.errMsg = msg
	r.mu.Unlock()
}

func (r *Remote) tick(ctx context.Context) {
	r.mu.Lock()
	in, table := r.inline, r.table
	r.mu.Unlock()
	if in != nil || table == nil {
		return // Agent 안에서 도는 중 (다음 Agent 시작 때 다시 따로 띄운다) / 아직 입구 역할을 모름
	}
	if table.Disabled {
		r.mu.Lock()
		done := r.stopped
		r.stopped = true
		r.mu.Unlock()
		if done {
			return
		}
		// 입구 역할이 끝났다: 꺼짐 표를 넘겨 포트를 닫게 하고 유닛을 멈춘다 (표가 바뀔 때 한 번)
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = r.c.PutTable(pctx, mustJSON(table)) // 입구가 돌고 있으면 포트를 닫는다
		cancel()
		if r.o.Sys != nil && r.o.Sys.Active(ctx) {
			if err := r.o.Sys.Disable(ctx); err != nil {
				r.o.Log.Warn("입구 유닛을 멈추지 못함", "err", err)
			} else {
				r.o.Log.Info("입구 역할이 끝나 입구 유닛을 멈춤")
			}
		}
		r.mu.Lock()
		r.st, r.pushedPID, r.bringUp, r.errMsg, r.waiting = nil, 0, time.Time{}, "", false
		r.mu.Unlock()
		return
	}
	now := r.o.Now()
	st, err := r.c.Status(ctx)
	if err != nil {
		// 입구가 응답하지 않는다: 처음이면 설치하고, 유닛이 멈춰 있으면 띄운다
		if r.o.Sys != nil {
			if err := r.ensureInstalled(ctx); err != nil {
				r.fallBack(ctx, "입구를 따로 설치하지 못해 Agent 안에서 돌립니다: "+err.Error())
				return
			}
			if !r.o.Sys.Active(ctx) {
				r.mu.Lock()
				if r.bringUp.IsZero() {
					r.bringUp = now
				}
				r.mu.Unlock()
				if err := r.o.Sys.Enable(ctx); err != nil {
					r.fallBack(ctx, "입구 유닛을 시작하지 못해 Agent 안에서 돌립니다: "+err.Error())
					return
				}
			}
		}
		r.unreachable(ctx, now, err)
		return
	}
	r.mu.Lock()
	pushed := r.pushedPID == st.PID && now.Sub(r.configAt) < r.o.ConfigResend
	r.mu.Unlock()
	if !pushed {
		if err := r.push(ctx, st, table); err != nil {
			r.o.Log.Warn("입구에 설정·경로표를 넘기지 못함", "err", err)
			return
		}
		if st, err = r.c.Status(ctx); err != nil {
			r.unreachable(ctx, now, err)
			return
		}
	}
	r.mu.Lock()
	r.st, r.stAt, r.downSince = st, now, time.Time{}
	if st.Listening {
		r.listened, r.bringUp = true, time.Time{}
		if strings.HasPrefix(r.errMsg, "입구가") {
			r.errMsg = ""
		}
	}
	devChanged := st.DevnetGen != r.lastGen || st.PID != r.lastDevPID
	r.lastGen, r.lastDevPID = st.DevnetGen, st.PID
	onDev := r.onDev
	r.mu.Unlock()
	if !st.Listening && st.Active && !r.bringUpPending(now) {
		r.setErr("입구가 포트(80/443)를 열지 못하고 있습니다 — 다른 프로그램이 쓰고 있는지 확인하세요 (journalctl -u douve-edge)")
	}
	if devChanged && onDev != nil {
		onDev()
	}
	r.confirmUpdate(st)
	r.maybeUpdate(ctx, st)
}

func (r *Remote) bringUpPending(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.bringUp.IsZero() && now.Sub(r.bringUp) < r.o.BringUpWait
}

func (r *Remote) unreachable(ctx context.Context, now time.Time, err error) {
	r.mu.Lock()
	listened, bringUp := r.listened, r.bringUp
	if r.downSince.IsZero() {
		r.downSince = now
	}
	down := now.Sub(r.downSince)
	r.st = nil
	r.pushedPID = 0
	r.mu.Unlock()
	switch {
	case !listened && !bringUp.IsZero() && now.Sub(bringUp) >= r.o.BringUpWait:
		// 처음 띄우는 입구가 끝내 응답하지 않는다 (systemd가 유닛을 못 띄우는 등) → 예전처럼 Agent 안에서
		r.fallBack(ctx, "입구 프로세스가 응답하지 않아 Agent 안에서 돌립니다: "+err.Error())
	case down >= r.o.DownAlert:
		r.setErr("입구가 응답하지 않습니다 (douve-edge): " + err.Error())
	default:
		r.o.Log.Debug("입구 제어 소켓에 붙지 못함", "err", err)
	}
}

// fallBack은 따로 띄우는 것을 포기하고 예전처럼 Agent 안에서 입구를 돌린다 (다음 Agent 시작 때 다시 시도).
func (r *Remote) fallBack(ctx context.Context, reason string) {
	if r.o.Sys == nil || r.o.NewInline == nil {
		r.setErr(reason)
		return
	}
	if err := r.o.Sys.Disable(ctx); err != nil {
		r.o.Log.Warn("입구 유닛을 멈추지 못함", "err", err)
	}
	in := r.o.NewInline(reason)
	in.OnDevnet(r.onDev)
	r.mu.Lock()
	r.inline, r.errMsg, r.st = in, reason, nil
	r.mu.Unlock()
	r.o.Log.Warn(reason)
	in.Start()
}

// ensureInstalled는 입구 실행 파일(Agent 실행 파일의 복사본)과 유닛을 깐다 (처음 한 번).
func (r *Remote) ensureInstalled(ctx context.Context) error {
	if _, err := os.Stat(r.o.EdgeBin); err != nil {
		if err := copyFile(r.o.Exe, r.o.EdgeBin); err != nil {
			return err
		}
		r.o.Log.Info("입구 실행 파일을 만듦", "path", r.o.EdgeBin)
	}
	if _, err := os.Stat(r.o.EdgeUnitPath); err != nil {
		if err := r.o.Sys.Install(ctx); err != nil {
			return err
		}
		r.o.Log.Info("입구 유닛을 설치함", "path", r.o.EdgeUnitPath)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// push는 입구 프로세스(새로 떴거나 처음 보는)에 설정 → (비어 있으면) 예전 상태 → 경로표 순으로 넘긴다.
func (r *Remote) push(ctx context.Context, st *Status, table *edge.Table) error {
	reply, err := r.c.PutConfig(ctx, &ConfigMsg{Config: r.o.Cfg.Listen(), Fallback: r.fallbackPEM()})
	if err != nil {
		return err
	}
	if reply.Restart {
		return errors.New("입구가 새 포트·인증서 발급 설정으로 다시 시작하는 중")
	}
	if st.Fresh {
		files := r.seedFiles()
		if len(files) > 0 {
			if err := r.c.Seed(ctx, &SeedMsg{Files: files}); err != nil {
				return err
			}
			r.o.Log.Info("예전 입구 상태(인증서·기기 키·경로표)를 입구 프로세스로 넘김", "files", len(files))
		}
	}
	if err := r.c.PutTable(ctx, mustJSON(table)); err != nil {
		return err
	}
	r.mu.Lock()
	r.pushedPID, r.configAt = st.PID, r.o.Now()
	r.mu.Unlock()
	return nil
}

// fallbackPEM은 edge.json의 대체 인증서 파일(certbot 등, root만 읽을 수 있는)을 읽는다.
func (r *Remote) fallbackPEM() []edge.CertPEM {
	var out []edge.CertPEM
	for _, f := range r.o.Cfg.FallbackCerts {
		c, err1 := os.ReadFile(f.Cert)
		k, err2 := os.ReadFile(f.Key)
		if err := errors.Join(err1, err2); err != nil {
			r.o.Log.Warn("대체 인증서를 읽을 수 없음", "cert", f.Cert, "err", err)
			continue
		}
		out = append(out, edge.CertPEM{Cert: c, Key: k})
	}
	return out
}

// seedFiles는 예전에 Agent 안에서 돌던 입구의 상태 파일이다. Agent 쪽 원본은 지우지 않는다 (예전 판으로 되돌릴 때 쓴다).
func (r *Remote) seedFiles() map[string][]byte {
	files := map[string][]byte{}
	for _, name := range []string{"routes.json", devnet.KeyFile} {
		if b, err := os.ReadFile(filepath.Join(r.o.AgentState, name)); err == nil {
			files[name] = b
		}
	}
	ents, _ := os.ReadDir(filepath.Join(r.o.AgentState, "acme"))
	for _, e := range ents {
		if !e.Type().IsRegular() || !seedName("acme/"+e.Name()) {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(r.o.AgentState, "acme", e.Name())); err == nil {
			files["acme/"+e.Name()] = b
		}
	}
	return files
}

// 입구 업데이트 기록
type pendingRecord struct {
	Rev     int    `json:"rev"`
	From    int    `json:"from"`
	Version string `json:"version"`
	At      int64  `json:"at"`
}

func (r *Remote) statePath(name string) string { return filepath.Join(r.o.AgentState, name) }

func readRecord(path string) (*pendingRecord, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var p pendingRecord
	if json.Unmarshal(b, &p) != nil {
		return &pendingRecord{}, true
	}
	return &p, true
}

// confirmUpdate: 새 입구 판이 포트를 잡고 돌면 업데이트 기록을 지운다 (Agent가 업데이트 도중 다시 시작했어도).
func (r *Remote) confirmUpdate(st *Status) {
	p, ok := readRecord(r.statePath(r.o.PendingFile))
	if !ok || st.Rev != p.Rev || !st.Listening {
		return
	}
	_ = os.Remove(r.statePath(r.o.PendingFile))
	_ = os.Remove(r.statePath(r.o.PendingFile) + ".starts")
}

// maybeUpdate: Agent에 든 입구 판(edge.Rev)이 도는 입구보다 새것이면 입구를 업데이트한다.
// 웹소켓 등 열린 실시간 연결이 없을 때 바로, 있으면 그 서버 시각 새벽 4시에 (그때 열린 연결은 끊긴다).
func (r *Remote) maybeUpdate(ctx context.Context, st *Status) {
	set := func(w bool) {
		r.mu.Lock()
		r.waiting = w
		r.mu.Unlock()
	}
	if r.o.Sys == nil || st.Rev >= edge.Rev || !st.Listening {
		set(false)
		return
	}
	if _, pending := readRecord(r.statePath(r.o.PendingFile)); pending {
		return // 지난 업데이트를 아직 확인하는 중 (시작 가드가 되돌릴 수도 있다)
	}
	if bad, ok := readRecord(r.statePath(r.o.BadFile)); ok && bad.Rev == edge.Rev {
		set(false)
		return // 이 판은 시작하지 못해 되돌렸다 — 다음 Agent 판을 기다린다
	}
	if st.Upgraded > 0 && r.o.Now().Hour() != r.o.UpdateHour {
		set(true)
		return
	}
	set(false)
	r.update(ctx, st)
}

func (r *Remote) update(ctx context.Context, st *Status) {
	log := r.o.Log
	log.Info("입구 판을 올림", "from", st.Rev, "to", edge.Rev, "upgraded", st.Upgraded)
	newBin := r.o.EdgeBin + ".next"
	if err := copyFile(r.o.Exe, newBin); err != nil {
		r.setErr("입구 새 판을 준비하지 못했습니다: " + err.Error())
		return
	}
	if err := os.Rename(r.o.EdgeBin, r.o.EdgeBin+".prev"); err != nil {
		os.Remove(newBin)
		r.setErr("입구 새 판을 준비하지 못했습니다: " + err.Error())
		return
	}
	if err := os.Rename(newBin, r.o.EdgeBin); err != nil {
		_ = os.Rename(r.o.EdgeBin+".prev", r.o.EdgeBin)
		r.setErr("입구 새 판을 준비하지 못했습니다: " + err.Error())
		return
	}
	rec := pendingRecord{Rev: edge.Rev, From: st.Rev, Version: version.Version, At: r.o.Now().Unix()}
	_ = writeFile(r.statePath(r.o.PendingFile), mustJSON(rec))
	_ = os.Remove(r.statePath(r.o.PendingFile) + ".starts")
	if err := r.o.Sys.Restart(ctx); err != nil {
		log.Warn("입구 유닛 다시 시작 실패", "err", err)
	}
	deadline := time.Now().Add(r.o.UpdateWait)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
		if s, err := r.c.Status(ctx); err == nil && s.Rev == edge.Rev && s.Listening {
			r.confirmUpdate(s)
			r.mu.Lock()
			r.pushedPID = 0 // 새 프로세스에 설정·경로표를 다시 넘긴다
			r.mu.Unlock()
			log.Info("입구 새 판이 포트를 잡음", "rev", edge.Rev, "pid", s.PID)
			r.poke()
			return
		}
	}
	// 새 판이 정해진 시간 안에 포트를 잡지 못했다 → 이전 판으로
	if _, err := os.Stat(r.o.EdgeBin + ".prev"); err == nil {
		_ = os.Rename(r.o.EdgeBin+".prev", r.o.EdgeBin)
	}
	_ = os.Rename(r.statePath(r.o.PendingFile), r.statePath(r.o.BadFile))
	_ = os.Remove(r.statePath(r.o.PendingFile) + ".starts")
	if err := r.o.Sys.Restart(ctx); err != nil {
		log.Warn("입구 유닛 다시 시작 실패", "err", err)
	}
	r.mu.Lock()
	r.pushedPID = 0
	r.mu.Unlock()
	r.setErr(fmt.Sprintf("입구 새 판(%s)이 %s 안에 포트를 잡지 못해 이전 판으로 되돌렸습니다 (journalctl -u douve-edge)",
		"rev "+strconv.Itoa(edge.Rev), r.o.UpdateWait))
}
