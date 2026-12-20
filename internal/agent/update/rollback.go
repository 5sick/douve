package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// 업데이트 뒤 되돌리기. 교체 전에 지금 실행 파일을 <exe>.prev로 남기고 update-pending.json을 쓴다.
// 새 판은 Hub에 안정적으로 붙으면 이 파일을 지워 확정한다. 확정하지 못하면 되돌린다:
//   - 떠 있지만 Hub에 못 붙는 경우: Watcher가 되돌리고 종료한다 (systemd가 이전 판을 띄운다).
//   - 시작하자마자 죽는 경우: 새 판의 코드가 돌지 못하므로 systemd ExecStartPre의 셸 가드가 되돌린다
//     (service.Unit). 그때 update-pending.json을 update-bad.json으로 옮겨 다음 시작 때 그 판을 다시 받지 않게 한다.
const (
	PrevSuffix  = ".prev"
	PendingFile = "update-pending.json"
	BadFile     = "update-bad.json"
	startsFile  = PendingFile + ".starts"
	guardFile   = "last-update.json"
)

// Pending은 아직 확정되지 않은 업데이트다.
type Pending struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	SHA256  string    `json:"sha256"`
	Started time.Time `json:"started"`
}

func savePrev(exe string) error {
	in, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := exe + PrevSuffix + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // 성공하면 rename 후라 무해
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, exe+PrevSuffix)
}

func writeJSONFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func readPending(path string) (Pending, bool) {
	var p Pending
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &p) != nil || p.SHA256 == "" {
		return Pending{}, false
	}
	return p, true
}

func clearPending(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, PendingFile))
	_ = os.Remove(filepath.Join(stateDir, startsFile))
}

func markBad(stateDir, sha string) error {
	return writeJSONFile(filepath.Join(stateDir, guardFile), guard{SHA256: sha, At: time.Now(), Bad: true})
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Startup은 Agent가 시작할 때 부른다. 셸 가드가 되돌린 기록을 받아 그 판을 다시 받지 않게 하고,
// 지금 실행 파일이 확정 전인 새 판이면 Pending을 돌려준다 (Watcher로 지켜본다).
func Startup(stateDir, exe string, log *slog.Logger) *Pending {
	badPath := filepath.Join(stateDir, BadFile)
	if p, ok := readPending(badPath); ok {
		if err := markBad(stateDir, p.SHA256); err != nil {
			log.Warn("되돌린 판 기록 실패", "err", err)
		}
		log.Error("새 판이 시작에 계속 실패해 이전 판으로 되돌렸습니다", "version", p.To)
	}
	_ = os.Remove(badPath)

	p, ok := readPending(filepath.Join(stateDir, PendingFile))
	if !ok {
		clearPending(stateDir)
		return nil
	}
	sum, err := fileSHA256(exe)
	if err != nil || sum != p.SHA256 {
		clearPending(stateDir) // 교체가 끝나지 않았거나 이미 되돌린 경우
		return nil
	}
	return &p
}

// Outcome은 Watcher가 끝난 이유다.
type Outcome int

const (
	Interrupted Outcome = iota // 종료 신호, 또는 되돌릴 파일이 없음 (지금 판으로 계속)
	Committed                  // 새 판 확정
	RolledBack                 // 이전 판으로 되돌림 (호출자가 종료해야 한다)
)

// WatchOptions는 새 판을 지켜보는 기준이다.
type WatchOptions struct {
	Stable       time.Duration              // 이만큼 Hub에 계속 붙어 있으면 확정
	Deadline     time.Duration              // 이때까지 확정하지 못하고 Hub가 살아 있으면 되돌림
	HardDeadline time.Duration              // Hub가 죽어 있어도 이때는 되돌림 (그 판을 나쁜 판으로 표시하지는 않음)
	Poll         time.Duration              //
	Healthy      func() bool                // 입구 포트 등 추가 조건 (nil이면 없음)
	HubUp        func(context.Context) bool // Hub가 응답하는가
}

// DefaultWatchOptions는 운영 기준이다.
func DefaultWatchOptions(hubURL string, healthy func() bool) WatchOptions {
	return WatchOptions{Stable: time.Minute, Deadline: 3 * time.Minute, HardDeadline: 30 * time.Minute, Poll: 5 * time.Second,
		Healthy: healthy, HubUp: func(ctx context.Context) bool {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, hubURL+"/healthz", nil)
			if err != nil {
				return false
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		}}
}

// Watcher는 확정 전인 새 판을 지켜본다.
type Watcher struct {
	p             Pending
	exe, stateDir string
	o             WatchOptions
	log           *slog.Logger

	mu          sync.Mutex
	connectedAt time.Time
	everUp      bool
	ignoreHub   bool // 실기 시험: Hub 연결을 세지 않는다 (TestNoHubEnv)
}

// TestNoHubEnv는 "Hub에 못 붙는 판" 되돌리기를 실제 systemd에서 시험할 때 쓴다 (scripts/test-agent-rollback.sh hub).
// 값이 확정 전인 새 판의 SHA-256과 같을 때만, 그 판은 Hub에 붙어도 붙지 않은 것으로 센다 — 그래서 Deadline 뒤 되돌리고
// 나쁜 판으로 기록한다. 이전 판은 해시가 달라 영향이 없다. 유닛 환경은 root만 바꿀 수 있고, 할 수 있는 일은
// 확정 전인 그 판 하나를 되돌리는 것뿐이다. 실제로 연결을 끊지는 않으므로 연결 감지 자체는 시험하지 않는다.
const TestNoHubEnv = "DOUVE_TEST_ROLLBACK_SHA256"

// NewWatcher를 만든다.
func NewWatcher(p Pending, exe, stateDir string, o WatchOptions, log *slog.Logger) *Watcher {
	w := &Watcher{p: p, exe: exe, stateDir: stateDir, o: o, log: log}
	if v := os.Getenv(TestNoHubEnv); v != "" && v == p.SHA256 {
		w.ignoreHub = true
		log.Warn("되돌리기 시험: 이 판은 Hub 연결을 세지 않습니다", "env", TestNoHubEnv, "version", p.To)
	}
	return w
}

// SetConnected는 Hub 연결 상태를 알린다 (w가 nil이면 아무 일도 안 한다).
func (w *Watcher) SetConnected(connected bool) {
	if w == nil || w.ignoreHub {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !connected {
		w.connectedAt = time.Time{}
	} else if w.connectedAt.IsZero() {
		w.connectedAt = time.Now()
		w.everUp = true
	}
}

// connection은 지금 연결이 언제 시작됐는지(끊겼으면 0)와 한 번이라도 붙었는지를 돌려준다.
func (w *Watcher) connection() (time.Time, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.connectedAt, w.everUp
}

func (w *Watcher) stable() bool {
	at, _ := w.connection()
	return !at.IsZero() && time.Since(at) >= w.o.Stable && (w.o.Healthy == nil || w.o.Healthy())
}

// Run은 새 판을 확정하거나 되돌릴 때까지 기다린다.
func (w *Watcher) Run(ctx context.Context) Outcome {
	start := time.Now()
	w.log.Info("새 판을 지켜봅니다", "version", w.p.To, "from", w.p.From, "deadline", w.o.Deadline)
	t := time.NewTicker(w.o.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return Interrupted
		case <-t.C:
		}
		if w.stable() {
			clearPending(w.stateDir)
			w.log.Info("새 판을 확정했습니다", "version", w.p.To)
			return Committed
		}
		elapsed := time.Since(start)
		if elapsed < w.o.Deadline {
			continue
		}
		at, everUp := w.connection()
		// 방금 다시 붙었으면(Hub 재시작·망 끊김 직후) 안정 시간을 채울 기회를 준다
		if !at.IsZero() && time.Since(at) < w.o.Stable && elapsed < w.o.HardDeadline {
			continue
		}
		hubUp := w.o.HubUp(ctx)
		if ctx.Err() != nil {
			return Interrupted
		}
		if !hubUp && elapsed < w.o.HardDeadline {
			continue // Hub가 죽어 있으면 새 판 탓이 아니다
		}
		// 나쁜 판으로 기록하면 다음 빌드까지 받지 않으므로, 새 판 탓이 분명할 때만 기록한다:
		// Hub는 살아 있는데 한 번도 못 붙었거나, 안정적으로 붙어 있는데 입구 포트 등이 안 되는 경우.
		// 붙었다 끊겼다 하면 되돌리기만 하고 시간이 지나면 다시 받을 수 있게 둔다.
		bad := hubUp && (!everUp || (!at.IsZero() && time.Since(at) >= w.o.Stable))
		if err := w.rollback(bad); err != nil {
			w.log.Error("되돌리지 못했습니다, 지금 판으로 계속합니다", "err", err)
			return Interrupted
		}
		return RolledBack
	}
}

func (w *Watcher) rollback(bad bool) error {
	prev := w.exe + PrevSuffix
	if _, err := os.Stat(prev); err != nil {
		clearPending(w.stateDir)
		return fmt.Errorf("이전 판 파일 없음: %w", err)
	}
	if err := os.Rename(prev, w.exe); err != nil {
		return err
	}
	clearPending(w.stateDir)
	if bad {
		if err := markBad(w.stateDir, w.p.SHA256); err != nil {
			w.log.Warn("되돌린 판 기록 실패", "err", err)
		}
	}
	w.log.Error("새 판이 Hub에 안정적으로 붙지 못해 이전 판으로 되돌렸습니다", "version", w.p.To, "back_to", w.p.From)
	return nil
}
