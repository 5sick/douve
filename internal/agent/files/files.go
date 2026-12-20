// Package files는 브라우저 ↔ 서버 파일 올리기·내려받기다 (Hub를 거쳐 Agent WebSocket으로).
//
// 터미널처럼 그 계정의 권한으로만 읽고 쓴다: root면 `systemd-run --uid=<계정> --pipe`로 PID1이 만든 새
// 유닛에서 cat을 띄운다 (Agent 샌드박스와 무관, 권한 검사는 커널이). root가 아니면(개발·시험) 자기 계정만.
// 올리기는 "<경로>.douve-<sid>"에 받은 뒤 크기·SHA-256이 서명한 값과 같을 때만 mv로 바꿔 놓는다.
// 패스키 서명 확인(어떤 계정·경로·내용인지)은 호출자(Agent main, termauth)가 먼저 한다.
package files

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/proto"
	"hash"
	"io"
	"log/slog"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/agent/sockexec"
)

const (
	MaxSize   = 100 << 20 // 한 번에 100MB
	chunk     = 192 << 10 // 내려받기 조각 (base64 후 256KB, WebSocket 1MB 제한 안)
	ackEvery  = 1 << 20   // 올리기: 기본 1MB마다 받았다고 알림 (Hub가 ack_every로 더 작게 정할 수 있다)
	ackMin    = 16 << 10
	idleLimit = 2 * time.Minute
)

// Sender는 Hub로 메시지를 보낸다.
type Sender func(v any) error

// ValidPath는 경로 형식을 본다 (actions.ValidFilePath — Hub도 같은 규칙으로 미리 거른다).
func ValidPath(p string) error {
	if !actions.ValidFilePath(p) {
		return errors.New("잘못된 경로")
	}
	return nil
}

// PutAction·GetAction은 패스키로 서명하는 작업 문자열이다 (Hub와 같은 internal/actions).
func PutAction(user string, size int64, sha string, path string) string {
	return actions.FilePut(user, size, sha, path)
}
func GetAction(user, path string) string { return actions.FileGet(user, path) }

type transfer struct {
	sid   string
	user  string
	path  string
	tmp   string
	size  int64
	sha   string
	cmd   *sockexec.Cmd
	stdin io.WriteCloser
	hash  hash.Hash
	got   int64
	acked int64
	ackN  int64         // 이만큼 쓸 때마다 file_ack
	done  chan struct{} // 쓰는 프로세스가 끝남

	// 받은 조각은 줄에 넣고 따로 쓴다: 디스크가 멈춰도 Hub 메시지를 읽는 쪽(Agent 연결 전체)은 막히지 않는다.
	in      chan []byte
	written chan struct{} // 줄을 다 썼음 (writer 끝)
	queued  int64         // 줄에 넣은 양 (Chunk만 쓴다)
	werr    error         // writer가 만난 쓰기 오류

	mu       sync.Mutex
	closed   bool // in을 닫았음
	lastSeen time.Time
	stopped  sync.Once
}

// queueChunks는 전송 하나의 줄 크기다. 브라우저는 확인(1MB) 전에 2MB까지 보내므로(192KB 조각 11개쯤) 넉넉하다.
// 줄이 차면 기다리지 않고 전송을 멈춘다.
const queueChunks = 32

func (t *transfer) closeIn() {
	t.mu.Lock()
	if !t.closed {
		t.closed = true
		close(t.in)
	}
	t.mu.Unlock()
}

func (t *transfer) seen() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastSeen
}

// Manager는 진행 중인 전송을 가진다.
type Manager struct {
	log     *slog.Logger
	send    func() Sender
	allowed func(name string) bool
	euid    int

	mu     sync.Mutex
	active map[string]*transfer
	gets   map[string]*download
}

// download은 진행 중인 내려받기. Hub가 window를 주면(새 Hub) 브라우저에 보낸 만큼(file_window)만 앞서 보낸다:
// 느린 브라우저 때문에 Hub가 이 Agent 연결 전체(터미널·다른 전송)를 기다리지 않게.
type download struct {
	mu        sync.Mutex
	acked     int64
	cancelled bool
	wake      chan struct{} // 확인·취소 알림 (1칸)
}

func (d *download) poke() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func NewManager(log *slog.Logger, send func() Sender, allowed func(string) bool) *Manager {
	return &Manager{log: log, send: send, allowed: allowed, euid: os.Geteuid(), active: map[string]*transfer{}, gets: map[string]*download{}}
}

func (m *Manager) emit(v any) {
	if s := m.send(); s != nil {
		_ = s(v)
	}
}

func (m *Manager) fail(sid string, err error) {
	m.log.Warn("파일 전송 실패", "sid", sid, "err", err)
	m.emit(proto.File{Type: proto.FileError, SID: sid, Error: err.Error()})
}

// command는 그 계정으로 sh 스크립트를 실행한다. 입출력은 소켓 쌍이다 (파이프는 SELinux에서 systemd-run
// --pipe로 PID1에 넘길 수 없다, sockexec 참고). separateStderr면 표준 오류를 따로 받는다.
func (m *Manager) command(ctx context.Context, separateStderr bool, account, script string, args ...string) (*sockexec.Cmd, error) {
	if m.euid != 0 {
		cur, err := user.Current()
		if err != nil || cur.Username != account {
			return nil, fmt.Errorf("root가 아니면 자기 계정만: %s", account)
		}
		cmd, err := sockexec.Command(ctx, separateStderr, "/bin/sh", append([]string{"-c", script, "sh"}, args...)...)
		if err != nil {
			return nil, err
		}
		cmd.Dir = cur.HomeDir
		return cmd, nil
	}
	full := append([]string{"--wait", "--pipe", "--quiet", "--collect", "--uid=" + account,
		"-p", "WorkingDirectory=~", "--", "/bin/sh", "-c", script, "sh"}, args...)
	return sockexec.Command(ctx, separateStderr, "systemd-run", full...)
}

// run은 짧은 명령(mv·rm)을 실행하고 출력을 돌려준다.
func (m *Manager) run(account, script string, args ...string) (string, error) {
	cmd, err := m.command(context.Background(), false, account, script, args...)
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	cmd.StdinWriter().Close()
	out, _ := io.ReadAll(cmd.StdoutReader())
	return strings.TrimSpace(string(out)), cmd.Wait()
}

func (m *Manager) check(sid, account, path string) error {
	if len(sid) < 8 || len(sid) > 64 {
		return errors.New("잘못된 전송 ID")
	}
	if !m.allowed(account) {
		return fmt.Errorf("허용되지 않은 계정: %s", account)
	}
	return ValidPath(path)
}

// Put은 올리기를 시작한다. 이어서 Chunk·End가 온다. ack는 Hub가 바라는 받았다고 알리는 간격(0이면 1MB):
// 새 Hub는 작게 잡아 Agent 연결에 쌓이는 올리기 양을 줄인다 (느린 링크에서 터미널 입력이 그 뒤에 밀리지 않게).
func (m *Manager) Put(sid, account, path string, size int64, sha string, ack int64) {
	if err := m.check(sid, account, path); err != nil {
		m.fail(sid, err)
		return
	}
	if size < 0 || size > MaxSize {
		m.fail(sid, fmt.Errorf("파일은 %dMB까지입니다", MaxSize>>20))
		return
	}
	if b, err := hex.DecodeString(sha); err != nil || len(b) != 32 {
		m.fail(sid, errors.New("잘못된 SHA-256"))
		return
	}
	tmp := path + ".douve-" + sid
	cmd, err := m.command(context.Background(), false, account, `umask 077; exec cat > "$1"`, tmp)
	if err != nil {
		m.fail(sid, err)
		return
	}
	if err := cmd.Start(); err != nil {
		m.fail(sid, err)
		return
	}
	stdin := cmd.StdinWriter()
	var errOut strings.Builder
	outDone := make(chan struct{})
	go func() { _, _ = io.Copy(&errOut, cmd.StdoutReader()); close(outDone) }()
	t := &transfer{sid: sid, user: account, path: path, tmp: tmp, size: size, sha: sha, cmd: cmd, stdin: stdin,
		hash: sha256.New(), lastSeen: time.Now(), done: make(chan struct{}), ackN: ackEvery,
		in: make(chan []byte, queueChunks), written: make(chan struct{})}
	m.mu.Lock()
	if _, dup := m.active[sid]; dup || len(m.active) >= 8 {
		m.mu.Unlock()
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		m.fail(sid, errors.New("동시 전송이 너무 많습니다"))
		return
	}
	if ack > 0 {
		t.ackN = min(max(ack, ackMin), ackEvery)
	}
	m.active[sid] = t
	m.mu.Unlock()
	go m.write(t)
	go func() {
		<-outDone
		err := cmd.Wait()
		if err != nil && errOut.Len() > 0 {
			m.log.Debug("파일 쓰기", "sid", sid, "out", strings.TrimSpace(errOut.String()))
		}
		close(t.done)
	}()
	m.log.Info("파일 올리기 시작", "sid", sid, "user", account, "path", path, "size", size)
	m.emit(proto.File{Type: proto.FileReady, SID: sid, AckEvery: t.ackN})
}

func (m *Manager) get(sid string) *transfer {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[sid]
}

func (m *Manager) drop(sid string) {
	m.mu.Lock()
	delete(m.active, sid)
	m.mu.Unlock()
}

// Chunk는 올리는 내용 한 조각 (base64). Hub 메시지를 읽는 쪽에서 불리므로 절대 기다리지 않는다.
func (m *Manager) Chunk(sid, b64 string) {
	t := m.get(sid)
	if t == nil {
		return
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || t.queued+int64(len(data)) > t.size {
		m.abort(t, errors.New("받은 내용이 서명한 크기와 다릅니다"))
		return
	}
	full := false
	t.mu.Lock()
	if t.closed { // 끝낸 뒤에 온 조각
		t.mu.Unlock()
		return
	}
	select {
	case t.in <- data:
		t.queued += int64(len(data))
		t.lastSeen = time.Now()
	default:
		full = true
	}
	t.mu.Unlock()
	if full {
		m.abort(t, errors.New("서버에서 파일을 쓰는 속도가 따라오지 못합니다 (디스크를 확인하세요)"))
	}
}

// write는 줄의 조각을 차례로 쓰고, 쓴 만큼 받았다고 알린다.
func (m *Manager) write(t *transfer) {
	defer close(t.written)
	for data := range t.in {
		if t.werr != nil {
			continue // 줄 비우기
		}
		if _, err := t.stdin.Write(data); err != nil {
			t.werr = err
			go m.abort(t, errors.New("쓰기 실패 (권한·디스크를 확인하세요)"))
			continue
		}
		_, _ = t.hash.Write(data)
		t.got += int64(len(data))
		if t.got-t.acked >= t.ackN || t.got == t.size {
			t.acked = t.got
			m.emit(proto.File{Type: proto.FileAck, SID: t.sid, Bytes: t.got})
		}
	}
}

// End는 올리기를 끝낸다: 크기·SHA-256이 맞으면 제자리로, 아니면 지운다.
func (m *Manager) End(sid string) {
	t := m.get(sid)
	if t == nil {
		return
	}
	t.closeIn()
	select {
	case <-t.written:
	case <-time.After(30 * time.Second):
		m.abort(t, errors.New("쓰기가 끝나지 않습니다"))
		return
	}
	if t.werr != nil {
		return // writer가 이미 멈췄다
	}
	_ = t.stdin.Close()
	select {
	case <-t.done:
	case <-time.After(30 * time.Second):
		m.abort(t, errors.New("쓰기가 끝나지 않습니다"))
		return
	}
	sum := hex.EncodeToString(t.hash.Sum(nil))
	if t.cmd.ProcessState == nil || !t.cmd.ProcessState.Success() {
		m.abort(t, errors.New("파일을 쓸 수 없습니다 (경로·권한을 확인하세요)"))
		return
	}
	if t.got != t.size || sum != t.sha {
		m.abort(t, errors.New("받은 내용이 서명한 내용과 다릅니다"))
		return
	}
	if out, err := m.run(t.user, `exec mv -f -- "$1" "$2"`, t.tmp, t.path); err != nil {
		if out == "" {
			out = err.Error()
		}
		err = fmt.Errorf("옮기기 실패: %s", out)
		m.abort(t, err)
		return
	}
	m.drop(sid)
	m.log.Info("파일 올리기 완료", "sid", sid, "user", t.user, "path", t.path, "size", t.size)
	m.emit(proto.File{Type: proto.FileDone, SID: sid, Size: t.size, SHA256: sum})
}

// abort는 올리기를 멈추고 임시 파일을 지운다.
func (m *Manager) abort(t *transfer, why error) {
	first := false
	t.stopped.Do(func() { first = true })
	if !first {
		return
	}
	m.drop(t.sid)
	t.closeIn()
	_ = t.stdin.Close()
	if t.cmd != nil && t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	go func() {
		<-t.done
		_, _ = m.run(t.user, `exec rm -f -- "$1"`, t.tmp)
	}()
	m.fail(t.sid, why)
}

// Cancel은 브라우저가 끊었을 때.
func (m *Manager) Cancel(sid string) {
	if t := m.get(sid); t != nil {
		m.abort(t, errors.New("취소됨"))
	}
	m.mu.Lock()
	d := m.gets[sid]
	m.mu.Unlock()
	if d != nil {
		d.mu.Lock()
		d.cancelled = true
		d.mu.Unlock()
		d.poke()
	}
}

// Window는 Hub가 브라우저에 보낸 양 (내려받기 흐름 제어). Hub 메시지를 읽는 쪽에서 불리므로 기다리지 않는다.
func (m *Manager) Window(sid string, bytes int64) {
	m.mu.Lock()
	d := m.gets[sid]
	m.mu.Unlock()
	if d == nil {
		return
	}
	d.mu.Lock()
	if bytes > d.acked {
		d.acked = bytes
	}
	d.mu.Unlock()
	d.poke()
}

// waitWindow는 보낸 양 - 확인된 양이 window 안이 될 때까지 기다린다. 취소·시간 초과면 오류.
func (d *download) waitWindow(ctx context.Context, sent, window int64) error {
	for {
		d.mu.Lock()
		cancelled, acked := d.cancelled, d.acked
		d.mu.Unlock()
		if cancelled {
			return errCancelled
		}
		if sent-acked <= window {
			return nil
		}
		select {
		case <-d.wake:
		case <-ctx.Done():
			return errors.New("시간 초과")
		case <-time.After(idleLimit):
			return errors.New("브라우저가 받지 않습니다 (시간 초과)")
		}
	}
}

var errCancelled = errors.New("취소됨")

// ReapIdle은 오래 멈춘 올리기를 정리한다 (주기적으로 호출).
func (m *Manager) ReapIdle() {
	m.mu.Lock()
	var idle []*transfer
	for _, t := range m.active {
		if time.Since(t.seen()) > idleLimit {
			idle = append(idle, t)
		}
	}
	m.mu.Unlock()
	for _, t := range idle {
		m.abort(t, errors.New("시간 초과"))
	}
}

// Get은 내려받기: 그 계정 권한으로 읽어 조각으로 보낸다. 끝에 크기·SHA-256.
// window > 0이면 Hub가 확인한 양(Window)보다 window바이트 넘게 앞서지 않는다 (0: 예전 Hub, 흐름 제어 없음).
func (m *Manager) Get(sid, account, path string, window int64) {
	if err := m.check(sid, account, path); err != nil {
		m.fail(sid, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	d := &download{wake: make(chan struct{}, 1)}
	m.mu.Lock()
	m.gets[sid] = d
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.gets, sid)
		m.mu.Unlock()
	}()
	cmd, err := m.command(ctx, true, account, `[ -f "$1" ] || { echo "파일이 아닙니다" >&2; exit 2; }; exec cat -- "$1"`, path)
	if err != nil {
		m.fail(sid, err)
		return
	}
	if err := cmd.Start(); err != nil {
		m.fail(sid, err)
		return
	}
	cmd.StdinWriter().Close()
	stdout := cmd.StdoutReader()
	var errOut strings.Builder
	errDone := make(chan struct{})
	go func() { _, _ = io.Copy(&errOut, cmd.StderrReader()); close(errDone) }()
	m.log.Info("파일 내려받기", "sid", sid, "user", account, "path", path)
	h := sha256.New()
	buf := make([]byte, chunk)
	var total int64
	for {
		n, rerr := io.ReadFull(stdout, buf)
		if n > 0 {
			total += int64(n)
			if total > MaxSize {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				m.fail(sid, fmt.Errorf("파일은 %dMB까지입니다", MaxSize>>20))
				return
			}
			h.Write(buf[:n])
			m.emit(proto.File{Type: proto.FileData, SID: sid, Data: base64.StdEncoding.EncodeToString(buf[:n])})
			if window > 0 {
				if err := d.waitWindow(ctx, total, window); err != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					if errors.Is(err, errCancelled) {
						m.log.Info("파일 내려받기 취소", "sid", sid)
						return // Hub가 이미 끝냈다
					}
					m.fail(sid, err)
					return
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	<-errDone
	if err := cmd.Wait(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if msg == "" {
			msg = "읽을 수 없습니다 (경로·권한을 확인하세요)"
		} else if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		m.fail(sid, errors.New(msg))
		return
	}
	m.emit(proto.File{Type: proto.FileDone, SID: sid, Size: total, SHA256: hex.EncodeToString(h.Sum(nil))})
}
