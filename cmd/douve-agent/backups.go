package main

// 앱·서버 데이터 백업. 무엇을·언제·어디로는 관리자가 Hub 화면에서 정한다.
// 앱이 있는 서버: Hub의 backup_make(작업 내용) → 샌드박스 밖 도우미가 사본을 만들어 암호화
// (이 서버 보관함 키 + 신뢰 목록의 백업 복구 키) → 조각으로 Hub에 보낸다 (Hub는 받는 노드로 넘기기만 한다).
// 받는 노드: backup_store 조각을 정해진 폴더에만 쓰고, 크기·SHA-256을 확인한 뒤 확정하고, 보존 규칙을
// 스스로 적용한다. 받는 노드와 Hub는 사본을 풀 수 없다.
// 사본마다 이 서버만 만들 수 있는 표시(backup.CopyMAC)를 달아 받는 노드가 옆에 보관한다(<시각>.dbk.json).
//
// 되돌리기: Hub의 backup_restore(사람의 패스키 서명) → 이 서버가 서명을 먼저 확인 → 받는 노드가 backup_fetch로
// 사본을 조각으로 보냄 → Hub → 이 서버 backup_restore_data → 크기·SHA-256(서명한 값)·사본 표시를 확인한 뒤에만
// 도우미(샌드박스 밖)가 풀어 넣는다 (backup.Restore).

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/agent/apps"
	"github.com/5sick/douve/internal/agent/backup"
	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/update"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/vault"
)

const (
	backupChunk   = 256 << 10
	backupWindow  = 8               // 받는 쪽 확인 없이 보낼 수 있는 조각 수
	backupAckWait = 2 * time.Minute // 확인이 이만큼 없으면 그만둔다
	backupMaxSize = 50 << 30        // 사본 하나 최대 (받는 쪽)
	backupMinFree = 1 << 30         // 받는 쪽 디스크에 남겨 둘 여유
)

func backupOutDir() string   { return filepath.Join(update.StateDir(), "backup-out") }
func backupStoreDir() string { return filepath.Join(update.StateDir(), "backups") }
func backupInDir() string    { return filepath.Join(update.StateDir(), "backup-in") }

const copyTimeFormat = "20060102T150405Z"

// copyMeta는 받는 노드가 사본 옆에 두는 표시 파일(<시각>.dbk.json)이다.
type copyMeta struct {
	Created   int64  `json:"created"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	MAC       string `json:"mac"`
	Reason    string `json:"reason,omitempty"`     // "pre-restore": 되돌리기 전 백업
	KeepUntil int64  `json:"keep_until,omitempty"` // 이때까지 보존 규칙으로 지우지 않는다 (되돌리기 전후 사본)
}

// maxPin은 보존 규칙을 건너뛰는 최대 기간이다 (Hub가 더 길게 보내도).
const maxPin = 30 * 24 * time.Hour

func validCopyFile(f string) bool {
	t, ok := strings.CutSuffix(f, ".dbk")
	if !ok {
		return false
	}
	_, err := time.Parse(copyTimeFormat, t)
	return err == nil && len(f) == len(copyTimeFormat)+4
}

type backupOut struct {
	acks   chan int64
	cancel context.CancelFunc
}

type backupIn struct {
	f       *os.File
	path    string
	final   string
	h       hash.Hash
	next    int64
	written int64
}

type backupRuntime struct {
	nodeID int64
	key    *ecdh.PrivateKey
	trust  *termauth.Store
	send   func(v any) error
	log    *slog.Logger
	helper func(ctx context.Context, op string, in appHelperInput) (json.RawMessage, error)

	mu   sync.Mutex
	busy bool // 만들기·되돌리기는 한 번에 하나
	out  map[string]*backupOut
	in   map[string]*backupIn
	rin  map[string]*restoreIn // 되돌리기: 받는 중인 사본
}

func newBackupRuntime(a *appRuntime, trust *termauth.Store) *backupRuntime {
	return &backupRuntime{nodeID: a.nodeID, key: a.key, trust: trust, send: a.send, log: a.log.With("part", "backup"),
		helper: a.helper, out: map[string]*backupOut{}, in: map[string]*backupIn{},
		rin: map[string]*restoreIn{}}
}

// report는 이 서버의 앱(서비스·볼륨·라벨 권장값)과 맡아 둔 사본 목록을 Hub에 알린다 (일정은 Hub가 정한다).
func (b *backupRuntime) report(ctx context.Context) {
	apps := []backup.App{}
	if cs, err := appContainers(ctx); err == nil {
		apps = backup.Apps(backupContainers(cs))
	}
	_ = b.send(map[string]any{"type": "backup_report", "apps": apps, "has_recovery_key": b.recoveryKey() != "",
		"stored": storedCopies()})
}

func backupContainers(cs []collect.Container) []backup.Container {
	out := make([]backup.Container, 0, len(cs))
	for _, c := range cs {
		bc := backup.Container{Name: c.Name, State: c.State, Labels: quadletAsApp(c.Labels), Engine: c.Engine, Owner: c.Owner}
		for _, m := range c.Mounts {
			bc.Mounts = append(bc.Mounts, backup.Mount{Type: m.Type, Name: m.Name, Source: m.Source, Destination: m.Destination})
		}
		out = append(out, bc)
	}
	return out
}

type storedCopy struct {
	SrcNode int64        `json:"src_node"`
	Name    string       `json:"name"`
	Count   int          `json:"count"`
	Bytes   int64        `json:"bytes"`
	Latest  int64        `json:"latest"` // 유닉스 초
	Copies  []storedFile `json:"copies"` // 최근 것부터
}

// storedFile은 맡은 사본 하나다. 표시(mac)가 있는 것만 화면에서 되돌릴 수 있다.
type storedFile struct {
	File      string `json:"file"`
	Created   int64  `json:"created,omitempty"` // 앱 서버가 만든 시각 (표시 파일)
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	Marked    bool   `json:"marked"`
	Reason    string `json:"reason,omitempty"`
	KeepUntil int64  `json:"keep_until,omitempty"`
}

// storedCopies는 이 노드가 맡아 둔 사본 요약이다 (보낸 서버·백업별).
func storedCopies() []storedCopy {
	out := []storedCopy{}
	srcs, _ := os.ReadDir(backupStoreDir())
	for _, sd := range srcs {
		var src int64
		if _, err := fmt.Sscan(sd.Name(), &src); err != nil || !sd.IsDir() {
			continue
		}
		jobs, _ := os.ReadDir(filepath.Join(backupStoreDir(), sd.Name()))
		for _, jd := range jobs {
			if !jd.IsDir() || !backup.ValidName(jd.Name()) {
				continue
			}
			c := storedCopy{SrcNode: src, Name: jd.Name(), Copies: []storedFile{}}
			dir := filepath.Join(backupStoreDir(), sd.Name(), jd.Name())
			files, _ := os.ReadDir(dir)
			for _, f := range files {
				if !validCopyFile(f.Name()) {
					continue
				}
				t, _ := time.Parse(copyTimeFormat, strings.TrimSuffix(f.Name(), ".dbk"))
				if info, err := f.Info(); err == nil {
					c.Count++
					c.Bytes += info.Size()
					c.Latest = max(c.Latest, t.Unix())
					sf := storedFile{File: f.Name(), Size: info.Size()}
					if m, err := readCopyMeta(filepath.Join(dir, f.Name())); err == nil && m.Size == info.Size() {
						sf.Created, sf.SHA256, sf.Marked, sf.Reason, sf.KeepUntil = m.Created, m.SHA256, m.MAC != "", m.Reason, m.KeepUntil
					}
					c.Copies = append(c.Copies, sf)
				}
			}
			sort.Slice(c.Copies, func(i, j int) bool { return c.Copies[i].File > c.Copies[j].File })
			if c.Count > 0 {
				out = append(out, c)
			}
		}
	}
	return out
}

func readCopyMeta(file string) (copyMeta, error) {
	var m copyMeta
	raw, err := os.ReadFile(file + ".json")
	if err != nil {
		return m, err
	}
	if len(raw) > 4096 || json.Unmarshal(raw, &m) != nil || len(m.SHA256) != 64 {
		return m, errors.New("표시 파일 형식 오류")
	}
	return m, nil
}

func (b *backupRuntime) recoveryKey() string {
	if t := b.trust.Current(); t != nil {
		return t.BackupKey
	}
	return ""
}

func (b *backupRuntime) handle(ctx context.Context, typ string, raw []byte) bool {
	var m struct {
		RID     string             `json:"rid"`
		Job     *backup.Job        `json:"job"`
		Name    string             `json:"name"`
		Seq     int64              `json:"seq"`
		Data    string             `json:"data"`
		Last    bool               `json:"last"`
		Size    int64              `json:"size"`
		SHA256  string             `json:"sha256"`
		Src     int64              `json:"src_node"`
		Created int64              `json:"created"`
		MAC     string             `json:"mac"`
		File    string             `json:"file"`
		Sel     backup.RestoreSel  `json:"selection"`
		Auth    *termauth.OpenAuth `json:"auth"`
		Reason  string             `json:"reason"`
		Keep    int64              `json:"keep_until"`
		Pin     string             `json:"pin"`
	}
	switch typ {
	case "backup_scan":
		go b.report(ctx)
		return true
	case "backup_make", "backup_ack", "backup_store", "backup_abort", "backup_fetch", "backup_restore", "backup_restore_data":
	default:
		return false
	}
	if json.Unmarshal(raw, &m) != nil || len(m.RID) < 8 || len(m.RID) > 40 {
		return true
	}
	switch typ {
	case "backup_make":
		if m.Job == nil {
			return true
		}
		go b.make(ctx, m.RID, *m.Job)
	case "backup_ack":
		b.mu.Lock()
		o := b.out[m.RID]
		b.mu.Unlock()
		if o != nil {
			select {
			case o.acks <- m.Seq:
			default:
			}
		}
	case "backup_store":
		b.store(m.RID, m.Src, m.Name, m.Seq, m.Data, m.Last, m.Size, m.SHA256,
			copyMeta{Created: m.Created, MAC: m.MAC, Reason: m.Reason, KeepUntil: m.Keep}, m.Pin)
	case "backup_fetch":
		go b.fetch(ctx, m.RID, m.Src, m.Name, m.File)
	case "backup_restore":
		go b.restoreBegin(m.RID, m.Name, m.Created, m.SHA256, m.Sel, m.Auth)
	case "backup_restore_data":
		b.restoreData(ctx, m.RID, m.Seq, m.Data, m.Last, m.Size, m.SHA256, m.Created, m.MAC)
	case "backup_abort": // 받는 쪽이면 받던 파일을 지우고, 보내는 쪽이면 만들기·보내기를 그만둔다
		b.abortIn(m.RID)
		b.abortRestore(m.RID)
		b.mu.Lock()
		if o := b.out[m.RID]; o != nil {
			o.cancel()
		}
		b.mu.Unlock()
	}
	return true
}

// ---- 앱이 있는 서버: 만들어 보내기 ----

func (b *backupRuntime) make(ctx context.Context, rid string, job backup.Job) {
	project := job.Name
	fail := func(err error) {
		b.log.Warn("백업 실패", "backup", project, "err", err)
		_ = b.send(map[string]any{"type": "backup_made", "rid": rid, "ok": false, "error": err.Error()})
	}
	if b.key == nil {
		fail(errors.New("이 서버에서는 백업을 만들 수 없습니다 (root가 아님)"))
		return
	}
	if !backup.ValidName(job.Name) {
		fail(errors.New("잘못된 백업 이름"))
		return
	}
	b.mu.Lock()
	if b.busy {
		b.mu.Unlock()
		fail(errors.New("다른 백업을 만드는 중입니다"))
		return
	}
	b.busy = true
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	o := &backupOut{acks: make(chan int64, backupWindow*2), cancel: cancel}
	b.out[rid] = o
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.busy = false
		delete(b.out, rid)
		b.mu.Unlock()
	}()

	recipients := []string{vault.PublicKey(b.key)}
	if k := b.recoveryKey(); k != "" {
		recipients = append(recipients, k)
	}
	_ = os.MkdirAll(backupOutDir(), 0o700)
	file := filepath.Join(backupOutDir(), rid+".dbk")
	defer os.Remove(file)
	res, err := b.helper(ctx, "backup-make", appHelperInput{NodeID: b.nodeID, Job: &job, Recipients: recipients, Out: file})
	if err != nil {
		fail(err)
		return
	}
	var made struct {
		Size    int64  `json:"size"`
		SHA256  string `json:"sha256"`
		Files   int    `json:"files"`
		Bytes   int64  `json:"bytes"`
		Created int64  `json:"created"`
	}
	if err := json.Unmarshal(res, &made); err != nil {
		fail(err)
		return
	}
	// 이 서버만 만들 수 있는 사본 표시 (되돌릴 때 받는 노드·Hub가 만든 가짜 사본을 거부한다)
	mac := backup.CopyMAC(b.key, b.nodeID, job.Name, made.SHA256, made.Created)
	_ = b.send(map[string]any{"type": "backup_made", "rid": rid, "ok": true, "size": made.Size, "sha256": made.SHA256,
		"files": made.Files, "bytes": made.Bytes, "recovery_key": len(recipients) > 1, "created": made.Created, "mac": mac})
	if err := b.stream(ctx, rid, "backup_data", file, made.Size, made.SHA256, nil, o); err != nil {
		b.log.Warn("백업 보내기 실패", "backup", project, "err", err)
		_ = b.send(map[string]any{"type": "backup_sent", "rid": rid, "ok": false, "error": err.Error()})
		return
	}
	b.log.Info("백업 보냄", "backup", project, "size", made.Size)
}

// stream은 파일을 조각(typ)으로 보낸다. 마지막 조각에 크기·SHA-256과 extra를 싣는다.
func (b *backupRuntime) stream(ctx context.Context, rid, typ, file string, size int64, sum string, extra map[string]any, o *backupOut) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, backupChunk)
	var seq, acked int64 = 0, -1
	for {
		for seq-acked > backupWindow {
			select {
			case a := <-o.acks:
				acked = max(acked, a)
			case <-time.After(backupAckWait):
				return errors.New("받는 쪽 확인이 없습니다")
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		n, rerr := io.ReadFull(f, buf)
		last := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !last {
			return rerr
		}
		msg := map[string]any{"type": typ, "rid": rid, "seq": seq, "data": base64.StdEncoding.EncodeToString(buf[:n]), "last": last}
		if last {
			msg["size"], msg["sha256"] = size, sum
			for k, v := range extra {
				msg[k] = v
			}
		}
		if err := b.send(msg); err != nil {
			return err
		}
		if last {
			break
		}
		seq++
	}
	// 마지막 조각까지 받았다는 확인 (받는 쪽이 검사·확정은 따로 Hub에 알린다)
	for acked < seq {
		select {
		case a := <-o.acks:
			acked = max(acked, a)
		case <-time.After(backupAckWait):
			return errors.New("받는 쪽 확인이 없습니다")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// makeBackupFile은 도우미(샌드박스 밖, root)의 실제 작업이다: 작업 내용을 이 서버 컨테이너·라벨로 풀어
// 사본을 만들어 out에 쓴다. 이 서버 디스크 여유가 backupMinFree 아래로 내려가면 그만둔다.
func makeBackupFile(ctx context.Context, in appHelperInput) (json.RawMessage, error) {
	if !filepath.IsAbs(in.Out) || filepath.Dir(in.Out) != backupOutDir() || in.Job == nil {
		return nil, errors.New("입력 오류")
	}
	var to []*ecdh.PublicKey
	for _, s := range in.Recipients {
		k, err := vault.ParsePublicKey(s)
		if err != nil {
			return nil, errors.New("받는 키 형식 오류")
		}
		to = append(to, k)
	}
	var conts []backup.Container
	if len(in.Job.Services) > 0 {
		cs, err := appContainers(ctx)
		if err != nil {
			return nil, fmt.Errorf("docker·podman에 접속할 수 없습니다: %v", err)
		}
		conts = backupContainers(cs)
	}
	plan, err := backup.Resolve(*in.Job, conts)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(in.Out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	now := time.Now()
	info, err := backup.Make(ctx, backup.NewCLI(conts), "", in.NodeID, plan, to, io.MultiWriter(&freeGuard{w: f, dir: backupOutDir()}, h), now)
	st, _ := f.Stat()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(in.Out)
		return nil, err
	}
	return json.Marshal(map[string]any{"size": st.Size(), "sha256": hex.EncodeToString(h.Sum(nil)), "files": info.Files, "bytes": info.Bytes,
		"created": now.Unix()})
}

// freeGuard는 64MB마다 디스크 여유를 확인한다 (사본 만들다 서버 디스크를 채우지 않게).
type freeGuard struct {
	w     io.Writer
	dir   string
	since int64
}

func (g *freeGuard) Write(p []byte) (int, error) {
	if g.since += int64(len(p)); g.since >= 64<<20 {
		g.since = 0
		if free := freeBytes(g.dir); free >= 0 && free < backupMinFree {
			return 0, fmt.Errorf("이 서버 디스크 여유가 부족해 그만뒀습니다 (%dMB)", free>>20)
		}
	}
	return g.w.Write(p)
}

// ---- 받는 노드: 정해진 폴더에만 쓰고 확인 뒤 확정 ----

// pin: 되돌리기 전 백업이면 되돌릴 사본 파일 — 그 사본도 meta.KeepUntil까지 지우지 않는다.
func (b *backupRuntime) store(rid string, src int64, project string, seq int64, data string, last bool, size int64, sum string, meta copyMeta, pin string) {
	reply := func(t string, v map[string]any) {
		v["type"], v["rid"] = t, rid
		_ = b.send(v)
	}
	fail := func(err error) {
		b.abortIn(rid)
		reply("backup_stored", map[string]any{"ok": false, "error": err.Error()})
	}
	chunk, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(chunk) > backupChunk {
		fail(errors.New("조각 형식 오류"))
		return
	}
	b.mu.Lock()
	in := b.in[rid]
	b.mu.Unlock()
	if in == nil {
		if seq != 0 || src <= 0 || !backup.ValidName(project) {
			return // 시작 조각이 아니면 버린다 (이미 그만둔 전송)
		}
		dir := filepath.Join(backupStoreDir(), fmt.Sprint(src), project)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			fail(err)
			return
		}
		if free := freeBytes(dir); free >= 0 && free < backupMinFree {
			fail(fmt.Errorf("디스크 여유가 부족합니다 (%dMB)", free>>20))
			return
		}
		// 같은 초에 끝난 다른 사본(예: 되돌리기 전 백업)을 덮어쓰지 않게 비어 있는 다음 초로
		now := time.Now().UTC()
		final := filepath.Join(dir, now.Format(copyTimeFormat)+".dbk")
		for i := 1; i < 60 && fileExists(final, final+".part"); i++ {
			final = filepath.Join(dir, now.Add(time.Duration(i)*time.Second).Format(copyTimeFormat)+".dbk")
		}
		if fileExists(final, final+".part") {
			fail(errors.New("사본 이름을 정할 수 없습니다"))
			return
		}
		f, err := os.OpenFile(final+".part", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fail(err)
			return
		}
		in = &backupIn{f: f, path: final + ".part", final: final, h: sha256.New()}
		b.mu.Lock()
		b.in[rid] = in
		b.mu.Unlock()
	}
	if seq != in.next {
		fail(fmt.Errorf("조각 순서 오류 (%d, 기대 %d)", seq, in.next))
		return
	}
	if in.written+int64(len(chunk)) > backupMaxSize {
		fail(errors.New("사본이 너무 큽니다"))
		return
	}
	if _, err := in.f.Write(chunk); err != nil {
		fail(err)
		return
	}
	in.h.Write(chunk)
	in.written += int64(len(chunk))
	in.next++
	reply("backup_ack", map[string]any{"seq": seq})
	if !last {
		return
	}
	got := hex.EncodeToString(in.h.Sum(nil))
	if err := in.f.Close(); err != nil {
		fail(err)
		return
	}
	if in.written != size || got != sum {
		fail(errors.New("받은 사본의 크기·SHA-256이 맞지 않습니다"))
		return
	}
	// 표시 파일 먼저 (사본만 있고 표시가 없으면 화면에서 되돌릴 수 없을 뿐 — 반대는 없게)
	if meta.KeepUntil > 0 {
		meta.KeepUntil = min(meta.KeepUntil, time.Now().Add(maxPin).Unix())
	}
	if meta.Reason != "pre-restore" {
		meta.Reason = ""
	}
	if meta.MAC != "" && len(meta.MAC) <= 128 && meta.Created > 0 {
		meta.Size, meta.SHA256 = in.written, got
		mb, _ := json.Marshal(meta)
		if err := os.WriteFile(in.final+".json", mb, 0o600); err != nil {
			fail(err)
			return
		}
	}
	if err := os.Rename(in.path, in.final); err != nil {
		os.Remove(in.final + ".json")
		fail(err)
		return
	}
	b.mu.Lock()
	delete(b.in, rid)
	b.mu.Unlock()
	if validCopyFile(pin) && meta.KeepUntil > 0 {
		pinCopy(filepath.Join(filepath.Dir(in.final), pin), meta.KeepUntil)
	}
	removed := prune(filepath.Dir(in.final))
	b.log.Info("백업 받음", "backup", project, "from", src, "size", in.written, "pruned", removed)
	reply("backup_stored", map[string]any{"ok": true, "name": filepath.Base(in.final), "size": in.written, "pruned": removed})
}

func fileExists(ps ...string) bool {
	for _, p := range ps {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

func (b *backupRuntime) abortIn(rid string) {
	b.mu.Lock()
	in := b.in[rid]
	delete(b.in, rid)
	b.mu.Unlock()
	if in != nil {
		in.f.Close()
		os.Remove(in.path)
	}
}

// prune은 보존 규칙(backup.Keep)에 없는 사본과 하루 넘은 받다 만 파일을 지운다. 지운 수.
// pinCopy는 사본의 표시 파일에 보존 기한을 적는다 (표시가 없는 사본은 화면에서 되돌릴 수 없으니 건너뛴다).
func pinCopy(file string, until int64) {
	m, err := readCopyMeta(file)
	if err != nil || m.KeepUntil >= until {
		return
	}
	m.KeepUntil = until
	b, _ := json.Marshal(m)
	_ = os.WriteFile(file+".json", b, 0o600)
}

func prune(dir string) int {
	entries, _ := os.ReadDir(dir)
	var names []string
	var times []time.Time
	removed := 0
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, ".part") {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
				if os.Remove(filepath.Join(dir, n)) == nil {
					removed++
				}
			}
			continue
		}
		if cp, ok := strings.CutSuffix(n, ".json"); ok && validCopyFile(cp) {
			if _, err := os.Stat(filepath.Join(dir, cp)); errors.Is(err, os.ErrNotExist) {
				os.Remove(filepath.Join(dir, n)) // 사본이 없는 표시 파일
			}
			continue
		}
		if !validCopyFile(n) {
			continue
		}
		t, _ := time.Parse(copyTimeFormat, strings.TrimSuffix(n, ".dbk"))
		names, times = append(names, n), append(times, t)
	}
	keep := backup.Keep(times)
	for i, n := range names {
		if m, err := readCopyMeta(filepath.Join(dir, n)); err == nil && m.KeepUntil > time.Now().Unix() {
			continue // 되돌리기 전후 사본
		}
		if !keep[i] && os.Remove(filepath.Join(dir, n)) == nil {
			os.Remove(filepath.Join(dir, n+".json"))
			removed++
		}
	}
	return removed
}

func freeBytes(dir string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

// quadletAsApp: Quadlet(.container)으로 띄운 컨테이너는 compose 라벨이 없다. 백업에서는 유닛 이름을 앱·서비스로 보게
// 라벨 사본에 채운다 (원래 라벨은 그대로). 앱 화면의 Quadlet 앱 이름과 같다.
func quadletAsApp(l map[string]string) map[string]string {
	unit := l["PODMAN_SYSTEMD_UNIT"]
	if l["com.docker.compose.project"] != "" || !strings.HasSuffix(unit, ".service") {
		return l
	}
	name := strings.ToLower(strings.TrimSuffix(unit, ".service"))
	if !apps.ValidProject(name) {
		return l
	}
	out := make(map[string]string, len(l)+2)
	for k, v := range l {
		out[k] = v
	}
	out["com.docker.compose.project"], out["com.docker.compose.service"] = name, name
	return out
}
