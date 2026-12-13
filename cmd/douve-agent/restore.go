package main

// 백업 되돌리기 (backups.go 머리말 참고).
// 받는 노드: backup_fetch → 맡아 둔 사본과 표시를 backup_fetch_data 조각으로 (확인은 backup_ack).
// 앱 서버: backup_restore(서명) → 서명 확인 → backup_restore_ready → backup_restore_data 조각을 받아
// 크기·SHA-256·만든 시각(서명한 값)과 사본 표시를 확인 → 도우미가 넣기 → backup_restored.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/agent/backup"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/vault"
)

const restoreIdle = 10 * time.Minute // 받는 중에 이만큼 아무것도 안 오면 그만둔다

type restoreIn struct {
	name    string
	created int64
	sha256  string
	sel     backup.RestoreSel
	who     string
	f       *os.File
	path    string
	h       hash.Hash
	next    int64
	written int64
	timer   *time.Timer
	running bool // 확인을 마치고 넣는 중 (그만두기 요청을 받지 않는다)
}

// ---- 받는 노드: 맡아 둔 사본 보내기 ----

func (b *backupRuntime) fetch(ctx context.Context, rid string, src int64, name, file string) {
	fail := func(err error) {
		b.log.Warn("되돌리기용 사본 보내기 실패", "backup", name, "err", err)
		_ = b.send(map[string]any{"type": "backup_fetch_done", "rid": rid, "ok": false, "error": err.Error()})
	}
	if src <= 0 || !backup.ValidName(name) || !validCopyFile(file) {
		fail(errors.New("잘못된 사본 이름"))
		return
	}
	full := filepath.Join(backupStoreDir(), fmt.Sprint(src), name, file)
	meta, err := readCopyMeta(full)
	if err != nil {
		fail(errors.New("이 사본에는 표시가 없어 화면에서 되돌릴 수 없습니다"))
		return
	}
	st, err := os.Stat(full)
	if err != nil {
		fail(errors.New("사본이 없습니다 (보존 규칙으로 지워졌을 수 있습니다)"))
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	o := &backupOut{acks: make(chan int64, backupWindow*2), cancel: cancel}
	b.mu.Lock()
	b.out[rid] = o
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.out, rid)
		b.mu.Unlock()
	}()
	// 크기·SHA-256은 표시 파일의 값 (받는 쪽이 실제 내용으로 다시 계산해 서명한 값과 맞춰 본다)
	err = b.stream(ctx, rid, "backup_fetch_data", full, st.Size(), meta.SHA256,
		map[string]any{"created": meta.Created, "mac": meta.MAC}, o)
	if err != nil {
		fail(err)
		return
	}
	b.log.Info("되돌리기용 사본 보냄", "backup", name, "from", src, "file", file)
	_ = b.send(map[string]any{"type": "backup_fetch_done", "rid": rid, "ok": true})
}

// ---- 앱 서버: 받아서 확인하고 넣기 ----

func (b *backupRuntime) restoreReply(rid, typ string, err error, extra map[string]any) {
	m := map[string]any{"type": typ, "rid": rid, "ok": err == nil}
	if err != nil {
		m["error"] = err.Error()
	}
	for k, v := range extra {
		m[k] = v
	}
	_ = b.send(m)
}

// restoreBegin: 사람의 서명을 먼저 확인하고 받을 준비를 한다 (서명이 틀리면 사본을 받지도 않는다).
func (b *backupRuntime) restoreBegin(rid, name string, created int64, sum string, sel backup.RestoreSel, auth *termauth.OpenAuth) {
	err := func() error {
		if b.key == nil {
			return errors.New("이 서버에서는 되돌릴 수 없습니다 (root가 아님)")
		}
		if !backup.ValidName(name) || created <= 0 || len(sum) != 64 {
			return errors.New("잘못된 요청")
		}
		for _, s := range sel.Services {
			if !validServiceName(s) {
				return errors.New("잘못된 서비스 이름")
			}
		}
		action := actions.BackupRestore(name, created, sum, actions.RestoreSelection(sel.Services, sel.Host))
		who, err := b.trust.CheckAction(b.nodeID, action, auth)
		if err != nil {
			b.log.Warn("되돌리기 거부 (패스키 서명 확인 실패)", "backup", name, "err", err)
			return err
		}
		if err := os.MkdirAll(backupInDir(), 0o700); err != nil {
			return err
		}
		if free := freeBytes(backupInDir()); free >= 0 && free < backupMinFree {
			return fmt.Errorf("이 서버 디스크 여유가 부족합니다 (%dMB)", free>>20)
		}
		// 되돌리기 전 백업 바로 뒤에 오면 보내기를 마무리하는 중일 수 있다 — 잠깐 기다린다
		b.mu.Lock()
		defer b.mu.Unlock()
		for i := 0; b.busy && i < 100; i++ {
			b.mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			b.mu.Lock()
		}
		if b.busy {
			return errors.New("이 서버에서 다른 백업·되돌리기가 진행 중입니다")
		}
		file := filepath.Join(backupInDir(), rid+".dbk")
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		in := &restoreIn{name: name, created: created, sha256: sum, sel: sel, who: who, f: f, path: file, h: sha256.New()}
		in.timer = time.AfterFunc(restoreIdle, func() {
			if b.abortRestore(rid) {
				b.restoreReply(rid, "backup_restored", errors.New("사본이 오지 않아 그만뒀습니다"), nil)
			}
		})
		b.busy = true
		b.rin[rid] = in
		b.log.Info("되돌리기 준비", "backup", name, "by", who)
		return nil
	}()
	b.restoreReply(rid, "backup_restore_ready", err, nil)
}

// validServiceName: compose 서비스 이름 (영문·숫자·_.-)
func validServiceName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// abortRestore: 받던 것을 지운다. 지운 것이 있었으면 true. 넣는 중이면 그만두지 않는다.
func (b *backupRuntime) abortRestore(rid string) bool { return b.dropRestore(rid, false) }

func (b *backupRuntime) dropRestore(rid string, done bool) bool {
	b.mu.Lock()
	in := b.rin[rid]
	if in == nil || in.running && !done {
		b.mu.Unlock()
		return false
	}
	delete(b.rin, rid)
	b.busy = false
	b.mu.Unlock()
	in.timer.Stop()
	in.f.Close()
	os.Remove(in.path)
	return true
}

func (b *backupRuntime) restoreData(ctx context.Context, rid string, seq int64, data string, last bool, size int64, sum string, created int64, mac string) {
	b.mu.Lock()
	in := b.rin[rid]
	b.mu.Unlock()
	if in == nil {
		return // 그만둔 전송
	}
	fail := func(err error) {
		if b.abortRestore(rid) {
			b.log.Warn("되돌리기 실패", "backup", in.name, "err", err)
			b.restoreReply(rid, "backup_restored", err, nil)
		}
	}
	chunk, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(chunk) > backupChunk {
		fail(errors.New("조각 형식 오류"))
		return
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
	in.timer.Reset(restoreIdle)
	_ = b.send(map[string]any{"type": "backup_restore_ack", "rid": rid, "seq": seq})
	if !last {
		return
	}
	in.timer.Stop()
	if err := in.f.Close(); err != nil {
		fail(err)
		return
	}
	got := hex.EncodeToString(in.h.Sum(nil))
	// 서명한 사본인가: 내용의 SHA-256·만든 시각이 서명한 값과 같고, 이 서버만 만들 수 있는 표시가 맞아야 한다
	switch {
	case in.written != size || got != sum:
		fail(errors.New("받은 사본의 크기·SHA-256이 맞지 않습니다"))
		return
	case got != in.sha256 || created != in.created:
		fail(errors.New("받은 사본이 서명한 사본과 다릅니다"))
		return
	case !backup.CheckCopyMAC(b.key, b.nodeID, in.name, got, created, mac):
		fail(errors.New("사본 표시가 맞지 않습니다 (이 서버가 만든 사본이 아닙니다)"))
		return
	}
	b.mu.Lock()
	in.running = true
	b.mu.Unlock()
	go func() {
		defer b.dropRestore(rid, true) // 임시 파일 지우기·busy 풀기
		b.log.Info("되돌리기 시작", "backup", in.name, "services", in.sel.Services, "host", in.sel.Host, "by", in.who)
		res, err := b.helper(ctx, "backup-restore", appHelperInput{NodeID: b.nodeID, Restore: &restoreHelperInput{
			Name: in.name, File: in.path, Selection: in.sel}})
		if err != nil {
			b.log.Warn("되돌리기 실패", "backup", in.name, "err", err)
			b.restoreReply(rid, "backup_restored", err, nil)
			return
		}
		b.log.Info("되돌리기 끝", "backup", in.name)
		b.restoreReply(rid, "backup_restored", nil, map[string]any{"result": res})
		go b.report(context.WithoutCancel(ctx))
	}()
}

// restoreHelperInput은 Agent가 도우미에 주는 되돌리기 작업이다 (확인을 마친 사본).
type restoreHelperInput struct {
	Name      string            `json:"name"`
	File      string            `json:"file"`
	Selection backup.RestoreSel `json:"selection"`
}

// restoreBackupFile은 도우미(샌드박스 밖, root)의 실제 작업이다.
func restoreBackupFile(ctx context.Context, in appHelperInput) (json.RawMessage, error) {
	r := in.Restore
	if r == nil || !filepath.IsAbs(r.File) || filepath.Dir(r.File) != backupInDir() || !backup.ValidName(r.Name) {
		return nil, errors.New("입력 오류")
	}
	k, err := vault.LoadOrCreate(vaultKeyPath())
	if err != nil {
		return nil, err
	}
	var conts []backup.Container
	if len(r.Selection.Services) > 0 {
		cs, err := appContainers(ctx)
		if err != nil {
			return nil, fmt.Errorf("docker·podman에 접속할 수 없습니다: %v", err)
		}
		conts = backupContainers(cs)
	}
	f, err := os.Open(r.File)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sel := r.Selection
	sel.Services = slices.Compact(slices.Sorted(slices.Values(sel.Services)))
	res, err := backup.Restore(ctx, backup.NewCLI(conts), "", in.NodeID, r.Name, k, f, sel, conts)
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}
