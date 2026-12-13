package server

import (
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

// 백업 되돌리기 (관리자 전용). 사본 하나를 골라 그 서버에 다시 넣는다.
//
//	POST /api/backups/restore/options  서명할 문장: 이 서버·백업·사본(만든 시각·SHA-256)·되돌릴 것
//	POST /api/backups/restore          서명을 확인하고 시작 (먼저 지금 상태를 백업할 수 있다)
//	GET  /api/backups/restore/status   진행 단계·결과
//
// 흐름: (되돌리기 전 백업) → 앱 서버 backup_restore(서명) → backup_restore_ready → 받는 노드 backup_fetch
// → backup_fetch_data 조각 → Hub → 앱 서버 backup_restore_data → backup_restore_ack → Hub → 받는 노드 backup_ack
// … → 앱 서버 backup_restored.
// 앱 서버가 서명·크기·SHA-256·사본 표시를 직접 확인한다 — Hub는 다른 사본이나 다른 범위로 바꿔치기할 수 없다.

const (
	restoreIdleLimit = 10 * 60      // 옮기는 중 이만큼 오가는 것이 없으면 실패
	restoreRunLimit  = 6*3600 + 300 // 넣기 최대 (Agent 도우미와 같게)
)

var serviceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

type restoreRun struct {
	rid                string
	jobID, src, target int64
	name, file, sha256 string
	created            int64
	services           []string
	host               bool
	auth               *termauth.OpenAuth
	userID             int64
	phase              string // safety → prepare → transfer → restore
	safetyRID          string
	last               int64
}

func (s *Server) restoreAction(name string, created int64, sum string, services []string, host bool) string {
	return actions.BackupRestore(name, created, sum, actions.RestoreSelection(services, host))
}

func (s *Server) getRestore(rid string, nodeID int64, fromSrc bool) *restoreRun {
	s.bk.mu.Lock()
	defer s.bk.mu.Unlock()
	r := s.bk.restores[rid]
	if r == nil || fromSrc && r.src != nodeID || !fromSrc && r.target != nodeID {
		return nil
	}
	r.last = s.now()
	return r
}

func (s *Server) setPhase(r *restoreRun, phase string) {
	s.bk.mu.Lock()
	r.phase, r.last = phase, s.now()
	s.bk.mu.Unlock()
	s.jobs.set(r.rid, map[string]any{"phase": phase})
}

// beginRestore: 앱 서버에 서명을 보내 먼저 확인받는다 (서명이 틀리면 사본을 옮기지도 않는다).
func (s *Server) beginRestore(r *restoreRun) {
	s.setPhase(r, "prepare")
	if !s.sendAgent(r.src, map[string]any{"type": "backup_restore", "rid": r.rid, "name": r.name, "created": r.created,
		"sha256": r.sha256, "selection": map[string]any{"services": r.services, "host": r.host}, "auth": r.auth}) {
		s.failRestore(r.rid, "서버가 Douve에 접속해 있지 않습니다")
	}
}

// safetyBackupDone: 되돌리기 전 백업이 끝났다 (failBackup·backup_stored가 부른다)
func (s *Server) safetyBackupDone(backupRID string, ok bool, why string) {
	s.bk.mu.Lock()
	var r *restoreRun
	for _, x := range s.bk.restores {
		if x.safetyRID == backupRID && x.phase == "safety" {
			r = x
		}
	}
	s.bk.mu.Unlock()
	if r == nil {
		return
	}
	if !ok {
		s.failRestore(r.rid, "되돌리기 전 백업이 실패해 되돌리지 않았습니다: "+why)
		return
	}
	s.beginRestore(r)
}

func (s *Server) failRestore(rid, why string) {
	s.bk.mu.Lock()
	r := s.bk.restores[rid]
	delete(s.bk.restores, rid)
	s.bk.mu.Unlock()
	if r == nil {
		return
	}
	if r.phase != "safety" {
		abort := map[string]any{"type": "backup_abort", "rid": rid}
		s.sendAgent(r.src, abort)
		s.sendAgent(r.target, abort)
	}
	s.jobs.finish(rid, r.src, map[string]any{"ok": false, "error": why})
	s.audit(uid(r.userID), "backup_restore_failed", "", store.Clip(s.nodeName(r.src)+" "+r.name+" "+r.file+" "+why, 300), s.now())
	s.log.Warn("되돌리기 실패", "backup", r.name, "file", r.file, "err", why)
}

func (s *Server) nodeName(id int64) string {
	if n, err := store.FindNode(s.db, id); err == nil {
		return n.Name
	}
	return itoa(id)
}

func (s *Server) tickRestores(now int64) {
	s.bk.mu.Lock()
	var stuck []string
	for rid, r := range s.bk.restores {
		switch r.phase {
		case "prepare", "transfer":
			if now-r.last > restoreIdleLimit {
				stuck = append(stuck, rid)
			}
		case "safety": // 백업 쪽이 실패를 알려 주지만, 혹시 놓쳤을 때
			if now-r.last > backupMakeLimit+900 {
				stuck = append(stuck, rid)
			}
		case "restore":
			if now-r.last > restoreRunLimit {
				stuck = append(stuck, rid)
			}
		}
	}
	s.bk.mu.Unlock()
	for _, rid := range stuck {
		s.failRestore(rid, "응답이 없어 중단했습니다")
	}
}

// restoreNodeDisconnected: 앱 서버가 끊기면 실패. 받는 노드는 사본을 옮기는 동안만 필요하다.
func (s *Server) restoreNodeDisconnected(nodeID int64) {
	s.bk.mu.Lock()
	var gone []string
	for rid, r := range s.bk.restores {
		if r.phase == "safety" {
			continue // 백업 쪽이 실패를 알려 준다
		}
		if r.src == nodeID || r.target == nodeID && (r.phase == "prepare" || r.phase == "transfer") {
			gone = append(gone, rid)
		}
	}
	s.bk.mu.Unlock()
	for _, rid := range gone {
		s.failRestore(rid, "노드 연결이 끊겼습니다")
	}
}

func (s *Server) restoreRoutes() {
	// 앱 서버: 서명을 확인했다 → 받는 노드에 사본을 보내라고
	s.onAgent("backup_restore_ready", func(nodeID int64, msg obj, _ []byte) any {
		r := s.getRestore(msg.str("rid"), nodeID, true)
		if r == nil || r.phase != "prepare" {
			return nil
		}
		if !msg.boolOr("ok", false) {
			s.failRestore(r.rid, store.Clip(msg.str("error"), 300))
			return nil
		}
		s.setPhase(r, "transfer")
		if !s.sendAgent(r.target, map[string]any{"type": "backup_fetch", "rid": r.rid, "src_node": r.src, "name": r.name, "file": r.file}) {
			s.failRestore(r.rid, "맡은 노드가 Douve에 접속해 있지 않습니다")
		}
		return nil
	})
	// 받는 노드 → 앱 서버: 조각 (Hub는 내용을 보지 않고 넘긴다)
	s.onAgent("backup_fetch_data", func(nodeID int64, msg obj, _ []byte) any {
		r := s.getRestore(msg.str("rid"), nodeID, false)
		if r == nil || r.phase != "transfer" {
			return nil
		}
		fwd := map[string]any{"type": "backup_restore_data", "rid": r.rid, "seq": msg.int("seq"), "data": msg.str("data"),
			"last": msg.boolOr("last", false)}
		if msg.boolOr("last", false) {
			fwd["size"], fwd["sha256"], fwd["created"], fwd["mac"] = msg.int("size"), msg.str("sha256"), msg.int("created"),
				store.Clip(msg.str("mac"), 128)
		}
		if !s.sendAgent(r.src, fwd) {
			s.failRestore(r.rid, "서버 연결이 끊겼습니다")
		}
		return nil
	})
	s.onAgent("backup_fetch_done", func(nodeID int64, msg obj, _ []byte) any {
		if r := s.getRestore(msg.str("rid"), nodeID, false); r != nil {
			if !msg.boolOr("ok", false) {
				s.failRestore(r.rid, "맡은 노드: "+store.Clip(msg.str("error"), 280))
			} else {
				s.setPhase(r, "restore") // 다 옮겼다 — 앱 서버가 확인하고 넣는 중
			}
		}
		return nil
	})
	// 앱 서버 → 받는 노드: 받았다
	s.onAgent("backup_restore_ack", func(nodeID int64, msg obj, _ []byte) any {
		if r := s.getRestore(msg.str("rid"), nodeID, true); r != nil {
			s.sendAgent(r.target, map[string]any{"type": "backup_ack", "rid": r.rid, "seq": msg.int("seq")})
		}
		return nil
	})
	s.onAgent("backup_restored", func(nodeID int64, msg obj, _ []byte) any {
		r := s.getRestore(msg.str("rid"), nodeID, true)
		if r == nil {
			return nil
		}
		if !msg.boolOr("ok", false) {
			s.failRestore(r.rid, store.Clip(msg.str("error"), 300))
			return nil
		}
		s.bk.mu.Lock()
		delete(s.bk.restores, r.rid)
		s.bk.mu.Unlock()
		res := cluster.M(msg["result"])
		result := map[string]any{"services": clipList(res["services"], 30, 100), "files": cluster.I(res["files"]),
			"bytes": cluster.I(res["bytes"]), "notes": clipList(res["notes"], 30, 300)}
		s.jobs.finish(r.rid, r.src, map[string]any{"ok": true, "result": result})
		s.audit(uid(r.userID), "backup_restore", "", store.Clip(s.nodeName(r.src)+" "+r.name+" "+r.file, 300), s.now())
		s.log.Info("되돌리기 완료", "backup", r.name, "file", r.file)
		s.sendAgent(r.src, map[string]string{"type": "backup_scan"})
		return nil
	})

	// 1) 서명할 문장
	s.route("POST /api/backups/restore/options", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		j, err := store.FindBackupJob(s.db, b.int("job_id"))
		if err != nil {
			writeError(w, 404, "백업을 찾을 수 없습니다")
			return
		}
		file := b.str("file")
		c, found := store.FindBackupCopy(s.db, j.TargetID, j.NodeID, j.Name, file)
		if !store.ValidCopyFile(file) || !found {
			writeError(w, 404, "사본을 찾을 수 없습니다")
			return
		}
		if !c.Marked || c.Created <= 0 {
			writeError(w, 409, "이 사본에는 표시가 없어 화면에서 되돌릴 수 없습니다 (docs/backup.md의 손으로 되돌리기)")
			return
		}
		var services []string
		for _, v := range cluster.A(b["services"]) {
			sv, _ := v.(string)
			if !serviceRe.MatchString(sv) || len(services) >= 30 {
				writeError(w, 400, "잘못된 서비스 이름")
				return
			}
			services = append(services, sv)
		}
		host := b.boolOr("host", false)
		if len(services) == 0 && !host {
			writeError(w, 400, "되돌릴 것을 고르세요")
			return
		}
		if !s.connected(j.NodeID) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		if !s.connected(j.TargetID) {
			writeError(w, 409, "맡은 노드가 Douve에 접속해 있지 않습니다")
			return
		}
		if s.bk.busy(j.ID, j.NodeID) || s.bk.restoring(j.NodeID) {
			writeError(w, 409, "이 서버에서 다른 백업·되돌리기가 진행 중입니다")
			return
		}
		creds := s.trustedCreds(w, r, j.NodeID)
		if creds == nil {
			return
		}
		n, _ := store.FindNode(s.db, j.NodeID)
		t := ticket{NodeID: j.NodeID, NodeName: n.Name, UserID: r.Session.UserID, TS: r.Now, Nonce: store.RandomToken(18),
			JobID: j.ID, Name: j.Name, Path: file, SHA256: c.SHA256, Created: c.Created, Keys: services, Host: host,
			Safety: b.boolOr("safety", true), Action: s.restoreAction(j.Name, c.Created, c.SHA256, services, host)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "bkrestore", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "action": t.Action, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(j.NodeID, t.Action, r.Now, t.Nonce)), 60000, creds)})
	})

	// 2) 서명을 확인하고 시작
	s.route("POST /api/backups/restore", Admin, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		t := s.takeSigned(w, r, "bkrestore", func(t *ticket) []byte {
			// 작업 이름은 저장한 값이 아니라 요청 내용에서 다시 만든다
			return sha256Sum(termauth.ActionStatement(t.NodeID, s.restoreAction(t.Name, t.Created, t.SHA256, t.Keys, t.Host), t.TS, t.Nonce))
		}, "backup restore")
		if t == nil {
			return
		}
		j, err := store.FindBackupJob(s.db, t.JobID)
		if err != nil || j.NodeID != t.NodeID || j.Name != t.Name {
			writeError(w, 404, "백업을 찾을 수 없습니다")
			return
		}
		if s.bk.busy(j.ID, j.NodeID) || s.bk.restoring(j.NodeID) {
			writeError(w, 409, "이 서버에서 다른 백업·되돌리기가 진행 중입니다")
			return
		}
		if !s.connected(j.NodeID) || !s.connected(j.TargetID) {
			writeError(w, 409, "서버·맡은 노드가 Douve에 접속해 있지 않습니다")
			return
		}
		rid := store.RandomToken(12)
		rr := &restoreRun{rid: rid, jobID: j.ID, src: j.NodeID, target: j.TargetID, name: j.Name, file: t.Path,
			sha256: t.SHA256, created: t.Created, services: t.Keys, host: t.Host, auth: t.Auth, userID: r.Session.UserID,
			phase: "prepare", last: r.Now}
		if rr.services == nil {
			rr.services = []string{}
		}
		s.jobs.put(rid, map[string]any{"kind": "restore", "node_id": j.NodeID, "user_id": r.Session.UserID, "done": false,
			"phase": "prepare", "name": j.Name, "file": t.Path})
		s.bk.mu.Lock()
		s.bk.restores[rid] = rr
		s.bk.mu.Unlock()
		what := j.Name + " " + t.Path
		if t.Safety {
			what += " (먼저 지금 상태 백업)"
		}
		s.audit(uid(r.Session.UserID), "backup_restore_requested", s.clientIP(r.Request), store.Clip(s.nodeName(j.NodeID)+" "+what, 300), r.Now)
		if t.Safety {
			s.setPhase(rr, "safety")
			brid, why := s.startBackup(j, "pre-restore", uid(r.Session.UserID))
			if why != "" {
				s.failRestore(rid, "되돌리기 전 백업을 시작하지 못했습니다: "+why)
				writeError(w, 409, why)
				return
			}
			s.bk.mu.Lock()
			rr.safetyRID = brid
			if br := s.bk.runs[brid]; br != nil {
				br.pin = rr.file // 받는 노드가 보존 규칙으로 되돌릴 사본을 지우지 않게
			}
			s.bk.mu.Unlock()
		} else {
			s.beginRestore(rr)
		}
		writeJSON(w, 200, map[string]any{"rid": rid})
	})

	s.route("GET /api/backups/restore/status", Admin, 0, func(w http.ResponseWriter, r *req) {
		v, found := s.jobs.view(r.URL.Query().Get("rid"), r.Session.UserID)
		if !found || v["kind"] != "restore" {
			writeError(w, 404, "요청을 찾을 수 없습니다")
			return
		}
		delete(v, "kind")
		writeJSON(w, 200, map[string]any{"status": v})
	})
}
