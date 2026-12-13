package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/vault"
)

// 앱·서버 데이터 백업 (관리자 전용). 무엇을(앱 서비스·경로, 서버 경로)·얼마마다·어느 노드에 맡길지는
// 관리자가 정하고, Hub는 일정대로 시작해 두 Agent 사이에서 조각을 넘겨 준다.
//
//	GET  /api/backups              작업·최근 기록·서버별 보고(고를 수 있는 앱·서비스·볼륨, 맡은 사본)·복구 키
//	POST /api/backups/jobs         작업 만들기·바꾸기 (id가 있으면 바꾸기)
//	POST /api/backups/jobs/delete  작업 지우기 (맡아 둔 사본은 받는 노드에 남는다)
//	POST /api/backups/run          지금 백업
//	GET  /api/backups/runs?job=    작업 기록
//	POST /api/backups/scan         서버에 다시 보고 요청
//	POST /api/backups/recovery-key 백업 복구 공개키 (신뢰 목록에 들어가 관리자 패스키 승인 뒤 서버에 반영)
//
// 흐름: Hub → 앱 서버 backup_make(작업 내용) → backup_made → backup_data 조각 → Hub → 받는 노드 backup_store
// → backup_ack → Hub → 앱 서버 … → 받는 노드 backup_stored. 사본은 암호화돼 있어 Hub·받는 노드는 풀 수 없다.
// 컨테이너 안 명령은 Agent가 compose 라벨에서만 가져온다 (Hub는 "라벨대로" 여부만 고른다).

const (
	recoveryKeySetting = "backup_recovery_key"
	backupIdle         = 10 * 60  // 사본을 만든 뒤 이만큼 오가는 것이 없으면 실패
	backupMakeLimit    = 6 * 3600 // 사본 만들기 최대 (Agent 쪽과 같다)
	backupRetryEvery   = 3600     // 실패하면 주기와 이것 중 짧은 쪽 뒤에 다시
	backupRunsKeep     = 200
)

type backupRun struct {
	runID, jobID  int64
	src, target   int64
	name          string
	started, last int64
	made          bool
	created       int64  // 앱 서버가 사본을 만든 시각
	mac           string // 앱 서버가 단 사본 표시 (받는 노드가 보관, Hub는 확인할 수 없다)
	pin           string // 되돌리기 전 백업: 되돌릴 사본 (받는 노드가 함께 보존)
}

// restorePin은 되돌리기 전 백업과 되돌릴 사본을 보존 규칙에서 빼 두는 기간이다.
const restorePin = 7 * 86400

type backupBook struct {
	mu       sync.Mutex
	runs     map[string]*backupRun  // rid →
	restores map[string]*restoreRun // 되돌리기 rid →
}

func (b *backupBook) get(rid string) *backupRun {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.runs[rid]
}

// busy: 이 작업이 진행 중이거나 그 서버가 다른 사본을 만드는 중
func (b *backupBook) busy(jobID, src int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.runs {
		if r.jobID == jobID || r.src == src {
			return true
		}
	}
	return false
}

// restoring: 그 서버에서 되돌리기가 진행 중
func (b *backupBook) restoring(src int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.restores {
		if r.src == src {
			return true
		}
	}
	return false
}

func (b *backupBook) take(rid string) *backupRun {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.runs[rid]
	delete(b.runs, rid)
	return r
}

// startBackup은 작업을 시작한다. 실패하면 사용자에게 보일 문구.
func (s *Server) startBackup(j store.BackupJob, trigger string, userID *int64) (string, string) {
	if !s.connected(j.NodeID) {
		return "", "서버가 Douve에 접속해 있지 않습니다"
	}
	if !s.connected(j.TargetID) {
		return "", "맡길 노드가 Douve에 접속해 있지 않습니다"
	}
	if s.bk.busy(j.ID, j.NodeID) {
		return "", "이 서버에서 다른 백업이 진행 중입니다"
	}
	if trigger != "pre-restore" && s.bk.restoring(j.NodeID) {
		return "", "이 서버에서 되돌리기가 진행 중입니다"
	}
	now := s.now()
	runID, err := store.StartBackupRun(s.db, j.ID, j.TargetID, trigger, now)
	if err != nil {
		return "", "서버 오류"
	}
	rid := store.RandomToken(12)
	s.bk.mu.Lock()
	s.bk.runs[rid] = &backupRun{runID: runID, jobID: j.ID, src: j.NodeID, target: j.TargetID, name: j.Name, started: now, last: now}
	s.bk.mu.Unlock()
	job := map[string]any{"name": j.Name, "project": j.Spec.Project, "services": j.Spec.Services, "paths": j.Spec.Paths}
	if j.Spec.Owner != "" {
		job["owner"] = j.Spec.Owner
	}
	if !s.sendAgent(j.NodeID, map[string]any{"type": "backup_make", "rid": rid, "job": job}) {
		s.failBackup(rid, "서버가 Douve에 접속해 있지 않습니다")
		return "", "서버가 Douve에 접속해 있지 않습니다"
	}
	if trigger == "manual" {
		s.audit(userID, "backup_run", "", j.Name, now)
	}
	return rid, ""
}

// failBackup은 실행을 실패로 끝내고 양쪽에 그만두라고 알린다.
func (s *Server) failBackup(rid, why string) {
	r := s.bk.take(rid)
	if r == nil {
		return
	}
	_, _ = store.FinishBackupRun(s.db, r.runID, false, "", why, s.now())
	abort := map[string]any{"type": "backup_abort", "rid": rid}
	s.sendAgent(r.src, abort)
	s.sendAgent(r.target, abort)
	s.log.Warn("백업 실패", "job", r.name, "err", why)
	s.safetyBackupDone(rid, false, why)
}

// backupFrom: 이 rid의 보내는 쪽(src) 또는 받는 쪽 노드가 보낸 것만
func (s *Server) backupFrom(nodeID int64, msg obj, src bool) (string, *backupRun) {
	rid := msg.str("rid")
	r := s.bk.get(rid)
	if r == nil || src && r.src != nodeID || !src && r.target != nodeID {
		return "", nil
	}
	s.bk.mu.Lock()
	r.last = s.now()
	s.bk.mu.Unlock()
	return rid, r
}

func (s *Server) tickBackups(now int64) {
	// 멈춘 실행
	s.bk.mu.Lock()
	var stuck []string
	for rid, r := range s.bk.runs {
		if r.made && now-r.last > backupIdle || !r.made && now-r.started > backupMakeLimit+300 {
			stuck = append(stuck, rid)
		}
	}
	s.bk.mu.Unlock()
	for _, rid := range stuck {
		s.failBackup(rid, "응답이 없어 중단했습니다")
	}
	jobs, err := store.ListBackupJobs(s.db)
	if err != nil {
		return
	}
	states, _ := store.BackupJobStates(s.db)
	for _, j := range jobs {
		if !j.Enabled {
			continue
		}
		st := states[j.ID]
		wait := j.Every
		if st.LastOK != nil && !*st.LastOK {
			wait = min(wait, backupRetryEvery)
		}
		if st.LastStart > 0 && now < st.LastStart+wait {
			continue
		}
		if !s.connected(j.NodeID) || !s.connected(j.TargetID) || s.bk.busy(j.ID, j.NodeID) || s.bk.restoring(j.NodeID) {
			continue
		}
		s.startBackup(j, "schedule", nil)
	}
	s.tickRestores(now)
	if now%3600 < 60 {
		_ = store.PruneBackupRuns(s.db, backupRunsKeep)
	}
}

func (s *Server) backupNodeDisconnected(nodeID int64) {
	s.restoreNodeDisconnected(nodeID)
	s.bk.mu.Lock()
	var gone []string
	for rid, r := range s.bk.runs {
		if r.src == nodeID || r.target == nodeID {
			gone = append(gone, rid)
		}
	}
	s.bk.mu.Unlock()
	for _, rid := range gone {
		s.failBackup(rid, "노드 연결이 끊겼습니다")
	}
}

// backupAlerts: 켜진 작업의 마지막 성공이 주기의 두 배 + 1시간보다 오래되면 앱 서버에 알림
func (s *Server) backupAlerts(desired map[int64]cluster.Conditions) {
	jobs, err := store.ListBackupJobs(s.db)
	if err != nil {
		return
	}
	states, _ := store.BackupJobStates(s.db)
	now := s.now()
	for _, j := range jobs {
		c, ok := desired[j.NodeID]
		if !j.Enabled || !ok || c.Stale {
			continue
		}
		since := max(states[j.ID].LastSuccess, j.CreatedAt, j.UpdatedAt)
		if now-since <= 2*j.Every+3600 {
			continue
		}
		msg := "백업이 오래됨: " + j.Name
		if last := states[j.ID].LastSuccess; last > 0 {
			msg += " (마지막 성공 " + cluster.Duration(now-last) + " 전)"
		} else {
			msg += " (성공한 적 없음)"
		}
		c.Rules["backup:"+j.Name] = msg
	}
}

type backupJobReq struct {
	ID       int64            `json:"id"`
	NodeID   int64            `json:"node_id"`
	TargetID int64            `json:"target_id"`
	Name     string           `json:"name"`
	Every    int64            `json:"every"`
	Enabled  *bool            `json:"enabled"`
	Spec     store.BackupSpec `json:"spec"`
}

func (s *Server) backupJSON(nodes []store.Node) map[string]any {
	jobs, _ := store.ListBackupJobs(s.db)
	states, _ := store.BackupJobStates(s.db)
	reports, _ := store.ListBackupReports(s.db)
	running := map[int64]bool{}
	s.bk.mu.Lock()
	for _, r := range s.bk.runs {
		running[r.jobID] = true
	}
	restoring := map[int64]bool{}
	for _, r := range s.bk.restores {
		restoring[r.jobID] = true
	}
	s.bk.mu.Unlock()
	js := []any{}
	for _, j := range jobs {
		runs, _ := store.ListBackupRuns(s.db, j.ID, 5)
		st := states[j.ID]
		next := int64(0)
		if j.Enabled {
			wait := j.Every
			if st.LastOK != nil && !*st.LastOK {
				wait = min(wait, backupRetryEvery)
			}
			next = max(st.LastStart+wait, s.now())
		}
		js = append(js, map[string]any{"job": j, "runs": runs, "running": running[j.ID], "restoring": restoring[j.ID], "last_success": st.LastSuccess, "next": next})
	}
	ns := []any{}
	for _, n := range nodes {
		e := map[string]any{"id": n.ID, "name": n.Name, "connected": s.connected(n.ID)}
		if r, ok := reports[n.ID]; ok {
			e["report"] = r
		}
		ns = append(ns, e)
	}
	desired, _ := store.GetSetting(s.db, recoveryKeySetting)
	current := ""
	if st := s.trustState(); st.snapshot != "" {
		current = parseTrust(st.snapshot).BackupKey
	}
	return map[string]any{"jobs": js, "nodes": ns, "recovery_key": map[string]any{"current": current, "desired": desired,
		"pending": current != desired}}
}

func (s *Server) backupRoutes() {
	s.bk.runs = map[string]*backupRun{}
	s.bk.restores = map[string]*restoreRun{}
	s.restoreRoutes()
	_ = store.FailUnfinishedBackupRuns(s.db, s.now())
	s.onDisconnect = append(s.onDisconnect, s.backupNodeDisconnected)
	s.alertSources = append(s.alertSources, s.backupAlerts)

	s.onAgent("backup_report", func(nodeID int64, _ obj, raw []byte) any {
		if err := store.SaveBackupReport(s.db, nodeID, raw, s.now()); err != nil {
			s.log.Error("백업 보고 저장 실패", "err", err)
		}
		return nil
	})
	// 앱 서버: 사본을 만들었다 (또는 실패)
	s.onAgent("backup_made", func(nodeID int64, msg obj, _ []byte) any {
		rid, r := s.backupFrom(nodeID, msg, true)
		if r == nil {
			return nil
		}
		if !msg.boolOr("ok", false) {
			s.failBackup(rid, store.Clip(msg.str("error"), 300))
			return nil
		}
		s.bk.mu.Lock()
		r.made = true
		r.created, r.mac = msg.int("created"), store.Clip(msg.str("mac"), 128)
		s.bk.mu.Unlock()
		_ = store.MarkBackupMade(s.db, r.runID, msg.int("size"), msg.int("files"), msg.int("bytes"), msg.boolOr("recovery_key", false))
		return nil
	})
	// 앱 서버 → 받는 노드: 조각 (Hub는 내용을 보지 않고 넘긴다)
	s.onAgent("backup_data", func(nodeID int64, msg obj, _ []byte) any {
		rid, r := s.backupFrom(nodeID, msg, true)
		if r == nil {
			return nil
		}
		fwd := map[string]any{"type": "backup_store", "rid": rid, "src_node": r.src, "name": r.name, "seq": msg.int("seq"),
			"data": msg.str("data"), "last": msg.boolOr("last", false)}
		if msg.boolOr("last", false) {
			fwd["size"], fwd["sha256"] = msg.int("size"), msg.str("sha256")
			s.bk.mu.Lock()
			fwd["created"], fwd["mac"] = r.created, r.mac
			if r.pin != "" {
				fwd["reason"], fwd["pin"], fwd["keep_until"] = "pre-restore", r.pin, s.now()+restorePin
			}
			s.bk.mu.Unlock()
		}
		if !s.sendAgent(r.target, fwd) {
			s.failBackup(rid, "맡길 노드 연결이 끊겼습니다")
		}
		return nil
	})
	s.onAgent("backup_sent", func(nodeID int64, msg obj, _ []byte) any {
		if rid, r := s.backupFrom(nodeID, msg, true); r != nil && !msg.boolOr("ok", true) {
			s.failBackup(rid, store.Clip(msg.str("error"), 300))
		}
		return nil
	})
	// 받는 노드 → 앱 서버: 받았다
	s.onAgent("backup_ack", func(nodeID int64, msg obj, _ []byte) any {
		if rid, r := s.backupFrom(nodeID, msg, false); r != nil {
			s.sendAgent(r.src, map[string]any{"type": "backup_ack", "rid": rid, "seq": msg.int("seq")})
		}
		return nil
	})
	s.onAgent("backup_stored", func(nodeID int64, msg obj, _ []byte) any {
		rid, r := s.backupFrom(nodeID, msg, false)
		if r == nil {
			return nil
		}
		if !msg.boolOr("ok", false) {
			s.failBackup(rid, "맡길 노드: "+store.Clip(msg.str("error"), 280))
			return nil
		}
		s.bk.take(rid)
		_, _ = store.FinishBackupRun(s.db, r.runID, true, msg.str("name"), "", s.now())
		s.log.Info("백업 완료", "job", r.name, "size", msg.int("size"), "pruned", msg.int("pruned"))
		s.sendAgent(r.target, map[string]string{"type": "backup_scan"}) // 맡은 사본 목록 새로
		s.safetyBackupDone(rid, true, "")
		return nil
	})

	s.route("GET /api/backups", Admin, 0, func(w http.ResponseWriter, r *req) {
		nodes, _ := store.ListNodes(s.db)
		writeJSON(w, 200, s.backupJSON(nodes))
	})

	s.route("GET /api/backups/runs", Admin, 0, func(w http.ResponseWriter, r *req) {
		id, _ := strconv.ParseInt(r.URL.Query().Get("job"), 10, 64)
		runs, err := store.ListBackupRuns(s.db, id, 100)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"runs": runs})
	})

	s.route("POST /api/backups/jobs", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		var b backupJobReq
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if json.Unmarshal(raw, &b) != nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		j := store.BackupJob{ID: b.ID, NodeID: b.NodeID, TargetID: b.TargetID, Name: b.Name, Every: b.Every, Spec: b.Spec, Enabled: true}
		if b.Enabled != nil {
			j.Enabled = *b.Enabled
		}
		if b.ID != 0 {
			if _, err := store.FindBackupJob(s.db, b.ID); err != nil {
				writeError(w, 404, "백업을 찾을 수 없습니다")
				return
			}
		}
		if err := store.ValidateBackupJob(&j); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		src, err1 := store.FindNode(s.db, j.NodeID)
		dst, err2 := store.FindNode(s.db, j.TargetID)
		if err1 != nil || err2 != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if err := store.SaveBackupJob(s.db, &j, uid(r.Session.UserID), r.Now); err != nil {
			if err == store.ErrBackupNameTaken {
				writeError(w, 409, err.Error())
			} else {
				writeError(w, 500, "서버 오류")
			}
			return
		}
		kind := "backup_job_updated"
		if b.ID == 0 {
			kind = "backup_job_created"
		}
		s.audit(uid(r.Session.UserID), kind, s.clientIP(r.Request),
			store.Clip(src.Name+" "+j.Name+" → "+dst.Name+" "+cluster.Duration(j.Every)+"마다", 300), r.Now)
		writeJSON(w, 200, map[string]any{"job": j})
	})

	s.route("POST /api/backups/jobs/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		j, err := store.FindBackupJob(s.db, body(r).int("id"))
		if err != nil {
			writeError(w, 404, "백업을 찾을 수 없습니다")
			return
		}
		_, _ = store.DeleteBackupJob(s.db, j.ID)
		s.audit(uid(r.Session.UserID), "backup_job_deleted", s.clientIP(r.Request), j.Name, r.Now)
		ok(w)
	})

	s.route("POST /api/backups/run", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		j, err := store.FindBackupJob(s.db, body(r).int("id"))
		if err != nil {
			writeError(w, 404, "백업을 찾을 수 없습니다")
			return
		}
		rid, why := s.startBackup(j, "manual", uid(r.Session.UserID))
		if why != "" {
			writeError(w, 409, why)
			return
		}
		writeJSON(w, 200, map[string]any{"rid": rid})
	})

	s.route("POST /api/backups/scan", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if !s.sendAgent(body(r).int("node_id"), map[string]string{"type": "backup_scan"}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		ok(w)
	})

	// 복구 공개키: 개인키는 브라우저에서 만들어 관리자가 서버 밖에 보관한다 (Hub에는 공개키만).
	// 신뢰 목록에 들어가므로 관리자 패스키로 승인해야 서버들이 쓴다 — Hub가 몰래 바꿔치기할 수 없다.
	s.route("POST /api/backups/recovery-key", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		k := body(r).str("pubkey")
		if k != "" {
			if _, err := vault.ParsePublicKey(k); err != nil {
				writeError(w, 400, "공개키 형식이 잘못되었습니다")
				return
			}
			_ = store.PutSetting(s.db, recoveryKeySetting, k, r.Now)
		} else {
			_ = store.DeleteSetting(s.db, recoveryKeySetting)
		}
		s.audit(uid(r.Session.UserID), "backup_recovery_key", s.clientIP(r.Request), store.Clip(k, 64), r.Now)
		s.trustState() // 관리자 패스키가 아직 없으면 바로 새 판
		nodes, _ := store.ListNodes(s.db)
		writeJSON(w, 200, s.backupJSON(nodes))
	})
}
