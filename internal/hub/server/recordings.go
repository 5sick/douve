package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
)

// 터미널 녹화 목록·재생·관련 기록.
//
//	GET  /api/terminal/recordings              목록 (관리자: 전부, 운영자: 자기가 연 것 중 지금 권한이 있는 서버)
//	GET  /api/terminal/recordings/{name}       녹화 파일 (asciicast) — 패스키 재확인, 감사 기록
//	GET  /api/terminal/recordings/{name}/events 그 세션의 감사 기록·보안 사건
//	POST /api/terminal/recordings/delete       지우기 (관리자만 — 운영자가 자기 흔적을 지우지 못하게)
//
// 녹화 옆의 <이름>.json에 누가·어디서·언제·얼마나를 둔다 (세션을 열 때 쓰고 닫을 때 고친다). 이 파일이 없는
// 예전 녹화는 연 사람을 알 수 없어 관리자만 본다.

type recMeta struct {
	SID      string `json:"sid"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Account  string `json:"account"` // 서버 계정
	UserID   int64  `json:"user_id"` // 연 사람 (Douve 사용자)
	Email    string `json:"email"`
	IP       string `json:"ip"`
	Started  int64  `json:"started"`
	Ended    int64  `json:"ended"` // 0 = 진행 중 (또는 Hub가 닫기 전에 멈춤)
	Bytes    int64  `json:"bytes"` // 화면 출력
	Code     int    `json:"code"`
	Reason   string `json:"reason,omitempty"`
	Resumes  int    `json:"resumes,omitempty"` // 끊긴 뒤 다시 붙은 횟수
}

func (s *Server) writeRecMeta(ts *termSession, ended int64, code int, why string) {
	ts.mu.Lock()
	m := recMeta{SID: ts.sid, NodeID: ts.nodeID, NodeName: ts.nodeName, Account: ts.user, UserID: ts.userID, Email: ts.email,
		IP: ts.ip, Started: ts.startedAt, Ended: ended, Bytes: int64(ts.outBytes), Code: code, Reason: store.Clip(why, 300),
		Resumes: ts.resumes}
	ts.mu.Unlock()
	b, _ := json.Marshal(m)
	p := filepath.Join(s.recordingsDir(), ts.recName+".json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil || os.Rename(tmp, p) != nil {
		os.Remove(tmp)
		s.log.Warn("녹화 정보를 쓸 수 없음: " + ts.recName)
	}
}

func (s *Server) readRecMeta(name string) (recMeta, bool) {
	var m recMeta
	b, err := os.ReadFile(filepath.Join(s.recordingsDir(), name+".json"))
	if err != nil || len(b) > 64<<10 || json.Unmarshal(b, &m) != nil {
		return m, false
	}
	return m, true
}

// recVisible: 관리자는 전부, 운영자는 자기가 연 것 중 지금 권한이 있는 서버의 녹화만
func recVisible(r *req, m recMeta, hasMeta bool) bool {
	if r.Access.Admin() {
		return true
	}
	return hasMeta && r.Session != nil && m.UserID == r.Session.UserID && r.Access.Node(m.NodeID)
}

func (s *Server) recordingRoutes() {
	s.route("GET /api/terminal/recordings", Operator, 0, func(w http.ResponseWriter, r *req) {
		type file struct {
			name string
			size int64
		}
		var files []file
		entries, _ := os.ReadDir(s.recordingsDir())
		for _, e := range entries {
			if info, err := e.Info(); err == nil && recNameRe.MatchString(e.Name()) {
				files = append(files, file{e.Name(), info.Size()})
			}
		}
		sort.Slice(files, func(i, j int) bool { return files[i].name > files[j].name })
		node, _ := strconv.ParseInt(r.URL.Query().Get("node"), 10, 64)
		s.terms.mu.Lock()
		live := map[string]bool{}
		for sid := range s.terms.sessions {
			live[sid] = true
		}
		s.terms.mu.Unlock()
		arr := []any{}
		for i := 0; i < len(files) && len(arr) < 500; i++ {
			m := recNameRe.FindStringSubmatch(files[i].name)
			meta, ok := s.readRecMeta(files[i].name)
			if !recVisible(r, meta, ok) || node != 0 && (!ok || meta.NodeID != node) {
				continue
			}
			e := map[string]any{"name": files[i].name, "date": m[1], "time": m[2], "node": m[3], "user": m[4], "size": files[i].size,
				"sid": m[5]}
			if ok {
				e["node_id"], e["node_name"], e["account"], e["email"], e["started"], e["ended"] =
					meta.NodeID, meta.NodeName, meta.Account, meta.Email, meta.Started, meta.Ended
				e["bytes"], e["reason"], e["resumes"], e["live"] = meta.Bytes, meta.Reason, meta.Resumes, live[meta.SID]
			}
			arr = append(arr, e)
		}
		writeJSON(w, 200, map[string]any{"recordings": arr, "active": s.termActive(), "can_delete": r.Access.Admin()})
	})

	// 녹화 삭제 (관리자, 패스키 재확인). 지운 사실은 감사 로그에 남는다.
	s.route("POST /api/terminal/recordings/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		var names []string
		for _, n := range cluster.A(body(r)["names"]) {
			if s, ok := n.(string); ok {
				names = append(names, s)
			}
		}
		if len(names) == 0 || len(names) > 500 {
			writeError(w, 400, "지울 녹화를 고르세요")
			return
		}
		removed := 0
		for _, name := range names {
			if !recNameRe.MatchString(name) {
				continue
			}
			if os.Remove(filepath.Join(s.recordingsDir(), name)) == nil {
				os.Remove(filepath.Join(s.recordingsDir(), name+".json"))
				removed++
				s.audit(uid(r.Session.UserID), "recording_deleted", s.clientIP(r.Request), name, r.Now)
			}
		}
		writeJSON(w, 200, map[string]any{"removed": removed})
	})

	recordingOf := func(w http.ResponseWriter, r *req) (string, recMeta, bool, bool) {
		name := r.PathValue("name")
		st, err := os.Stat(filepath.Join(s.recordingsDir(), name))
		meta, ok := s.readRecMeta(name)
		if !recNameRe.MatchString(name) || err != nil || !st.Mode().IsRegular() || !recVisible(r, meta, ok) {
			writeError(w, 404, "녹화를 찾을 수 없습니다")
			return "", meta, false, false
		}
		return name, meta, ok, true
	}

	// 녹화에는 화면에 출력된 비밀값이 있을 수 있어 패스키 재확인 후에만 내려준다
	s.route("GET /api/terminal/recordings/{name}", Operator, reauthCheck, func(w http.ResponseWriter, r *req) {
		name, _, _, found := recordingOf(w, r)
		if !found {
			return
		}
		s.audit(uid(r.Session.UserID), "recording_viewed", s.clientIP(r.Request), name, r.Now)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r.Request, filepath.Join(s.recordingsDir(), name))
	})

	// 그 세션의 감사 기록(열기·닫기·다시 붙기, 그동안 그 사람이 그 서버에 주고받은 파일)과 보안 사건
	// (관리자: 그 서버·그 시간의 전부, 운영자: 자기 터미널에서 일어난 것만)
	s.route("GET /api/terminal/recordings/{name}/events", Operator, 0, func(w http.ResponseWriter, r *req) {
		name, meta, ok, found := recordingOf(w, r)
		if !found {
			return
		}
		sid := recNameRe.FindStringSubmatch(name)[5]
		audit := []any{}
		// LIKE는 _를 아무 글자로 보므로 instr·substr로 (세션 ID·서버 이름에 _가 있을 수 있다)
		rows, err := s.db.QueryContext(r.Context(), "SELECT ts, event, ip, detail FROM audit_log WHERE "+
			"(instr(detail, ?) > 0 AND substr(event, 1, 9) = 'terminal_') OR "+
			"(? > 0 AND user_id = ? AND substr(event, 1, 5) = 'file_' AND ts BETWEEN ? AND ? AND substr(detail, 1, ?) = ?) "+
			"ORDER BY id LIMIT 200", sid, meta.Started, meta.UserID, meta.Started, recEnd(meta, r.Now)+60,
			len(meta.NodeName)+1, meta.NodeName+" ")
		if err == nil {
			for rows.Next() {
				var t int64
				var ev, ip, detail string
				if rows.Scan(&t, &ev, &ip, &detail) == nil {
					audit = append(audit, map[string]any{"ts": t, "event": ev, "ip": ip, "detail": detail})
				}
			}
			rows.Close()
		}
		sec := []any{}
		if ok {
			q := "SELECT ts, kind, severity, summary, via FROM security_events WHERE node_id = ? AND ts BETWEEN ? AND ?"
			args := []any{meta.NodeID, meta.Started - 60, recEnd(meta, r.Now) + 120}
			if !r.Access.Admin() {
				q += " AND via = ?"
				args = append(args, meta.Email)
			}
			rows, err := s.db.QueryContext(r.Context(), q+" ORDER BY ts LIMIT 200", args...)
			if err == nil {
				for rows.Next() {
					var t int64
					var kind, sev, summary, via string
					if rows.Scan(&t, &kind, &sev, &summary, &via) == nil {
						sec = append(sec, map[string]any{"ts": t, "kind": kind, "severity": sev, "summary": summary, "via": via})
					}
				}
				rows.Close()
			}
		}
		writeJSON(w, 200, map[string]any{"audit": audit, "security": sec})
	})
}

// recEnd: 끝난 시각 (진행 중이면 지금)
func recEnd(m recMeta, now int64) int64 {
	if m.Ended > 0 {
		return m.Ended
	}
	return now
}
