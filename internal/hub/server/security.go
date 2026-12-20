package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// 보안 감시 API: 열린 이슈·최근 사건, "확인함"·"문제 없음" 처리, 무시 해제.

func (s *Server) ingestSecurity(nodeID int64, msg obj, _ []byte) any {
	events := store.ParseSecurityEvents(cluster.A(msg["events"]))
	if len(events) == 0 {
		return nil
	}
	n, err := store.FindNode(s.db, nodeID)
	if err != nil {
		return nil
	}
	ctx := store.SecurityContext{NodeID: nodeID, NodeName: n.Name, TerminalUser: s.userForSid,
		TerminalActiveAt: func(ts int64) string { return s.userActiveAt(nodeID, ts) }}
	var inv struct {
		Users []any `json:"terminal_users"`
	}
	if raw := s.live.Inventory(nodeID); raw != nil && json.Unmarshal(raw, &inv) == nil {
		for _, u := range inv.Users {
			if v, ok := u.(string); ok {
				ctx.AdminUsers = append(ctx.AdminUsers, v)
			}
		}
	}
	notes, err := s.db.IngestSecurity(ctx, events, s.now())
	if err != nil {
		s.log.Error("보안 사건 저장 실패", "err", err)
		return nil
	}
	// 한 번에 들어온 이슈는 알림 하나로 묶는다
	if len(notes) > 0 {
		text := notes[0]
		if len(notes) > 1 {
			text = "🛡️ [" + n.Name + "] 보안 이슈 " + itoa(int64(len(notes))) + "건"
			for i := 0; i < len(notes) && i < 10; i++ {
				first, _, _ := strings.Cut(notes[i], "\n") // 여러 건이면 요약만 (할 일은 화면에)
				text += "\n• " + first
			}
		}
		s.notify(text + "\n확인: " + s.cfg.PublicURL + "/security")
	}
	return nil
}

func (s *Server) securityRoutes() {
	s.onAgent(proto.Security, s.ingestSecurity)

	s.route("GET /api/security", Admin, 0, func(w http.ResponseWriter, r *req) {
		nodes, _ := store.ListNodes(s.db)
		names := map[int64]string{}
		for _, n := range nodes {
			names[n.ID] = n.Name
		}
		issues := []any{}
		rows, err := s.db.Query("SELECT i.fingerprint, i.node_id, i.kind, i.severity, i.summary, i.first_seen, i.last_seen, " +
			"i.count, i.status, i.acked_at, COALESCE(u.email, '') FROM security_issues i LEFT JOIN users u ON u.id = i.acked_by " +
			"ORDER BY (i.status = 'open') DESC, i.last_seen DESC LIMIT 300")
		if err == nil {
			for rows.Next() {
				var fp, kind, sev, sum, status, by string
				var node, first, last, count int64
				var acked sql.NullInt64
				if rows.Scan(&fp, &node, &kind, &sev, &sum, &first, &last, &count, &status, &acked, &by) != nil {
					continue
				}
				var at any
				if acked.Valid {
					at = acked.Int64
				}
				issues = append(issues, map[string]any{"fingerprint": fp, "node": names[node], "node_id": node, "kind": kind, "severity": sev,
					"summary": sum, "first_seen": first, "last_seen": last, "count": count, "status": status,
					"acked_at": at, "acked_by": by, "todo": store.SecurityTodo(kind, sev, fp)})
			}
			rows.Close()
		}
		events := []any{}
		kind := r.URL.Query().Get("kind")
		if kind == "none" { // 보안 화면: 이슈만 (기록은 출입 기록 화면)
			writeJSON(w, 200, map[string]any{"issues": issues, "events": events})
			return
		}
		rows, err = s.db.Query("SELECT node_id, ts, kind, severity, summary, via, status FROM security_events "+
			"WHERE (? = '' OR kind = ?) ORDER BY ts DESC, id DESC LIMIT 200", kind, kind)
		if err == nil {
			for rows.Next() {
				var node, ts int64
				var k, sev, sum, via, status string
				if rows.Scan(&node, &ts, &k, &sev, &sum, &via, &status) == nil {
					events = append(events, map[string]any{"node": names[node], "ts": ts, "kind": k, "severity": sev,
						"summary": sum, "via": via, "status": status})
				}
			}
			rows.Close()
		}
		writeJSON(w, 200, map[string]any{"issues": issues, "events": events})
	})

	// 이슈 처리. 알림을 끄는 일이라 패스키 재확인.
	s.route("POST /api/security/resolve", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		var fps []string
		for _, f := range cluster.A(b["fingerprints"]) {
			if v, ok := f.(string); ok && len(fps) < 500 {
				fps = append(fps, v)
			}
		}
		mode := b.str("mode")
		n, err := s.db.ResolveSecurityIssues(fps, mode, r.Session.UserID, r.Now)
		if err != nil || n == 0 {
			writeError(w, 400, "처리할 이슈가 없습니다")
			return
		}
		ev := "security_acked"
		if mode == "ignore" {
			ev = "security_ignored"
		}
		s.audit(uid(r.Session.UserID), ev, s.clientIP(r.Request), itoa(int64(n))+"건", r.Now)
		writeJSON(w, 200, map[string]any{"updated": n})
	})

	s.route("POST /api/security/reopen", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		fp := body(r).str("fingerprint")
		if done, _ := store.ReopenSecurityIssue(s.db, fp); !done {
			writeError(w, 404, "무시 중인 이슈가 아닙니다")
			return
		}
		s.audit(uid(r.Session.UserID), "security_reopened", s.clientIP(r.Request), store.Clip(fp, 200), r.Now)
		ok(w)
	})
}
