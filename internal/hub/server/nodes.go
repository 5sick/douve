package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/web"
)

// 노드(서버) 관리 API, Agent 등록·접속, join.sh·Agent 바이너리 배포.

const joinTokenTTL = 15 * 60

func (s *Server) nodeJSON(n store.Node, alerts []store.OpenAlert) map[string]any {
	as := []any{}
	for _, a := range alerts {
		if a.NodeID != nil && *a.NodeID == n.ID {
			as = append(as, map[string]any{"rule": a.Rule, "message": a.Message, "started_at": a.StartedAt})
		}
	}
	var latest any
	if x := s.live.Latest(n.ID); x != nil {
		latest = x
	}
	return map[string]any{"id": n.ID, "name": n.Name, "hostname": n.Hostname, "os": n.OS, "arch": n.Arch,
		"agent_version": n.AgentVersion, "created_at": n.CreatedAt, "last_seen_at": n.LastSeenAt, "last_ip": n.LastIP,
		"connected": s.connected(n.ID), "terminal_users": s.terminalUsers(n.ID), "edge": n.Edge, "mesh_address": n.MeshAddress, "port_forward": n.PortForward,
		"portmap": s.portmap(n.ID), "latest": latest, "alerts": as}
}

func (s *Server) nodeRoutes() {
	s.mux.HandleFunc("GET /api/agent/connect", s.agentConnect)
	s.mux.HandleFunc("GET /api/agent/stream", s.agentStream)
	s.agentMetricRoutes()

	s.route("GET /api/nodes", Operator, 0, func(w http.ResponseWriter, r *req) {
		alerts, _ := store.OpenAlerts(s.db)
		nodes, err := store.ListNodes(s.db)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		arr := []any{}
		for _, n := range nodes {
			if r.Access.Node(n.ID) {
				arr = append(arr, s.nodeJSON(n, alerts))
			}
		}
		out := map[string]any{"nodes": arr, "now": s.now()}
		if r.Access.Admin() {
			var sec int64
			s.db.QueryRow("SELECT count(*) FROM security_issues WHERE status = 'open'").Scan(&sec)
			out["security_open"] = sec
			// 꺼 둔 알림 (관리자만 끄고 켠다)
			mutes := []any{}
			list, _ := store.ListAlertMutes(s.db, s.now())
			for _, m := range list {
				mutes = append(mutes, map[string]any{"node_id": m.NodeID, "rule": m.Rule, "mode": m.Mode,
					"message": m.Message, "until": m.Until, "created_at": m.CreatedAt})
			}
			out["mutes"] = mutes
		}
		writeJSON(w, 200, out)
	})

	nodeOf := func(w http.ResponseWriter, r *req) (store.Node, bool) {
		id, ok := pathID(r.PathValue("id"))
		var n store.Node
		var err error = store.ErrNotFound
		if ok && r.Access.Node(id) {
			n, err = store.FindNode(s.db, id)
		}
		if err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return n, false
		}
		return n, true
	}

	s.route("GET /api/nodes/{id}", Operator, 0, func(w http.ResponseWriter, r *req) {
		n, found := nodeOf(w, r)
		if !found {
			return
		}
		alerts, _ := store.OpenAlerts(s.db)
		v := s.nodeJSON(n, alerts)
		inv := s.live.Inventory(n.ID)
		if inv == nil {
			var m map[string]any
			if json.Unmarshal([]byte(n.Inventory), &m) == nil && m != nil {
				inv, _ = json.Marshal(m)
			} else {
				inv = json.RawMessage("{}")
			}
		}
		v["inventory"] = inv
		v["recent"] = s.live.RecentSamples(n.ID)
		v["now"] = s.now()
		writeJSON(w, 200, v)
	})

	ranges := map[string][2]int64{"1h": {3600, 60}, "6h": {6 * 3600, 120}, "24h": {86400, 300},
		"7d": {7 * 86400, 1800}, "30d": {30 * 86400, 7200}}
	s.route("GET /api/nodes/{id}/metrics", Operator, 0, func(w http.ResponseWriter, r *req) {
		id, okID := pathID(r.PathValue("id"))
		if !okID || !r.Access.Node(id) {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		rg, okR := ranges[r.URL.Query().Get("range")]
		if !okR {
			rg = ranges["24h"]
		}
		list, err := store.QueryMetrics(s.db, id, r.Now-rg[0], rg[1])
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		rows := []any{}
		for _, m := range list {
			rows = append(rows, []any{m.TS, m.CPU, m.MemUsed, m.MemTotal, m.DiskUsed, m.DiskTotal, m.NetRx, m.NetTx, m.Load1})
		}
		writeJSON(w, 200, map[string]any{"columns": []string{"ts", "cpu", "mem_used", "mem_total", "disk_used",
			"disk_total", "net_rx", "net_tx", "load1"}, "rows": rows})
	})

	// 서버 추가: 일회용 토큰 발급 (패스키 재확인 필요)
	s.route("POST /api/nodes/join-token", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		name := body(r).str("name")
		tok, err := store.CreateJoinToken(s.db, uid(r.Session.UserID), name, joinTokenTTL, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "join_token_created", s.clientIP(r.Request), store.SanitizeNodeName(name), r.Now)
		writeJSON(w, 200, map[string]any{"token": tok.Token, "expires_at": tok.ExpiresAt,
			"command": "curl -fsSL " + s.cfg.PublicURL + "/join.sh | sudo sh -s -- " + tok.Token})
	})

	s.route("POST /api/nodes/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		id := body(r).int("id")
		n, err := store.FindNode(s.db, id)
		if err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if done, _ := store.DeleteNode(s.db, id); !done {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		s.disconnectAgent(id)
		s.live.Forget(id)
		s.audit(uid(r.Session.UserID), "node_deleted", s.clientIP(r.Request), n.Name, r.Now)
		ok(w)
	})

	s.route("POST /api/nodes/rename", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if done, _ := store.RenameNode(s.db, b.int("id"), b.str("name")); b == nil || !done {
			writeError(w, 400, "이름을 바꿀 수 없습니다 (영문 소문자·숫자·하이픈, 중복 불가)")
			return
		}
		ok(w)
	})

	// Agent 등록 (join.sh → douve-agent join). 세션 대신 일회용 토큰으로 인증.
	s.route("POST /api/agent/enroll", Public, 0, func(w http.ResponseWriter, r *req) {
		ip := s.clientIP(r.Request)
		if !s.enrollLimiter.Allow(ip, r.Now) {
			s.audit(nil, "rate_limited", ip, "enroll", r.Now)
			writeError(w, 429, "요청이 너무 많습니다")
			return
		}
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		pk, _ := b64.DecodeString(strings.TrimRight(b.str("pubkey"), "="))
		n, err := s.db.EnrollNode(store.EnrollRequest{Token: b.str("token"), Pubkey: pk, Hostname: b.str("hostname"),
			OS: b.str("os"), Arch: b.str("arch"), AgentVersion: b.str("version"), IP: ip}, r.Now)
		var ee store.UserError
		if errors.As(err, &ee) {
			s.audit(nil, "enroll_failed", ip, ee.Error(), r.Now)
			writeError(w, 403, ee.Error())
			return
		} else if err != nil {
			s.log.Error("Agent 등록 실패", "err", err)
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(nil, "node_enrolled", ip, n.Name, r.Now)
		s.notify("🆕 서버 추가됨: " + n.Name + " (" + n.Hostname + ", " + ip + ")")
		writeJSON(w, 200, map[string]any{"node_id": n.ID, "name": n.Name})
	})

	s.mux.HandleFunc("GET /join.sh", func(w http.ResponseWriter, r *http.Request) {
		data, _, _ := web.Asset("join.sh")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(strings.ReplaceAll(string(data), "__DOUVE_HUB__", s.cfg.PublicURL)))
	})

	allowed := map[string]bool{"douve-agent-linux-amd64": true, "douve-agent-linux-arm64": true,
		"SHA256SUMS": true, "SHA256SUMS.minisig": true}
	s.mux.HandleFunc("GET /dl/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		if !allowed[name] {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(filepath.Join(s.cfg.AgentDir, name))
		var st os.FileInfo
		if err == nil {
			defer f.Close()
			st, err = f.Stat()
		}
		if err != nil || !st.Mode().IsRegular() {
			writeError(w, 404, "Hub에 Agent 바이너리가 설치되어 있지 않습니다")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "", st.ModTime(), f)
	})

	s.alertRoutes()
}

func pathID(v string) (int64, bool) {
	if v == "" || len(v) > 18 {
		return 0, false
	}
	var n int64
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// 알림 끄기: paused(일부러 꺼 둠 — 정상이 되면 저절로 풀림) | day(24시간) | forever(다시 켤 때까지)
func (s *Server) alertRoutes() {
	s.route("POST /api/alerts/mute", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		nodeID, rule, how := b.int("node_id"), b.str("rule"), b.str("mode")
		n, err := store.FindNode(s.db, nodeID)
		if err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if rule == "" || len(rule) > 200 || rule == "offline" {
			writeError(w, 400, "끌 수 없는 알림입니다")
			return
		}
		m := store.AlertMute{NodeID: nodeID, Rule: rule, CreatedAt: r.Now}
		switch how {
		case "paused":
			m.Mode = "paused"
		case "day":
			m.Mode, m.Until = "muted", uid(r.Now+86400)
		case "forever":
			m.Mode = "muted"
		default:
			writeError(w, 400, "알 수 없는 방식입니다")
			return
		}
		// 열려 있는 알림이면 그 문구를 남기고 조용히 닫는다 (다음 판단에서 다시 열리지 않음)
		alerts, _ := store.OpenAlerts(s.db)
		for _, a := range alerts {
			if a.NodeID != nil && *a.NodeID == nodeID && a.Rule == rule {
				m.Message = a.Message
				_ = store.ResolveAlert(s.db, a.ID, r.Now)
			}
		}
		if err := store.PutAlertMute(s.db, m, uid(r.Session.UserID)); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "alert_muted", s.clientIP(r.Request), n.Name+" "+rule+" "+how, r.Now)
		ok(w)
	})

	s.route("POST /api/alerts/unmute", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		nodeID, rule := b.int("node_id"), b.str("rule")
		if done, _ := store.DeleteAlertMute(s.db, nodeID, rule); !done {
			writeError(w, 404, "꺼 둔 알림이 아닙니다")
			return
		}
		name := itoa(nodeID)
		if n, err := store.FindNode(s.db, nodeID); err == nil {
			name = n.Name
		}
		s.audit(uid(r.Session.UserID), "alert_unmuted", s.clientIP(r.Request), name+" "+rule, r.Now)
		ok(w)
	})
}
