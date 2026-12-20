package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
	"github.com/5sick/douve/internal/termauth"
)

// 보안 점검표 API: 서버별 마지막 점검 결과, 다시 점검, 고치기(패스키 서명 → Agent가 직접 확인 후 실행).

// jobBook은 Agent에 보낸 서명된 작업(고치기 등)의 결과를 기다리는 표다 (rid → 상태).
type jobBook struct {
	mu   sync.Mutex
	jobs map[string]map[string]any
}

func (j *jobBook) put(rid string, v map[string]any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.jobs) > 500 {
		j.jobs = map[string]map[string]any{}
	}
	j.jobs[rid] = v
}

// set은 진행 중인 작업 정보를 고친다 (되돌리기 단계 등).
func (j *jobBook) set(rid string, kv map[string]any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if v, ok := j.jobs[rid]; ok && v["done"] != true {
		for k, x := range kv {
			v[k] = x
		}
	}
}

// get은 작업 정보의 복사본이다.
func (j *jobBook) get(rid string) (map[string]any, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	v, ok := j.jobs[rid]
	if !ok {
		return nil, false
	}
	out := make(map[string]any, len(v))
	for k, x := range v {
		out[k] = x
	}
	return out, true
}

// finish는 그 노드에 보낸 작업이면 결과를 적고 작업 정보를 돌려준다.
func (j *jobBook) finish(rid string, nodeID int64, result map[string]any) (map[string]any, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	v, ok := j.jobs[rid]
	if !ok || v["node_id"] != nodeID || v["done"] == true {
		return nil, false // 이 노드에 보낸 요청이 아니다 (또는 이미 끝남)
	}
	for k, x := range result {
		v[k] = x
	}
	v["done"] = true
	out := make(map[string]any, len(v))
	for k, x := range v {
		out[k] = x
	}
	return out, true
}

// view는 요청한 사람에게만 보여 준다.
func (j *jobBook) view(rid string, userID int64) (map[string]any, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	v, ok := j.jobs[rid]
	if !ok || v["user_id"] != userID {
		return nil, false
	}
	if v["done"] == true && (v["op"] == "reveal" || v["op"] == "logs") {
		delete(j.jobs, rid) // 값 보기·로그 결과는 한 번만 내준다 (Hub 메모리에 남겨 두지 않는다)
	}
	out := map[string]any{}
	for k, x := range v {
		if k != "user_id" {
			out[k] = x
		}
	}
	return out, true
}

func (s *Server) ingestCheckup(nodeID int64, msg obj, _ []byte) any {
	results := []any{}
	for _, rv := range cluster.A(msg["results"]) {
		r := cluster.M(rv)
		if r == nil || len(results) >= 50 {
			continue
		}
		id := store.Clip(cluster.S(r["id"]), 40)
		v := map[string]any{"id": id, "status": store.Clip(cluster.S(r["status"]), 10),
			"fixable": cluster.B(r["fixable"]) && (actions.Fixable[id] || id == "ssh_scope")}
		if facts := cluster.M(r["facts"]); facts != nil {
			f := map[string]any{}
			for k, x := range facts {
				if len(k) <= 40 {
					sv, ok := x.(string)
					if !ok && x != nil {
						sv = fmt.Sprint(x)
					}
					f[k] = store.Clip(sv, 500)
				}
			}
			v["facts"] = f
		}
		if _, has := r["error"]; has {
			v["error"] = store.Clip(cluster.S(r["error"]), 300)
		}
		results = append(results, v)
	}
	b, _ := json.Marshal(results)
	if _, err := s.db.Exec("INSERT INTO checkups (node_id, results, checked_at) VALUES (?, ?, ?) "+
		"ON CONFLICT(node_id) DO UPDATE SET results = excluded.results, checked_at = excluded.checked_at",
		nodeID, string(b), s.now()); err != nil {
		s.log.Error("점검 결과 저장 실패", "err", err)
	}
	return nil
}

func (s *Server) ingestCheckupFixed(nodeID int64, msg *proto.CheckupFixReply) any {
	ok := msg.OK
	f, found := s.jobs.finish(msg.RID, nodeID, map[string]any{"ok": ok,
		"message": store.Clip(msg.Message, 300), "error": store.Clip(msg.Error, 300)})
	if !found {
		return nil
	}
	name := itoa(nodeID)
	if n, err := store.FindNode(s.db, nodeID); err == nil {
		name = n.Name
	}
	ev, what := "checkup_fix_failed", msg.Error
	if ok {
		ev, what = "checkup_fixed", msg.Message
	}
	userID, _ := f["user_id"].(int64)
	check, _ := f["check"].(string)
	s.audit(uid(userID), ev, "", name+" "+check+" "+store.Clip(what, 200), s.now())
	return nil
}

func (s *Server) checkupRoutes() {
	s.onAgent(proto.CheckupResults, s.ingestCheckup) // 결과는 Agent 쪽 형식이라 느슨하게 읽는다
	onAgentMsg(s, proto.CheckupFixed, s.ingestCheckupFixed)

	s.route("GET /api/checkup", Operator, 0, func(w http.ResponseWriter, r *req) {
		nodes, _ := store.ListNodes(s.db)
		arr := []any{}
		for _, n := range nodes {
			if !r.Access.Node(n.ID) {
				continue
			}
			v := map[string]any{"id": n.ID, "name": n.Name, "connected": s.connected(n.ID)}
			var res string
			var at int64
			if s.db.QueryRow("SELECT results, checked_at FROM checkups WHERE node_id = ?", n.ID).Scan(&res, &at) == nil {
				var parsed any
				if json.Unmarshal([]byte(res), &parsed) != nil {
					parsed = []any{}
				}
				v["results"], v["checked_at"] = parsed, at
			}
			arr = append(arr, v)
		}
		writeJSON(w, 200, map[string]any{"nodes": arr})
	})

	s.route("POST /api/checkup/run", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		id := body(r).int("node_id")
		if _, err := store.FindNode(s.db, id); err != nil || !r.Access.Node(id) {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if !s.sendAgent(id, proto.Checkup{Type: proto.CheckupRun}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		ok(w)
	})

	// 고치기 1) 서명할 문장 (이 서버, 이 항목, 지금) — 터미널처럼 이 서버가 믿는 내 패스키만
	s.route("POST /api/checkup/fix/options", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		id, check := b.int("node_id"), b.str("check")
		var n store.Node
		var err error = store.ErrNotFound
		if r.Access.Node(id) {
			n, err = store.FindNode(s.db, id)
		}
		switch {
		case err != nil:
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		case !actions.Fixable[check]:
			writeError(w, 400, "고칠 수 없는 항목입니다")
			return
		case !s.connected(n.ID):
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		creds := s.trustedCreds(w, r, n.ID)
		if creds == nil {
			return
		}
		t := ticket{NodeID: n.ID, NodeName: n.Name, Check: check, Action: actions.Fix(check), UserID: r.Session.UserID,
			TS: r.Now, Nonce: store.RandomToken(18)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "checkfix", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(n.ID, t.Action, r.Now, t.Nonce)), 60000, creds)})
	})

	// 고치기 2) Hub도 서명을 확인하고 Agent에 그대로 넘긴다. 결과는 /api/checkup/fix/status로.
	s.route("POST /api/checkup/fix", Operator, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		t := s.takeSigned(w, r, "checkfix", func(t *ticket) []byte {
			return sha256Sum(termauth.ActionStatement(t.NodeID, actions.Fix(t.Check), t.TS, t.Nonce))
		}, "checkup fix")
		if t == nil {
			return
		}
		rid := store.RandomToken(12)
		s.jobs.put(rid, map[string]any{"node_id": t.NodeID, "user_id": r.Session.UserID, "check": t.Check, "done": false})
		if !s.sendAgent(t.NodeID, proto.Checkup{Type: proto.CheckupFix, RID: rid, Check: t.Check, Auth: t.Auth}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "checkup_fix_requested", s.clientIP(r.Request), t.NodeName+" "+t.Check, r.Now)
		writeJSON(w, 200, map[string]any{"rid": rid})
	})

	s.route("GET /api/checkup/fix/status", Operator, 0, func(w http.ResponseWriter, r *req) {
		v, found := s.jobs.view(r.URL.Query().Get("rid"), r.Session.UserID)
		if !found || v["kind"] != nil {
			writeError(w, 404, "요청을 찾을 수 없습니다")
			return
		}
		writeJSON(w, 200, v)
	})
}
