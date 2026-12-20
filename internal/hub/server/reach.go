package server

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// 연결 진단 API: 서버마다 인터넷에서 보이는 주소·NAT·공유기(Agent 보고), 외부 접속 검증(다른 공인 서버가
// 그 서버의 공인 주소로 22·80·443에 접속해 본다), Douve가 지금 쓰는 길(입구 자신·직접·터널).

type reachAlert struct {
	ssh, edgeDown bool
	edgeFails     int
}

type probeWait struct {
	nodeID int64
	result map[string]any
	done   chan map[string]any // 결과를 기다리는 사람 (없으면 nil)
}

type reachState struct {
	mu      sync.Mutex
	tunnels map[int64]map[int64]bool // 입구 → 터널로 붙은 노드
	probes  map[string]*probeWait
	alerts  map[int64]*reachAlert
}

// publicIPv4: 인터넷에서 닿는 IPv4인가 (사설·CGNAT·루프백·링크 로컬·멀티캐스트 아님)
func publicIPv4(v string) bool {
	a, err := netip.ParseAddr(v)
	if err != nil || !a.Is4() {
		return false
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "224.0.0.0/3"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return false
		}
	}
	return a != netip.IPv4Unspecified()
}

func (s *Server) loadReach(nodeID int64) (report, verify map[string]any, at, verifiedAt int64, ok bool) {
	var r, v string
	if s.db.QueryRow("SELECT report, at, verify, verified_at FROM reach WHERE node_id = ?", nodeID).Scan(&r, &at, &v, &verifiedAt) != nil {
		return nil, nil, 0, 0, false
	}
	_ = json.Unmarshal([]byte(r), &report)
	_ = json.Unmarshal([]byte(v), &verify)
	return report, verify, at, verifiedAt, true
}

func (s *Server) nodePublicIP(n store.Node) string {
	if rep, _, _, _, ok := s.loadReach(n.ID); ok {
		if ip := cluster.S(cluster.M(rep["stun"])["public_ip"]); publicIPv4(ip) {
			return ip
		}
	}
	if publicIPv4(n.LastIP) {
		return n.LastIP
	}
	return ""
}

func (s *Server) ingestReach(nodeID int64, msg obj, _ []byte) any {
	st, rt := cluster.M(msg["stun"]), cluster.M(msg["router"])
	mapped := []string{}
	for _, m := range cluster.A(st["mapped"]) {
		if len(mapped) < 4 {
			mapped = append(mapped, store.Clip(cluster.S(m), 60))
		}
	}
	r := map[string]any{"outbound_ip": store.Clip(msg.str("outbound_ip"), 45),
		"stun": map[string]any{"ok": cluster.B(st["ok"]), "public_ip": store.Clip(cluster.S(st["public_ip"]), 45),
			"nat": store.Clip(cluster.S(st["nat"]), 12), "error": store.Clip(cluster.S(st["error"]), 200), "mapped": mapped},
		"router": map[string]any{"kind": store.Clip(cluster.S(rt["kind"]), 10),
			"external_ip": store.Clip(cluster.S(rt["external_ip"]), 45), "error": store.Clip(cluster.S(rt["error"]), 200)}}
	if msg.has("tunnels") {
		set := map[int64]bool{}
		for _, id := range cluster.A(msg["tunnels"]) {
			if f, ok := id.(float64); ok {
				set[int64(f)] = true
			}
		}
		s.reach.mu.Lock()
		s.reach.tunnels[nodeID] = set
		s.reach.mu.Unlock()
	}
	b, _ := json.Marshal(r)
	if _, err := s.db.Exec("INSERT INTO reach (node_id, report, at) VALUES (?, ?, ?) ON CONFLICT(node_id) "+
		"DO UPDATE SET report = excluded.report, at = excluded.at", nodeID, string(b), s.now()); err != nil {
		s.log.Error("연결 진단 저장 실패", "err", err)
	}
	return nil
}

// verifyReach는 다른 공인 서버에서 대상의 공인 주소로 22·80·443 접속을 시험하게 한다. done이 있으면 결과를 보낸다.
func (s *Server) verifyReach(nodeID int64, done chan map[string]any) {
	result := map[string]any{"tested": false}
	reply := func() {
		if done != nil {
			done <- result
		}
	}
	target, err := store.FindNode(s.db, nodeID)
	if err != nil {
		reply()
		return
	}
	host := s.nodePublicIP(target)
	if host == "" {
		result["reason"] = "no_public_ip"
		reply()
		return
	}
	// 시험할 쪽: 접속 중이고 공인 주소가 대상과 다른 서버 (같은 공유기 안이면 밖이 아니다). 입구 먼저.
	nodes, _ := store.ListNodes(s.db)
	var tester *store.Node
	for i := range nodes {
		n := nodes[i]
		if n.ID == nodeID || !s.connected(n.ID) {
			continue
		}
		if ip := s.nodePublicIP(n); ip == "" || ip == host {
			continue
		}
		if tester == nil || n.Edge && !tester.Edge {
			tester = &nodes[i]
		}
	}
	if tester == nil {
		result["reason"] = "no_tester"
		reply()
		return
	}
	rid := store.RandomToken(9)
	result["host"], result["tester"] = host, tester.Name
	s.reach.mu.Lock()
	s.reach.probes[rid] = &probeWait{nodeID, result, done}
	s.reach.mu.Unlock()
	if !s.sendAgent(tester.ID, proto.Probe{Type: proto.ReachProbe, RID: rid, Host: host, Ports: []int{22, 80, 443}}) {
		s.finishProbe(rid, nil)
		return
	}
	// 답이 없으면 12초 뒤 시험 못 함으로
	time.AfterFunc(12*time.Second, func() { s.finishProbe(rid, nil) })
}

func (s *Server) finishProbe(rid string, msg obj) {
	s.reach.mu.Lock()
	w := s.reach.probes[rid]
	delete(s.reach.probes, rid)
	s.reach.mu.Unlock()
	if w == nil {
		return
	}
	r := w.result
	if msg.has("results") {
		ports := []any{}
		for _, p := range cluster.A(msg["results"]) {
			pm := cluster.M(p)
			ports = append(ports, map[string]any{"port": cluster.I(pm["port"]), "open": cluster.B(pm["open"]),
				"error": store.Clip(cluster.S(pm["error"]), 20)})
		}
		r["tested"], r["ports"] = true, ports
	} else if msg.has("error") {
		r["reason"] = "probe_error"
	} else {
		r["reason"] = "no_answer"
	}
	now := s.now()
	r["at"] = now
	b, _ := json.Marshal(r)
	_, _ = s.db.Exec("INSERT INTO reach (node_id, report, at, verify, verified_at) VALUES (?, '{}', 0, ?, ?) "+
		"ON CONFLICT(node_id) DO UPDATE SET verify = excluded.verify, verified_at = excluded.verified_at", w.nodeID, string(b), now)
	s.alertReach(w.nodeID, r)
	if w.done != nil {
		w.done <- r
	}
}

// alertReach는 상태가 바뀔 때만 알린다: 입구에 밖에서 443이 안 열림(두 번 연속), 밖에서 SSH(22)가 열림.
func (s *Server) alertReach(nodeID int64, r map[string]any) {
	if r["tested"] != true {
		return
	}
	n, err := store.FindNode(s.db, nodeID)
	if err != nil {
		return
	}
	open22, open443 := false, false
	for _, p := range r["ports"].([]any) {
		pm := p.(map[string]any)
		if pm["open"] == true {
			open22 = open22 || pm["port"] == 22
			open443 = open443 || pm["port"] == 443
		}
	}
	host, _ := r["host"].(string)
	tester, _ := r["tester"].(string)
	msg := ""
	s.reach.mu.Lock()
	st := s.reach.alerts[nodeID]
	if st == nil {
		st = &reachAlert{}
		s.reach.alerts[nodeID] = st
	}
	if open22 && !st.ssh {
		msg = "보안: " + n.Name + "의 SSH(22번)에 인터넷에서 접속할 수 있습니다 (" + host + ")"
	} else if !open22 && st.ssh {
		msg = n.Name + "의 SSH(22번)가 인터넷에서 다시 닫혔습니다"
	}
	st.ssh = open22
	if n.Edge {
		if open443 {
			st.edgeFails = 0
		} else {
			st.edgeFails++
		}
		if st.edgeFails == 2 {
			msg = "입구 서버 " + n.Name + "에 인터넷에서 HTTPS(443)로 접속할 수 없습니다 (" + host + ", " + tester + "에서 시험)"
		} else if open443 && st.edgeDown {
			msg = "입구 서버 " + n.Name + "에 인터넷에서 다시 접속됩니다"
		}
		st.edgeDown = st.edgeFails >= 2
	}
	s.reach.mu.Unlock()
	if msg != "" {
		s.notify(msg)
	}
}

// tickReach: 한 시간마다 모든 서버 (입구 443이 안 열리거나 SSH가 열리면 알림)
func (s *Server) tickReach(int64) {
	nodes, _ := store.ListNodes(s.db)
	for _, n := range nodes {
		if s.connected(n.ID) {
			s.verifyReach(n.ID, nil)
		}
	}
}

func (s *Server) reachRoutes() {
	s.onAgent(proto.Reach, s.ingestReach) // 내용은 Agent 쪽 형식이라 느슨하게 읽는다 (tunnels는 있고 없음이 뜻을 가른다)
	s.onAgent(proto.ReachProbeResult, func(_ int64, msg obj, _ []byte) any {
		s.finishProbe(msg.str("rid"), msg)
		return nil
	})

	s.route("GET /api/reach", Operator, 0, func(w http.ResponseWriter, r *req) {
		nodes, _ := store.ListNodes(s.db)
		hasEdge := false
		for _, n := range nodes {
			hasEdge = hasEdge || n.Edge
		}
		tunneled := map[int64]bool{}
		s.reach.mu.Lock()
		for _, set := range s.reach.tunnels {
			for id := range set {
				tunneled[id] = true
			}
		}
		s.reach.mu.Unlock()
		arr := []any{}
		for _, n := range nodes {
			if !r.Access.Node(n.ID) {
				continue
			}
			v := map[string]any{"id": n.ID, "name": n.Name, "edge": n.Edge, "connected": s.connected(n.ID), "last_ip": n.LastIP}
			var inv map[string]any
			if json.Unmarshal([]byte(n.Inventory), &inv) == nil {
				cloud := cluster.M(inv["system"])["cloud"]
				if cloud == nil {
					cloud = ""
				}
				v["cloud"] = cloud
			}
			// Douve가 이 서버의 앱에 닿는 길
			switch {
			case n.Edge:
				v["path"] = "edge"
			case !hasEdge:
				v["path"] = "none"
			case tunneled[n.ID]:
				v["path"] = "tunnel"
			default:
				v["path"] = "direct"
			}
			if rep, ver, at, vat, ok := s.loadReach(n.ID); ok {
				if at != 0 {
					v["report"], v["report_at"] = rep, at
				}
				if vat != 0 {
					v["verify"] = ver
				}
			}
			arr = append(arr, v)
		}
		writeJSON(w, 200, map[string]any{"nodes": arr})
	})

	// 다시 진단: Agent에 진단을 시키고 외부 접속 검증을 한다 (검증 결과까지 기다려 답한다)
	s.route("POST /api/reach/run", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		id := body(r).int("node_id")
		if _, err := store.FindNode(s.db, id); err != nil || !r.Access.Node(id) {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		s.sendAgent(id, proto.Probe{Type: proto.ReachRun})
		done := make(chan map[string]any, 1)
		go s.verifyReach(id, done)
		select {
		case res := <-done:
			writeJSON(w, 200, map[string]any{"verify": res})
		case <-r.Context().Done():
		}
	})
}
