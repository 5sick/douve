package server

import (
	"net/http"
	"sync"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// 공유기 포트 자동 열기 (UPnP/NAT-PMP). 켠 노드가 입구면 80/443을 공유기에 요청하게 하고,
// Agent가 보낸 결과(공유기 종류·외부 주소·CGNAT·포트별 성공 여부)를 보여 준다.

type portmapState struct {
	mu sync.Mutex
	m  map[int64]map[string]any
}

// portmapFor는 그 노드가 공유기에 열어 둘 포트다. "켜는 기능"의 공유기 포트 자동 열기가 켜져 있고,
// 노드가 입구이고, 그 노드에서 켰을 때만 80/443. 아니면 빈 목록 (Agent가 연 포트를 닫는다).
func (s *Server) portmapFor(n store.Node) proto.PortmapConfig {
	maps := []proto.PortMapping{} // 빈 목록 = 연 포트를 모두 닫는다
	if s.settings.Features().PortForward && n.PortForward && n.Edge {
		for _, p := range []int{80, 443} {
			maps = append(maps, proto.PortMapping{Proto: "tcp", Port: p})
		}
	}
	return proto.PortmapConfig{Type: proto.Portmap, Mappings: maps}
}

// portmap은 노드의 공유기 포트 상태다 (없으면 null).
func (s *Server) portmap(nodeID int64) any {
	s.pm.mu.Lock()
	defer s.pm.mu.Unlock()
	if v, ok := s.pm.m[nodeID]; ok {
		return v
	}
	return nil
}

// 포트별 성공 여부가 바뀌면 알린다 (처음 열림, 실패, 다시 열림)
func (s *Server) ingestPortmap(nodeID int64, msg obj, _ []byte) any {
	status := cluster.M(msg["status"])
	if status == nil {
		return nil
	}
	okSet := func(st map[string]any) string {
		out := ""
		for _, m := range cluster.A(st["mappings"]) {
			mm := cluster.M(m)
			if cluster.B(mm["ok"]) {
				out += cluster.S(mm["proto"]) + "/" + itoa(int64(cluster.I(mm["port"]))) + " "
			}
		}
		return out
	}
	s.pm.mu.Lock()
	prev, had := s.pm.m[nodeID]
	s.pm.m[nodeID] = status
	s.pm.mu.Unlock()
	before, after := "", okSet(status)
	if had {
		before = okSet(prev)
	}
	if had && before == after {
		return nil
	}
	n, err := store.FindNode(s.db, nodeID)
	maps := cluster.A(status["mappings"])
	if err != nil || len(maps) == 0 {
		return nil
	}
	if after != "" && before != after {
		s.notify("🔓 [" + n.Name + "] 공유기 포트 열림: " + after + "(" + cluster.S(status["gateway"]) + ", 외부 주소 " +
			cluster.S(status["external_ip"]) + ")")
	} else if after == "" {
		why := cluster.S(status["error"])
		if why == "" {
			why = cluster.S(cluster.M(maps[0])["error"])
		}
		s.notify("⚠️ [" + n.Name + "] 공유기 포트를 열지 못했습니다: " + why)
	}
	return nil
}

func (s *Server) portmapRoutes() {
	s.onAgent(proto.PortmapStatus, s.ingestPortmap)

	// 켜기/끄기: 공유기에 공개 포트를 여는 일이라 패스키 재확인
	s.route("POST /api/nodes/portforward", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		if !s.settings.Features().PortForward {
			writeError(w, 403, "공유기 포트 자동 열기가 꺼져 있습니다 (설정 → 켜는 기능)")
			return
		}
		b := body(r)
		id, on := b.int("id"), b.boolOr("on", false)
		n, err := store.FindNode(s.db, id)
		if done, _ := store.SetNodePortForward(s.db, id, on); err != nil || !done {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		ev := "port_forward_off"
		if on {
			ev = "port_forward_on"
		}
		s.audit(uid(r.Session.UserID), ev, s.clientIP(r.Request), n.Name, r.Now)
		n.PortForward = on
		s.sendAgent(id, s.portmapFor(n))
		ok(w)
	})
}

// pushPortmaps는 "켜는 기능"이 바뀌었을 때 모든 노드에 공유기 포트 목록을 다시 보낸다.
func (s *Server) pushPortmaps() {
	nodes, _ := store.ListNodes(s.db)
	for _, n := range nodes {
		s.sendAgent(n.ID, s.portmapFor(n))
	}
}
