package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// 서비스(공개 도메인) 관리 API, 입구(edge) 지정, 라우팅 표·터널 설정 전송, 서비스 상태 확인.

// hostOfURL: "https://douve.example.com:8443/x" → "douve.example.com"
func hostOfURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, ":/"); i >= 0 {
		u = u[:i]
	}
	return u
}

// hostPortOfURL: "http://10.200.0.2:8700/x" → "10.200.0.2:8700"
func hostPortOfURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	return u
}

// upstreamOnNode: 업스트림이 그 노드 자신(메시 주소:포트)인가
func upstreamOnNode(upstream string, n store.Node) bool {
	if n.MeshAddress == "" || !strings.HasPrefix(upstream, n.MeshAddress+":") {
		return false
	}
	port := upstream[len(n.MeshAddress)+1:]
	if port == "" || len(port) > 5 {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ---------- 서비스 상태 ----------

type health struct {
	fails     int
	status    int
	err       string
	checkedAt int64
	latencyMs float64
}

type healthBook struct {
	mu sync.Mutex
	m  map[int64]*health
}

func (h *healthBook) record(id int64, ok bool, status int, why string, at int64, ms float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	x := h.m[id]
	if x == nil {
		x = &health{}
		h.m[id] = x
	}
	if ok {
		x.fails, why = 0, ""
	} else {
		x.fails++
	}
	x.status, x.err, x.checkedAt, x.latencyMs = status, why, at, ms
}

func (h *healthBook) get(id int64) (health, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	x := h.m[id]
	if x == nil {
		return health{}, false
	}
	return *x, true
}

func (h *healthBook) forget(id int64) {
	h.mu.Lock()
	delete(h.m, id)
	h.mu.Unlock()
}

func (h *healthBook) clear() {
	h.mu.Lock()
	h.m = map[int64]*health{}
	h.mu.Unlock()
}

func (h *healthBook) json(id int64) any {
	x, ok := h.get(id)
	if !ok || x.checkedAt == 0 {
		return nil
	}
	return map[string]any{"ok": x.fails == 0, "status": x.status, "error": x.err, "checked_at": x.checkedAt,
		"latency_ms": x.latencyMs}
}

var (
	checkClient = &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	checkClientInsecure = &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // 자체 서명 장비 (upstream_tls 2)
)

// tickServices는 노드에 속하지 않은 서비스 업스트림을 Hub에서 확인한다. 응답이 있으면(5xx 제외) 정상 —
// 401·302도 살아 있는 것. 노드에 속한 서비스는 그 노드의 Agent가 로컬에서 확인해 보고한다.
func (s *Server) tickServices(t int64) {
	if !s.settings.Features().ServiceChecks {
		s.health.clear()
		return
	}
	list, _ := store.ListServices(s.db)
	for _, sv := range list {
		if sv.Kind != "proxy" || sv.Upstream == "" || sv.NodeID != nil {
			continue
		}
		go func(sv store.Service) {
			scheme := "http://"
			if sv.UpstreamTLS != 0 {
				scheme = "https://"
			}
			path := sv.PathPrefix
			if sv.StripPrefix {
				path = "/"
			}
			c := checkClient
			if sv.UpstreamTLS == 2 {
				c = checkClientInsecure
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rq, err := http.NewRequestWithContext(ctx, "GET", scheme+sv.Upstream+path, nil)
			var resp *http.Response
			if err == nil {
				resp, err = c.Do(rq)
			}
			ms := float64(time.Since(start).Microseconds()) / 1000
			if err != nil {
				var ue interface{ Unwrap() error }
				if errors.As(err, &ue) && ue.Unwrap() != nil {
					err = ue.Unwrap()
				}
				s.health.record(sv.ID, false, 0, err.Error(), t, ms)
				return
			}
			resp.Body.Close()
			ok := resp.StatusCode < 500
			s.health.record(sv.ID, ok, resp.StatusCode, "HTTP "+strconv.Itoa(resp.StatusCode), t, ms)
		}(sv)
	}
}

// 노드 Agent가 확인한 결과: {"results":[{upstream, ok, status, error, ms}]}
func (s *Server) ingestServiceHealth(nodeID int64, msg obj, _ []byte) any {
	t := s.now()
	by := map[string]map[string]any{}
	for _, r := range cluster.A(msg["results"]) {
		if m := cluster.M(r); m != nil {
			by[cluster.S(m["upstream"])] = m
		}
	}
	list, _ := store.ListServices(s.db)
	for _, sv := range list {
		if sv.NodeID == nil || *sv.NodeID != nodeID {
			continue
		}
		r, found := by[sv.Upstream]
		if !found {
			continue
		}
		ms, _ := r["ms"].(float64)
		s.health.record(sv.ID, cluster.B(r["ok"]), cluster.I(r["status"]), store.Clip(cluster.S(r["error"]), 200), t, ms)
	}
	return nil
}

// 서비스 상태: 2회 연속 실패하면 서비스가 도는 노드의 알림으로 연다
func (s *Server) serviceAlerts(desired map[int64]cluster.Conditions) {
	list, _ := store.ListServices(s.db)
	for _, sv := range list {
		if sv.NodeID == nil {
			continue
		}
		c, ok := desired[*sv.NodeID]
		if !ok || c.Stale {
			continue
		}
		if h, ok := s.health.get(sv.ID); ok && h.fails >= 2 {
			c.Rules["service:"+sv.Name] = "서비스 응답 없음: " + sv.Name + " (" + sv.Host + ", " + h.err + ")"
		}
	}
}

// ---------- 라우팅 표 ----------

func routeJSON(sv store.Service) map[string]any {
	var node int64
	if sv.NodeID != nil {
		node = *sv.NodeID
	}
	paths := sv.PublicPaths
	if paths == nil {
		paths = []string{}
	}
	// id: 입구가 /auth/verify?service=로 앱별 권한을 묻는다
	return map[string]any{"id": sv.ID, "host": sv.Host, "upstream": sv.Upstream, "auth": sv.Auth,
		"path_prefix": sv.PathPrefix, "strip_prefix": sv.StripPrefix, "kind": sv.Kind, "redirect_to": sv.RedirectTo,
		"upstream_tls": sv.UpstreamTLS, "host_header": sv.HostHeader, "timeout": sv.Timeout, "node_id": node,
		"public_paths": paths}
}

// hubRoute: Hub 자신 (로그인 화면). 쿠키를 그대로 전달하고 Douve 검사는 하지 않는다.
func (s *Server) hubRoute() map[string]any {
	return map[string]any{"host": hostOfURL(s.cfg.PublicURL), "upstream": hostPortOfURL(s.cfg.EffectiveInternalURL()),
		"auth": "hub", "public_paths": []string{}}
}

func (s *Server) buildRoutes(services []store.Service, nodes []store.Node) map[string]any {
	acme := ""
	if len(s.cfg.AllowedEmails) > 0 {
		acme = s.cfg.AllowedEmails[0]
	}
	routes := []any{s.hubRoute()}
	for _, sv := range services {
		if sv.External { // 내부 길 전용은 공개 입구에 없다 (그 도메인은 404)
			routes = append(routes, routeJSON(sv))
		}
	}
	// 터널 인증·연결 방식 선택용 노드 정보
	ns := []any{}
	for _, n := range nodes {
		ns = append(ns, map[string]any{"id": n.ID, "pubkey": b64.EncodeToString(n.Pubkey), "mode": n.ConnectMode})
	}
	return map[string]any{"type": "routes", "verify_url": s.cfg.EffectiveInternalURL() + "/auth/verify",
		"login_url": s.cfg.PublicURL + "/login", "acme_email": acme, "routes": routes, "nodes": ns}
}

func (s *Server) tunnelURL() string {
	if s.cfg.TunnelURL != "" {
		return s.cfg.TunnelURL
	}
	// https://host → wss://host/_douve/tunnel (입구가 모든 도메인에서 이 경로를 받는다)
	u := s.cfg.PublicURL
	if strings.HasPrefix(u, "https://") {
		u = "wss://" + u[8:]
	} else if strings.HasPrefix(u, "http://") {
		u = "ws://" + u[7:]
	}
	return u + "/_douve/tunnel"
}

func (s *Server) buildTunnelConfig(n store.Node, services []store.Service) proto.TunnelConfig {
	var allow []string
	var checks []proto.HealthCheck
	anySvc, loopback := false, false
	for _, sv := range services {
		if sv.NodeID == nil || *sv.NodeID != n.ID || sv.Kind != "proxy" || sv.Upstream == "" {
			continue
		}
		anySvc = true
		loopback = loopback || store.IsLoopbackUpstream(sv.Upstream)
		allow = append(allow, sv.Upstream)
		path := sv.PathPrefix
		if sv.StripPrefix {
			path = "/"
		}
		checks = append(checks, proto.HealthCheck{Upstream: sv.Upstream, TLS: sv.UpstreamTLS, Path: path})
	}
	// 입구 자신이거나 서비스가 없으면 터널을 열지 않는다.
	// 직통(direct)이어도 127.0.0.1 업스트림은 그 노드 안에서만 닿으니 터널이 필요하다.
	url := ""
	if !n.Edge && anySvc && (n.ConnectMode != "direct" || loopback) {
		url = s.tunnelURL()
	}
	return proto.TunnelConfig{Type: proto.Tunnel, Allow: allow, Checks: checks, URL: url}
}

// pushRoutes는 라우팅 표(입구)·터널 설정·공유기 포트(모든 노드)를 보낸다. nodeID 0이면 모든 노드.
func (s *Server) pushRoutesTo(nodeID int64) {
	services, err := store.ListServices(s.db)
	if err != nil {
		s.log.Error("라우팅 표 만들기 실패", "err", err)
		return
	}
	nodes, err := store.ListNodes(s.db)
	if err != nil {
		return
	}
	var gw *store.Node
	for i := range nodes {
		if nodes[i].Edge && (gw == nil || nodes[i].ID < gw.ID) {
			gw = &nodes[i]
		}
	}
	for _, n := range nodes {
		if nodeID != 0 && n.ID != nodeID {
			continue
		}
		if n.Edge {
			r := s.buildRoutes(services, nodes)
			r["self_node"] = n.ID
			// 내부 길(기기 WireGuard)은 입구 하나(가장 먼저 만든 입구)가 맡는다
			if gw != nil && gw.ID == n.ID {
				if d := s.buildDevnet(services); d != nil {
					r["devnet"] = d
				}
			}
			s.sendAgent(n.ID, r)
		}
		s.sendAgent(n.ID, s.buildTunnelConfig(n, services)) // 모든 노드: 터널 주소·허용 목록·상태 확인 대상
		s.sendAgent(n.ID, s.portmapFor(n))                  // 공유기 포트 (켜는 기능·입구·노드에서 켰을 때만 80/443)
	}
}

func (s *Server) pushRoutes() { s.pushRoutesTo(0) }

// routesFingerprint는 웹 밖(CLI 등)에서 바뀐 것을 알아채기 위한 라우팅 표 요약이다.
func (s *Server) routesFingerprint() string {
	services, _ := store.ListServices(s.db)
	nodes, _ := store.ListNodes(s.db)
	r := s.buildRoutes(services, nodes)
	if d := s.buildDevnet(services); d != nil {
		r["devnet"] = d
	}
	b, _ := json.Marshal(r)
	return string(b)
}

// ---------- API ----------

func (s *Server) serviceJSON(sv store.Service, names map[int64]string) map[string]any {
	name := ""
	if sv.NodeID != nil {
		name = names[*sv.NodeID]
	}
	paths := sv.PublicPaths
	if paths == nil {
		paths = []string{}
	}
	return map[string]any{"id": sv.ID, "name": sv.Name, "host": sv.Host, "node_id": sv.NodeID, "node_name": name,
		"upstream": sv.Upstream, "auth": sv.Auth, "public_paths": paths, "group": sv.Group,
		"description": sv.Description, "icon": sv.Icon, "on_home": sv.OnHome, "position": sv.Position,
		"path_prefix": sv.PathPrefix, "strip_prefix": sv.StripPrefix, "kind": sv.Kind, "redirect_to": sv.RedirectTo,
		"upstream_tls": sv.UpstreamTLS, "host_header": sv.HostHeader, "timeout": sv.Timeout, "origin": sv.Origin,
		"internal": sv.Internal, "external": sv.External, "diag": s.diag.get(sv.ID),
		"icon_url": "/api/icons/service/" + itoa(sv.ID) + "?v=" + sv.Icon, "health": s.health.json(sv.ID)}
}

// inventoryOf는 Agent가 보낸 최신 인벤토리, 없으면 DB에 남은 것이다.
func (s *Server) inventoryOf(n store.Node) map[string]any {
	raw := s.live.Inventory(n.ID)
	if raw == nil {
		raw = json.RawMessage(n.Inventory)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func (o obj) has(k string) bool { _, ok := o[k]; return ok }

func (o obj) strOr(k, def string) string {
	if v, ok := o[k].(string); ok {
		return v
	}
	return def
}

func (o obj) boolOr(k string, def bool) bool {
	switch v := o[k].(type) {
	case bool:
		return v
	case float64:
		return v != 0
	}
	return def
}

func (o obj) intOr(k string, def int) int {
	switch v := o[k].(type) {
	case float64:
		if v > 1<<31 || v < -(1<<31) {
			return def
		}
		return int(v)
	case bool:
		if v {
			return 1
		}
		return 0
	}
	return def
}

func (s *Server) serviceRoutes() {
	s.onAgent(proto.ServiceHealth, s.ingestServiceHealth)
	s.alertSources = append(s.alertSources, s.serviceAlerts)

	s.route("GET /api/services", Operator, 0, func(w http.ResponseWriter, r *req) {
		nodes, _ := store.ListNodes(s.db)
		names := map[int64]string{}
		edges := []any{}
		for _, n := range nodes {
			names[n.ID] = n.Name
			if n.Edge {
				edges = append(edges, map[string]any{"id": n.ID, "name": n.Name, "connected": s.connected(n.ID)})
			}
		}
		list, _ := store.ListServices(s.db)
		arr := []any{}
		for _, sv := range list {
			if r.Access.Service(sv.ID, sv.NodeID) {
				arr = append(arr, s.serviceJSON(sv, names))
			}
		}
		writeJSON(w, 200, map[string]any{"services": arr, "edges": edges, "base_domain": s.cfg.CookieDomain,
			"hub_host": hostOfURL(s.cfg.PublicURL), "devnet": store.LoadDevnet(s.db).Enabled})
	})

	// 노드에서 발견한 공개 가능 포트 (열린 포트 + 컨테이너 이름)
	skip := map[int]bool{22: true, 25: true, 53: true, 111: true, 323: true, 631: true, 51820: true}
	s.route("GET /api/services/suggest", Operator, 0, func(w http.ResponseWriter, r *req) {
		id, _ := strconv.ParseInt(r.URL.Query().Get("node_id"), 10, 64)
		var n store.Node
		var err error = store.ErrNotFound
		if r.Access.Node(id) {
			n, err = store.FindNode(s.db, id)
		}
		if err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		inv := s.inventoryOf(n)
		used := map[string]bool{}
		list, _ := store.ListServices(s.db)
		for _, sv := range list {
			used[sv.Upstream] = true
		}
		containerByPort := map[int]string{}
		for _, c := range cluster.A(inv["containers"]) {
			for _, p := range cluster.A(cluster.M(c)["ports"]) {
				containerByPort[cluster.I(p)] = cluster.S(cluster.M(c)["name"])
			}
		}
		hubHostPort := hostPortOfURL(s.cfg.EffectiveInternalURL())
		arr := []any{}
		seen := map[int]bool{}
		for _, pv := range cluster.A(inv["ports"]) {
			p := cluster.M(pv)
			port, addr := cluster.I(p["port"]), cluster.S(p["address"])
			// 다른 노드(입구)에서 닿을 수 있는 주소만: 0.0.0.0 / :: / 메시 주소
			reachable := addr == "0.0.0.0" || addr == "::" || n.MeshAddress != "" && addr == n.MeshAddress
			if !reachable || skip[port] || seen[port] || port <= 0 {
				continue
			}
			seen[port] = true
			upstream := n.MeshAddress + ":" + strconv.Itoa(port)
			if upstream == hubHostPort {
				continue
			}
			label, ok := containerByPort[port]
			if !ok {
				label = cluster.S(p["process"])
			}
			arr = append(arr, map[string]any{"port": port, "upstream": upstream, "label": label, "registered": used[upstream]})
		}
		writeJSON(w, 200, map[string]any{"node_id": n.ID, "mesh_address": n.MeshAddress, "candidates": arr})
	})

	// 실행 중인 앱 (모든 노드): 컨테이너·열린 포트 + 공개 여부
	s.route("GET /api/apps", Operator, 0, func(w http.ResponseWriter, r *req) {
		services, _ := store.ListServices(s.db)
		nodes, _ := store.ListNodes(s.db)
		hubHostPort := hostPortOfURL(s.cfg.EffectiveInternalURL())
		apps := []any{}
		hasEdge := false
		for _, n := range nodes {
			hasEdge = hasEdge || n.Edge
			if !r.Access.Node(n.ID) {
				continue
			}
			for _, a := range cluster.DiscoverApps(n, s.inventoryOf(n), services) {
				if a["upstream"] == hubHostPort {
					continue // Hub 자신
				}
				apps = append(apps, a)
			}
		}
		writeJSON(w, 200, map[string]any{"apps": apps, "base_domain": s.cfg.CookieDomain, "has_edge": hasEdge})
	})

	// 서비스 생성·수정 공통 처리. 공개 범위를 바꾸는 작업이라 패스키 재확인이 필요하다.
	upsert := func(create bool) handler {
		return func(w http.ResponseWriter, r *req) {
			b := body(r)
			if b == nil {
				writeError(w, 400, "JSON 본문이 필요합니다")
				return
			}
			sv := store.NewService()
			if !create {
				cur, err := store.FindService(s.db, b.int("id"))
				if err == nil && !r.Access.Admin() && !(cur.NodeID != nil && r.Access.Node(*cur.NodeID)) {
					err = store.ErrNotFound // 운영자: 허락된 서버의 서비스만
				}
				if err != nil {
					writeError(w, 404, "서비스를 찾을 수 없습니다")
					return
				}
				sv = cur
			}
			sv.Name, sv.Host, sv.Auth = b.strOr("name", sv.Name), b.strOr("host", sv.Host), b.strOr("auth", sv.Auth)
			sv.Group, sv.Description, sv.Icon = b.strOr("group", sv.Group), b.strOr("description", sv.Description), b.strOr("icon", sv.Icon)
			sv.OnHome, sv.Position = b.boolOr("on_home", sv.OnHome), b.intOr("position", sv.Position)
			sv.PathPrefix, sv.StripPrefix = b.strOr("path_prefix", sv.PathPrefix), b.boolOr("strip_prefix", sv.StripPrefix)
			sv.Kind, sv.RedirectTo = b.strOr("kind", sv.Kind), b.strOr("redirect_to", sv.RedirectTo)
			sv.UpstreamTLS, sv.HostHeader = b.intOr("upstream_tls", sv.UpstreamTLS), b.strOr("host_header", sv.HostHeader)
			sv.Timeout = b.intOr("timeout", sv.Timeout)
			sv.Internal, sv.External = b.boolOr("internal", sv.Internal), b.boolOr("external", sv.External)
			if b.has("public_paths") {
				sv.PublicPaths = nil
				for _, p := range cluster.A(b["public_paths"]) {
					if ps := cluster.S(p); ps != "" {
						sv.PublicPaths = append(sv.PublicPaths, ps)
					}
				}
			}
			if b.has("node_id") {
				sv.NodeID = nil
				if nid := b.int("node_id"); nid > 0 {
					sv.NodeID = &nid
				}
			}
			upstream := b.str("upstream")
			if upstream == "" && b.has("port") && sv.NodeID != nil {
				n, err := store.FindNode(s.db, *sv.NodeID)
				if err != nil || n.MeshAddress == "" {
					writeError(w, 400, "노드의 메시 주소를 아직 모릅니다. 업스트림 주소를 직접 입력하세요")
					return
				}
				upstream = n.MeshAddress + ":" + strconv.Itoa(b.intOr("port", 0))
			}
			if upstream != "" {
				sv.Upstream = upstream
			}
			if sv.NodeID != nil {
				if _, err := store.FindNode(s.db, *sv.NodeID); err != nil {
					writeError(w, 400, "노드를 찾을 수 없습니다")
					return
				}
			}
			if !r.Access.Admin() {
				// 운영자는 허락된 서버 자신의 포트만 연결할 수 있다 (다른 서버·Hub·외부 주소를
				// 업스트림으로 지정해 공개하는 것을 막는다)
				var n store.Node
				var err error = store.ErrNotFound
				if sv.NodeID != nil && r.Access.Node(*sv.NodeID) {
					n, err = store.FindNode(s.db, *sv.NodeID)
				}
				switch {
				case err != nil:
					writeError(w, 403, "허락된 서버의 서비스만 관리할 수 있습니다")
					return
				case sv.Kind != "proxy":
					writeError(w, 403, "운영자는 프록시 서비스만 만들 수 있습니다")
					return
				case !upstreamOnNode(sv.Upstream, n):
					writeError(w, 403, "운영자는 이 서버의 포트만 연결할 수 있습니다 (메시 주소:포트)")
					return
				}
			}
			if why := store.ValidateService(&sv, hostOfURL(s.cfg.PublicURL)); why != "" {
				writeError(w, 400, why)
				return
			}
			var err error
			if create {
				sv, err = s.db.CreateService(sv, r.Now)
			} else {
				err = s.db.UpdateService(sv, r.Now)
			}
			if ue := (store.UserError("")); errors.As(err, &ue) {
				writeError(w, 409, ue.Error())
				return
			} else if errors.Is(err, store.ErrNotFound) {
				writeError(w, 409, "서비스를 찾을 수 없습니다")
				return
			} else if err != nil {
				writeError(w, 500, "서버 오류")
				return
			}
			ev := "service_updated"
			if create {
				ev = "service_created"
			}
			detail := sv.Name + " " + sv.Host + " → " + sv.Upstream + " (" + sv.Auth
			if sv.Internal {
				detail += ", 내부"
			}
			if sv.External {
				detail += ", 외부"
			}
			s.audit(uid(r.Session.UserID), ev, s.clientIP(r.Request), detail+")", r.Now)
			s.diag.forget(sv.ID) // 바뀐 설정에는 지난 점검이 맞지 않는다
			s.pushRoutes()
			writeJSON(w, 200, map[string]any{"ok": true, "id": sv.ID})
		}
	}
	s.route("POST /api/services/create", Operator, sameOriginCheck|reauthCheck, upsert(true))
	s.route("POST /api/services/update", Operator, sameOriginCheck|reauthCheck, upsert(false))

	s.route("POST /api/services/delete", Operator, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		sv, err := store.FindService(s.db, body(r).int("id"))
		// 지우는 것은 관리자나 그 서버의 운영자만 (따로 허락된 앱 사용자는 못 지움)
		if err == nil && !r.Access.Admin() && !(sv.NodeID != nil && r.Access.Node(*sv.NodeID)) {
			err = store.ErrNotFound
		}
		if err == nil {
			if done, _ := store.DeleteService(s.db, sv.ID); !done {
				err = store.ErrNotFound
			}
		}
		if err != nil {
			writeError(w, 404, "서비스를 찾을 수 없습니다")
			return
		}
		s.health.forget(sv.ID)
		s.diag.forget(sv.ID)
		s.audit(uid(r.Session.UserID), "service_deleted", s.clientIP(r.Request), sv.Name+" "+sv.Host, r.Now)
		s.pushRoutes()
		ok(w)
	})

	// 서버 연결 방식 (auto | direct | tunnel)
	s.route("POST /api/nodes/connect", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		id, mode := b.int("id"), b.str("mode")
		n, err := store.FindNode(s.db, id)
		if done, _ := store.SetNodeConnectMode(s.db, id, mode); err != nil || !done {
			writeError(w, 400, "노드 또는 연결 방식이 올바르지 않습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "node_connect_mode", s.clientIP(r.Request), n.Name+" "+mode, r.Now)
		s.pushRoutes()
		ok(w)
	})

	// 입구(edge) 역할 지정/해제
	s.route("POST /api/nodes/edge", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		id, edge := b.int("id"), b.boolOr("edge", false)
		n, err := store.FindNode(s.db, id)
		if done, _ := store.SetNodeEdge(s.db, id, edge); err != nil || !done {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		s.refreshEdgeAddresses()
		ev := "edge_disabled"
		if edge {
			ev = "edge_enabled"
		}
		s.audit(uid(r.Session.UserID), ev, s.clientIP(r.Request), n.Name, r.Now)
		if edge {
			s.pushRoutesTo(id)
		} else {
			s.sendAgent(id, map[string]any{"type": "routes", "disabled": true, "routes": []any{}})
		}
		ok(w)
	})
}
