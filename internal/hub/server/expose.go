package server

import (
	"errors"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/i18n"
	"github.com/5sick/douve/internal/hub/store"
)

// 노드에서 바로 공개: `douve-agent expose <포트>` (tailscale serve와 비슷).
// 자기 노드의 포트만, 기본 도메인 아래 주소만, 다른 노드가 만든 서비스는 건드릴 수 없다. 감사 로그·알림.

func fail(why string) map[string]any { return map[string]any{"ok": false, "error": why} }

func (s *Server) exposeRoutes() {
	s.onAgent("expose_req", func(nodeID int64, msg obj, _ []byte) any {
		res := s.handleExpose(nodeID, msg)
		// CLI 언어로 (douve-agent expose를 실행한 터미널의 LANG)
		lang := msg.str("lang")
		for _, k := range []string{"error", "warning"} {
			if v, ok := res[k].(string); ok {
				res[k] = i18n.Translate(v, lang)
			}
		}
		res["type"], res["rid"] = "expose_res", store.Clip(msg.str("rid"), 40)
		return res
	})
}

// exposeOps는 다른 단계가 덧붙이는 요청 처리기다 (예: "vault" — sudo douve-agent deploy).
func (s *Server) handleExpose(nodeID int64, req obj) map[string]any {
	t := s.now()
	node, err := store.FindNode(s.db, nodeID)
	if err != nil {
		return fail("노드를 찾을 수 없습니다")
	}
	op := req.str("op")
	if h := s.exposeOps[op]; h != nil {
		return h(node, req)
	}
	if v, _ := store.GetSetting(s.db, "agent.expose"); v == "off" {
		return fail("Douve 설정에서 '서버에서 바로 공개'가 꺼져 있습니다")
	}
	services, _ := store.ListServices(s.db)
	mine := func(sv store.Service) bool { return sv.NodeID != nil && *sv.NodeID == nodeID && sv.Origin == "node" }

	switch op {
	case "list":
		list := []any{}
		for _, sv := range services {
			if !mine(sv) {
				continue
			}
			url := "https://" + sv.Host
			if sv.PathPrefix != "/" {
				url += sv.PathPrefix
			}
			up := sv.Upstream
			if sv.Kind == "redirect" {
				up = sv.RedirectTo
			}
			list = append(list, map[string]any{"name": sv.Name, "url": url, "upstream": up, "auth": sv.Auth})
		}
		return map[string]any{"ok": true, "services": list}
	case "unexpose":
		name := store.SanitizeNodeName(req.str("name"))
		for _, sv := range services {
			if sv.Name != name {
				continue
			}
			if !mine(sv) {
				return fail("이 서버가 공개한 서비스가 아닙니다 (웹에서 만든 서비스는 웹에서 관리)")
			}
			_, _ = store.DeleteService(s.db, sv.ID)
			s.audit(nil, "service_unexposed", node.Name, sv.Name+" "+sv.Host, t)
			s.notify("🔗 [" + node.Name + "] 서비스 공개 해제: " + sv.Name + " (" + sv.Host + ")")
			s.pushRoutes()
			return map[string]any{"ok": true}
		}
		return fail("그런 이름의 서비스가 없습니다: " + name)
	case "expose":
	default:
		return fail("알 수 없는 요청")
	}

	port := req.intOr("port", 0)
	if port < 1 || port > 65535 {
		return fail("포트가 올바르지 않습니다")
	}
	ps := strconv.Itoa(port)
	// 인벤토리로 포트 상태·이름 추정
	var guess, warning string
	listening, loopbackOnly := false, true
	raw := s.live.Inventory(nodeID)
	if raw != nil {
		inv := s.inventoryOf(node)
		for _, c := range cluster.A(inv["containers"]) {
			for _, p := range cluster.A(cluster.M(c)["ports"]) {
				if cluster.I(p) == port {
					guess = cluster.S(cluster.M(c)["name"])
				}
			}
		}
		for _, pv := range cluster.A(inv["ports"]) {
			p := cluster.M(pv)
			if cluster.I(p["port"]) != port {
				continue
			}
			listening = true
			if a := cluster.S(p["address"]); !strings.HasPrefix(a, "127.") && a != "::1" {
				loopbackOnly = false
			}
			if guess == "" {
				guess = cluster.S(p["process"])
			}
		}
	}
	upstreamHost := node.MeshAddress
	if listening && loopbackOnly {
		if !node.Edge {
			mesh := node.MeshAddress
			if mesh == "" {
				mesh = "메시 주소"
			}
			return fail("포트 " + ps + "이(가) 127.0.0.1에서만 열려 있어 입구 서버에서 닿을 수 없습니다. 0.0.0.0 또는 " +
				mesh + "에서 열어 주세요")
		}
		upstreamHost = "127.0.0.1" // 입구가 같은 서버
	}
	if upstreamHost == "" {
		return fail("이 서버의 메시 주소를 아직 모릅니다 (잠시 후 다시 시도)")
	}
	if !listening && raw != nil {
		warning = "아직 포트 " + ps + "이(가) 열려 있지 않습니다. 앱을 실행하면 바로 연결됩니다"
	}

	sv := store.NewService()
	sv.Name = req.str("name")
	if sv.Name == "" {
		sv.Name = guess
	}
	if sv.Name = store.SanitizeNodeName(sv.Name); sv.Name == "" {
		sv.Name = "port-" + ps
	}
	sv.Host = req.str("host")
	if sv.Host == "" {
		sv.Host = sv.Name + "." + s.cfg.CookieDomain
	}
	sv.PathPrefix = req.str("path")
	if req.str("auth") == "public" {
		sv.Auth = "public"
	}
	sv.NodeID, sv.Upstream, sv.Group, sv.Origin = &nodeID, upstreamHost+":"+ps, "노드에서 공개", "node"
	// 노드가 만드는 서비스는 기본 도메인 아래로만
	if h := strings.ToLower(sv.Host); h != s.cfg.CookieDomain && !strings.HasSuffix(h, "."+s.cfg.CookieDomain) {
		return fail("노드에서는 " + s.cfg.CookieDomain + " 아래 도메인만 공개할 수 있습니다 (다른 도메인은 Douve 웹에서)")
	}
	// 같은 이름이 있으면: 이 노드가 만든 것이면 갱신, 아니면 거부
	var existing *store.Service
	for i := range services {
		if services[i].Name == sv.Name {
			existing = &services[i]
		}
	}
	if existing != nil && !mine(*existing) {
		return fail("같은 이름의 서비스가 이미 있습니다 (다른 서버 또는 웹에서 만든 것): " + existing.Name)
	}
	if existing != nil {
		sv.ID, sv.Description, sv.Icon, sv.Group, sv.OnHome = existing.ID, existing.Description, existing.Icon,
			existing.Group, existing.OnHome
	}
	if why := store.ValidateService(&sv, hostOfURL(s.cfg.PublicURL)); why != "" {
		return fail(why)
	}
	if existing != nil {
		err = s.db.UpdateService(sv, t)
	} else {
		_, err = s.db.CreateService(sv, t)
	}
	if ue := store.UserError(""); errors.As(err, &ue) {
		return fail(ue.Error())
	} else if err != nil {
		return fail("서버 오류")
	}
	url := "https://" + sv.Host
	if sv.PathPrefix != "/" {
		url += sv.PathPrefix
	}
	s.audit(nil, "service_exposed", node.Name, sv.Name+" "+url+" → "+sv.Upstream+" ("+sv.Auth+")", t)
	who := " (Douve 로그인)"
	if sv.Auth == "public" {
		who = " (누구나)"
	}
	s.notify("🔗 [" + node.Name + "] 서비스 공개: " + sv.Name + " → " + url + who)
	s.pushRoutes()
	res := map[string]any{"ok": true, "url": url}
	if warning != "" {
		res["warning"] = warning
	}
	return res
}
