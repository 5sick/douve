package server

import (
	"errors"
	"net/http"
	"slices"
	"sync"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// 내부 길(기기 WireGuard) API: 내 기기 등록·삭제, 설정(관리자), 입구로 보낼 설정 만들기.

type devnetState struct {
	mu      sync.Mutex
	running bool
	peers   map[string]map[string]any // 공개키 → 입구가 보고한 상태 (last_handshake, rx, tx)
}

// devnetGateway는 내부 길을 맡는 입구다 (가장 먼저 만든 입구).
func (s *Server) devnetGateway() (store.Node, bool) {
	nodes, _ := store.ListNodes(s.db)
	var best store.Node
	found := false
	for _, n := range nodes {
		if n.Edge && (!found || n.ID < best.ID) {
			best, found = n, true
		}
	}
	return best, found
}

func (s *Server) buildDevnet(services []store.Service) map[string]any {
	st := store.LoadDevnet(s.db)
	if !st.Enabled {
		return nil
	}
	// Hub 자신도 내부 길로 (연결된 기기에서 Douve 화면이 입구 내부 주소로 열린다. 로그인은 그대로)
	routes := []any{s.hubRoute()}
	var internal []store.Service
	for _, sv := range services {
		if sv.Internal {
			internal = append(internal, sv)
			routes = append(routes, routeJSON(sv))
		}
	}
	peers := []any{}
	byUser := map[int64]map[string]any{} // 사용자별 권한 (기기마다 다시 계산하지 않게)
	devices, _ := store.ListDevices(s.db)
	for _, d := range devices {
		p, ok := byUser[d.UserID]
		if !ok {
			u, err := store.FindUserByID(s.db, d.UserID)
			if err != nil {
				continue
			}
			acc, _ := store.LoadAccess(s.db, u.ID)
			p = map[string]any{"user": u.Email}
			if acc.Admin() || slices.Contains(s.cfg.AllowedEmails, u.Email) {
				p["all"] = true
			} else {
				ids := []int64{}
				for _, sv := range internal {
					if acc.Service(sv.ID, sv.NodeID) {
						ids = append(ids, sv.ID)
					}
				}
				p["services"] = ids
			}
			byUser[d.UserID] = p
		}
		peer := map[string]any{}
		for k, v := range p {
			peer[k] = v
		}
		peer["pubkey"], peer["ip"] = d.Pubkey, d.IP
		peers = append(peers, peer)
	}
	return map[string]any{"listen_port": st.Port, "address": store.DevnetAddress, "routes": routes, "peers": peers}
}

// 입구가 보고하는 내부 길 상태: {pubkey(입구 WireGuard 공개키), running, peers:[{pubkey, last_handshake, rx, tx}]}
func (s *Server) ingestDevnetStatus(nodeID int64, msg obj, _ []byte) any {
	gw, ok := s.devnetGateway()
	if !ok || gw.ID != nodeID {
		return nil
	}
	key := msg.str("pubkey")
	st := store.LoadDevnet(s.db)
	if store.ValidWgKey(key) && (key != st.GatewayKey || st.GatewayNode != nodeID) {
		if st.GatewayKey != "" && key != st.GatewayKey {
			s.log.Warn("내부 길 입구 키가 바뀜 — 이미 등록한 기기는 다시 등록해야 합니다")
		}
		st.GatewayKey, st.GatewayNode = key, nodeID
		_ = store.SaveDevnet(s.db, st, s.now())
	}
	s.devnet.mu.Lock()
	defer s.devnet.mu.Unlock()
	s.devnet.running = msg.boolOr("running", false)
	s.devnet.peers = map[string]map[string]any{}
	for _, p := range cluster.A(msg["peers"]) {
		if m := cluster.M(p); m != nil {
			s.devnet.peers[cluster.S(m["pubkey"])] = m
		}
	}
	return nil
}

func orZero(v any) any {
	if v == nil {
		return 0
	}
	return v
}

func (s *Server) deviceJSON(d store.Device, email string) map[string]any {
	v := map[string]any{"id": d.ID, "name": d.Name, "ip": d.IP, "user": email, "created_at": d.CreatedAt}
	s.devnet.mu.Lock()
	defer s.devnet.mu.Unlock()
	if p, ok := s.devnet.peers[d.Pubkey]; ok {
		v["last_handshake"], v["rx"], v["tx"] = orZero(p["last_handshake"]), orZero(p["rx"]), orZero(p["tx"])
	}
	return v
}

func (s *Server) devnetStatus() map[string]any {
	st := store.LoadDevnet(s.db)
	gw, has := s.devnetGateway()
	var gwName any
	if has {
		gwName = gw.Name
	}
	s.devnet.mu.Lock()
	running := s.devnet.running
	s.devnet.mu.Unlock()
	return map[string]any{"enabled": st.Enabled, "port": st.Port, "endpoint": st.Endpoint,
		"endpoint_default": hostOfURL(s.cfg.PublicURL), "gateway": gwName, "gateway_connected": has && s.connected(gw.ID),
		"ready": st.Enabled && has && st.GatewayKey != "" && st.GatewayNode == gw.ID, "running": running,
		"address": store.DevnetAddress}
}

func (s *Server) devnetRoutes() {
	s.onAgent(proto.DevnetStatus, s.ingestDevnetStatus)

	s.route("GET /api/devices", Login, 0, func(w http.ResponseWriter, r *req) {
		admin := r.Access.Admin()
		var list []store.Device
		if admin {
			list, _ = store.ListDevices(s.db)
		} else {
			list, _ = store.ListDevicesOf(s.db, r.Session.UserID)
		}
		emails := map[int64]string{}
		arr := []any{}
		for _, d := range list {
			if _, ok := emails[d.UserID]; !ok {
				u, _ := store.FindUserByID(s.db, d.UserID)
				emails[d.UserID] = u.Email
			}
			v := s.deviceJSON(d, emails[d.UserID])
			v["mine"] = d.UserID == r.Session.UserID
			arr = append(arr, v)
		}
		writeJSON(w, 200, map[string]any{"devices": arr, "devnet": s.devnetStatus(), "admin": admin})
	})

	// 기기 추가: 키를 여기서 만들고 설정(개인키 포함)은 이 응답에서 한 번만 보여 준다. DB에는 공개키만.
	s.route("POST /api/devices/create", Login, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		st := store.LoadDevnet(s.db)
		gw, has := s.devnetGateway()
		if !st.Enabled || !has || st.GatewayKey == "" || st.GatewayNode != gw.ID {
			writeError(w, 409, "내부 길이 아직 준비되지 않았습니다 (설정 → 내부 길)")
			return
		}
		keys := store.GenerateWgKeyPair()
		d, err := s.db.CreateDevice(r.Session.UserID, b.str("name"), keys.PublicKey, r.Now)
		var ue store.UserError
		if errors.As(err, &ue) {
			writeError(w, 400, ue.Error())
			return
		} else if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "device_added", s.clientIP(r.Request), d.Name+" "+d.IP, r.Now)
		s.pushRoutesTo(gw.ID)
		writeJSON(w, 200, map[string]any{"device": s.deviceJSON(d, r.Session.Email),
			"config": store.DeviceConfig(st, hostOfURL(s.cfg.PublicURL), keys.PrivateKey, d.IP)})
	})

	s.route("POST /api/devices/delete", Login, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		d, err := store.FindDevice(s.db, body(r).int("id"))
		if err == nil && d.UserID != r.Session.UserID && !r.Access.Admin() {
			err = store.ErrNotFound
		}
		if err != nil {
			writeError(w, 404, "기기를 찾을 수 없습니다")
			return
		}
		_, _ = store.DeleteDevice(s.db, d.ID)
		s.audit(uid(r.Session.UserID), "device_removed", s.clientIP(r.Request), d.Name+" "+d.IP, r.Now)
		s.pushRoutes()
		ok(w)
	})

	// 설정 (관리자): 켜기, UDP 포트, 기기가 접속할 주소
	s.route("GET /api/devnet", Admin, 0, func(w http.ResponseWriter, r *req) {
		v := s.devnetStatus()
		list, _ := store.ListDevices(s.db)
		v["devices"] = len(list)
		writeJSON(w, 200, v)
	})

	s.route("POST /api/devnet/update", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		st := store.LoadDevnet(s.db)
		st.Enabled, st.Port, st.Endpoint = b.boolOr("enabled", st.Enabled), b.intOr("port", st.Port), b.strOr("endpoint", st.Endpoint)
		if why := store.ValidateDevnet(st); why != "" {
			writeError(w, 400, why)
			return
		}
		if err := store.SaveDevnet(s.db, st, r.Now); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		detail := "끔"
		if st.Enabled {
			detail = "켬"
		}
		detail += " udp " + itoa(int64(st.Port))
		if st.Endpoint != "" {
			detail += " " + st.Endpoint
		}
		s.audit(uid(r.Session.UserID), "devnet_updated", s.clientIP(r.Request), detail, r.Now)
		s.pushRoutes()
		writeJSON(w, 200, s.devnetStatus())
	})
}
