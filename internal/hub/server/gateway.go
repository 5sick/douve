package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
)

// Agent WebSocket 게이트웨이 (/api/agent/connect). 프로토콜은 C++ Hub와 같다.
//  1. 접속 즉시 Hub가 {"type":"challenge","nonce"} 전송
//  2. Agent가 {"type":"auth","node_id","sig","version"} 응답.
//     sig = Ed25519(AgentAuthMessage(nonce, node_id)). 10초 안에 인증하지 못하면 끊는다.
//  3. 이후 metrics(10초)·inventory(60초)와 기능별 메시지 수신.

const maxAgentMessage = 4 << 20

// AgentAuthMessage는 Agent가 서명하는 인증 문구다.
func AgentAuthMessage(nonce string, nodeID int64) string {
	return "douve-agent-auth:v1:" + nonce + ":" + itoa(nodeID)
}

// agentHandler는 인증된 Agent가 보낸 메시지 하나를 처리한다. 돌려준 값이 있으면 그 Agent에 보낸다.
type agentHandler func(nodeID int64, msg obj, raw []byte) any

type agentConn struct {
	c      *websocket.Conn
	nodeID int64
	ip     string
	ctx    context.Context

	offerMu sync.Mutex
	offered string // 이 접속에 이미 지시한 판 (접속 때와 판이 안정됐을 때 겹쳐도 한 번만)

	welcomed atomic.Bool // welcome을 보냈다. Agent는 welcome 앞의 메시지를 오류로 보고 끊으므로 그 전에는 지시하지 않는다
}

func (a *agentConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	return a.c.Write(ctx, websocket.MessageText, b)
}

// close는 다른 고루틴에서 끊을 때다 (읽기 루프가 상대의 close 응답을 받고 끝난다).
func (a *agentConn) close(code websocket.StatusCode, why string) {
	go a.c.Close(code, why)
}

// reject는 오류 메시지를 보내고 정책 위반으로 끊는다 (Agent는 이것을 "거부"로 보고 재시도를 늦춘다).
// 읽기 루프 고루틴에서만 부른다.
func (a *agentConn) reject(why string) {
	_ = a.send(map[string]string{"type": "error", "error": why})
	_ = a.c.Close(websocket.StatusPolicyViolation, why)
}

type gateway struct {
	mu       sync.Mutex
	conns    map[int64]*agentConn
	handlers map[string]agentHandler // 정확한 type
	prefixes map[string]agentHandler // "term_" 같은 접두사
	typed    map[string]typedHandler // 접두사, internal/proto struct로 바로 읽는 갈래 (터미널 출력·파일 조각처럼 크고 잦은 것)
	exact    map[string]exactHandler // 정확한 type, internal/proto struct로 읽는 메시지 (onAgentMsg)
}

// exactHandler는 raw를 proto struct로 읽어 처리한다. 읽은 type이 kind가 아니면 처리하지 않고 handled false.
type exactHandler func(nodeID int64, raw []byte) (reply any, handled bool)

// onAgentMsg는 type이 kind인 Agent 메시지를 proto struct(T)로 읽어 h에 넘긴다. 돌려준 값이 있으면 그 Agent에 보낸다.
// 필드 하나의 형식이 틀린 메시지(예: 숫자 자리에 문자열)는 그 필드만 0으로 두고 처리한다 — 예전 map 읽기와 같다.
func onAgentMsg[T any, P interface {
	*T
	proto.Msg
}](s *Server, kind string, h func(nodeID int64, m P) any) {
	s.gw.exact[kind] = func(nodeID int64, raw []byte) (any, bool) {
		var m T
		if err := json.Unmarshal(raw, &m); err != nil {
			var te *json.UnmarshalTypeError
			if !errors.As(err, &te) {
				return nil, false
			}
		}
		if P(&m).MsgType() != kind {
			return nil, false
		}
		return h(nodeID, &m), true
	}
}

// typedHandler는 raw를 proto struct로 한 번만 읽는다. 읽은 type이 자기 갈래가 아니면 아무것도 하지 않고 false
// (그러면 예전처럼 map으로 읽어 다른 처리기로 보낸다).
type typedHandler func(nodeID int64, raw []byte) bool

// peekType은 raw에서 "type":"..."을 찾아 값을 돌려준다. 안쪽 객체의 type일 수도 있으므로 힌트로만 쓴다
// (처리기가 struct로 읽은 진짜 type을 다시 확인한다).
func peekType(raw []byte) string {
	i := bytes.Index(raw, []byte(`"type":"`))
	if i < 0 {
		return ""
	}
	rest := raw[i+8:]
	j := bytes.IndexByte(rest, '"')
	if j < 0 || j > 64 {
		return ""
	}
	return string(rest[:j])
}

func newGateway() *gateway {
	return &gateway{conns: map[int64]*agentConn{}, handlers: map[string]agentHandler{}, prefixes: map[string]agentHandler{},
		typed: map[string]typedHandler{}, exact: map[string]exactHandler{}}
}

// onAgentTyped는 접두사 갈래를 proto struct로 읽는 처리기를 등록한다 (map으로 한 번 더 읽지 않는다).
func (s *Server) onAgentTyped(prefix string, h typedHandler) { s.gw.typed[prefix] = h }

// onAgent는 Agent 메시지 처리기를 등록한다. kind가 "_"로 끝나면 접두사.
func (s *Server) onAgent(kind string, h agentHandler) {
	if strings.HasSuffix(kind, "_") {
		s.gw.prefixes[kind] = h
	} else {
		s.gw.handlers[kind] = h
	}
}

// connected는 Agent가 지금 접속해 있는지다.
func (s *Server) connected(nodeID int64) bool { return s.live.Connected(nodeID) }

// sendAgent는 인증된 Agent에 보낸다. 접속 중이 아니면 false.
func (s *Server) sendAgent(nodeID int64, v any) bool {
	s.gw.mu.Lock()
	a := s.gw.conns[nodeID]
	s.gw.mu.Unlock()
	if a == nil {
		return false
	}
	if err := a.send(v); err != nil {
		s.log.Warn("Agent 전송 실패", "node", nodeID, "err", err)
	}
	return true
}

func (s *Server) broadcastAgents(v any) {
	s.gw.mu.Lock()
	all := make([]*agentConn, 0, len(s.gw.conns))
	for _, a := range s.gw.conns {
		all = append(all, a)
	}
	s.gw.mu.Unlock()
	for _, a := range all {
		_ = a.send(v)
	}
}

// disconnectAgent는 노드 삭제 시 접속을 끊는다.
func (s *Server) disconnectAgent(nodeID int64) {
	s.gw.mu.Lock()
	a := s.gw.conns[nodeID]
	delete(s.gw.conns, nodeID)
	s.gw.mu.Unlock()
	if a != nil {
		a.close(websocket.StatusNormalClosure, "노드 삭제됨")
	}
}

func (s *Server) agentConnect(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept가 응답을 썼다
	}
	c.SetReadLimit(maxAgentMessage + 1)
	ctx, cancel := context.WithCancel(context.Background())
	a := &agentConn{c: c, ip: s.clientIP(r), ctx: ctx}
	defer func() {
		if v := recover(); v != nil {
			s.log.Error("Agent 처리 실패", "node", a.nodeID, "panic", v)
		}
		cancel()
		c.CloseNow()
		s.agentClosed(a)
	}()

	nonce := store.RandomToken(32)
	if a.send(map[string]string{"type": "challenge", "nonce": nonce}) != nil {
		return
	}
	go s.agentPing(a)

	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	defer authCancel()
	for a.nodeID == 0 {
		typ, raw, err := c.Read(authCtx)
		if err != nil {
			if authCtx.Err() != nil && ctx.Err() == nil {
				a.reject("인증 시간 초과")
			}
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		msg, ok := parseAgentMsg(raw)
		if !ok {
			a.reject("잘못된 메시지")
			return
		}
		if msg.str("type") != "auth" {
			a.reject("인증이 필요합니다")
			return
		}
		if !s.agentAuth(a, nonce, msg) {
			return
		}
	}
	authCancel()

	lastTouch := s.now()
	for {
		typ, raw, err := c.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		if !s.agentDispatchTyped(a, raw) {
			msg, ok := parseAgentMsg(raw)
			if !ok {
				a.reject("잘못된 메시지")
				return
			}
			s.agentDispatch(a, msg, raw)
		}
		// 접속 유지 기록은 1분에 한 번만 DB에
		if t := s.now(); t-lastTouch >= 60 {
			_ = store.TouchNode(s.db, a.nodeID, a.ip, "", t)
			lastTouch = t
		}
	}
}

func parseAgentMsg(raw []byte) (obj, bool) {
	if len(raw) > maxAgentMessage {
		return nil, false
	}
	var m obj
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// agentPing은 30초마다 ping으로 끊긴 연결(응답 없는 상대)을 정리한다.
func (s *Server) agentPing(a *agentConn) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(a.ctx, 20*time.Second)
		err := a.c.Ping(ctx)
		cancel()
		if err != nil {
			a.close(websocket.StatusGoingAway, "응답 없음")
			return
		}
	}
}

func (s *Server) agentAuth(a *agentConn, nonce string, msg obj) bool {
	t := s.now()
	nodeID := msg.int("node_id")
	sig, sigErr := b64.DecodeString(strings.TrimRight(msg.str("sig"), "="))
	var n store.Node
	var err error = store.ErrNotFound
	if nodeID > 0 {
		n, err = store.FindNode(s.db, nodeID)
	}
	if err != nil || sigErr != nil || len(n.Pubkey) != ed25519.PublicKeySize ||
		!ed25519.Verify(n.Pubkey, []byte(AgentAuthMessage(nonce, nodeID)), sig) {
		s.audit(nil, "agent_auth_failed", a.ip, itoa(nodeID), t)
		a.reject("인증 실패")
		return false
	}
	a.nodeID = nodeID
	s.gw.mu.Lock()
	old := s.gw.conns[nodeID]
	s.gw.conns[nodeID] = a
	s.gw.mu.Unlock()
	if old != nil && old != a {
		old.close(websocket.StatusNormalClosure, "새 접속으로 대체됨")
	}
	agentVersion := msg.str("version")
	_ = store.TouchNode(s.db, nodeID, a.ip, store.Clip(agentVersion, 32), t)
	s.live.SetConnected(nodeID, true, t)
	s.log.Info("Agent 접속: " + n.Name + " (" + a.ip + ")")

	_ = a.send(map[string]any{"type": "welcome", "name": n.Name, "metrics_interval": 10, "inventory_interval": 60,
		"features": s.settings.Features()})
	a.welcomed.Store(true)
	s.pushNode(nodeID) // 입구면 라우팅 표, 모든 노드에 터널·상태 확인 설정, 터미널 신뢰 목록

	if rel := cluster.LoadRelease(s.cfg.AgentDir); rel != nil {
		s.stepRollout(rel)
	}
	return true
}

// releaseSettled: 접속할 때 지시해도 되는 판인가 — Hub가 시작할 때 있던 판이거나, 들어온 뒤 1분 동안 그대로여서
// 이미 지시한 판. 복사 중인 새 판은 지시하지 않는다 (반쯤 복사된 파일을 받거나, 안정된 뒤 또 지시하지 않게).
func (s *Server) releaseSettled(rel *cluster.Release) bool {
	s.rel.mu.Lock()
	defer s.rel.mu.Unlock()
	return !s.rel.started || releaseKey(rel) == s.rel.offered
}

// offerUpdate: Hub가 가진 Agent와 버전이 다르면 업데이트 지시 (Agent가 서명·체크섬 확인 후 교체·재시작)
func (s *Server) offerUpdate(a *agentConn, n store.Node, agentVersion string, rel *cluster.Release) {
	if agentVersion == "" || agentVersion == rel.Version {
		return
	}
	if sum, ok := rel.SHA256[n.Arch]; ok {
		a.offerMu.Lock()
		dup := a.offered == releaseKey(rel)
		a.offered = releaseKey(rel)
		a.offerMu.Unlock()
		if dup {
			return
		}
		// Agent는 서명(릴리스 키·신뢰하는 키)으로 SHA256SUMS를 확인한 뒤에만 교체한다
		msg := map[string]any{"type": "update", "version": rel.Version, "path": "/dl/douve-agent-linux-" + n.Arch,
			"sha256": sum, "sums": rel.Sums, "sig": rel.Signature}
		if ap := s.releaseApproval(rel); ap != nil {
			msg["approval"] = ap
		}
		_ = a.send(msg)
		s.log.Info("Agent 업데이트 지시: " + n.Name + " " + agentVersion + " → " + rel.Version)
	}
}

// releaseKey는 Agent 배포 파일의 판 + 체크섬 + 서명이다 (하나라도 바뀌면 다른 판).
func releaseKey(rel *cluster.Release) string {
	if rel == nil {
		return ""
	}
	return rel.Version + "\x00" + rel.Sums + "\x00" + rel.Signature
}

// checkRelease는 1분마다 Agent 배포 파일을 본다. 새 판이 들어와 1분 동안 그대로면(파일을 다 복사했으면)
// 접속 중인 Agent에도 업데이트를 지시한다 — 예전에는 Agent가 새로 접속할 때만 알려 Hub 재시작이 필요했다.
func (s *Server) checkRelease() {
	rel := cluster.LoadRelease(s.cfg.AgentDir)
	key := releaseKey(rel)
	s.rel.mu.Lock()
	seen, prev, offered := s.rel.started, s.rel.prev, s.rel.offered
	s.rel.started, s.rel.prev = true, key
	if !seen {
		s.rel.offered = key // 시작할 때 있던 판은 접속할 때 지시한다
	}
	stable := seen && key != "" && key == prev && key != offered
	if stable {
		s.rel.offered = key
	}
	s.rel.mu.Unlock()
	if rel != nil {
		s.stepRollout(rel)
	}
}

// Agent 업데이트는 한 대씩 한다. 입구가 아닌 서버 먼저, 입구는 마지막. 앞 서버가 새 판으로 rolloutSoak초 동안
// 붙어 있어야 다음으로 넘어가고, rolloutTimeout초 안에 올라오지 않으면 이 판의 업데이트를 멈추고 알린다.
// 망가진 판이 모든 서버를 한꺼번에 내리지 않게 하는 장치다 (보안 장치가 아니다: 판의 진위는 Agent가 서명으로 확인한다).
const (
	rolloutSoak    = 120
	rolloutTimeout = 360
)

const settingRolloutHalted = "agent_rollout_halted"

// rolloutHaltValue는 멈춘 판을 가리키는 저장값이다 (체크섬·서명 원문 대신 지문).
func rolloutHaltValue(key string) string { return actions.KeyHash(key) }

type rolloutState struct {
	key               string
	node              int64
	offeredAt, okFrom int64
	halted            bool
	asked             bool // 승인 요청 알림을 보냈다
}

func (s *Server) connOf(nodeID int64) *agentConn {
	s.gw.mu.Lock()
	defer s.gw.mu.Unlock()
	if a := s.gw.conns[nodeID]; a != nil && a.welcomed.Load() {
		return a
	}
	return nil
}

func (s *Server) stepRollout(rel *cluster.Release) {
	if !s.releaseSettled(rel) {
		return
	}
	s.rel.stepMu.Lock()
	defer s.rel.stepMu.Unlock()
	r := &s.rel.roll
	if key := releaseKey(rel); r.key != key {
		*r = rolloutState{key: key}
		// Hub를 재시작해도 멈춘 판을 이어서 올리지 않는다. 새로 빌드해 넣으면 서명이 달라져 다시 시작한다.
		v, _ := store.GetSetting(s.db, settingRolloutHalted)
		r.halted = v == rolloutHaltValue(key)
	}
	if r.halted {
		return
	}
	if r.node != 0 && !s.rolloutInFlight(r, rel) {
		return
	}
	s.rolloutNext(r, rel)
}

// rolloutInFlight는 지시한 서버를 확인한다. 다음 서버로 넘어가도 되면 true.
func (s *Server) rolloutInFlight(r *rolloutState, rel *cluster.Release) bool {
	n, err := store.FindNode(s.db, r.node)
	if err != nil { // 서버가 지워졌다
		r.node, r.okFrom = 0, 0
		return true
	}
	now := s.now()
	a := s.connOf(r.node)
	if a != nil && n.AgentVersion == rel.Version {
		if r.okFrom == 0 {
			r.okFrom = now
		}
		if now-r.okFrom < rolloutSoak {
			return false
		}
		s.log.Info("Agent 업데이트 확인: " + n.Name + " " + rel.Version)
		r.node, r.okFrom = 0, 0
		return true
	}
	r.okFrom = 0
	if a != nil && s.releaseOKFor(rel, n.ID) { // 다시 접속했는데 아직 옛 판이면 이 접속에 한 번 더 알린다 (같은 접속에는 중복되지 않는다)
		s.offerUpdate(a, n, n.AgentVersion, rel)
	}
	if now-r.offeredAt >= rolloutTimeout {
		r.halted = true
		if err := store.PutSetting(s.db, settingRolloutHalted, rolloutHaltValue(r.key), now); err != nil {
			s.log.Error("Agent 업데이트 멈춤 저장 실패", "err", err)
		}
		s.log.Warn("Agent 업데이트 멈춤: " + n.Name + " " + rel.Version)
		s.notify("⚠️ Agent 업데이트를 멈췄습니다: [" + n.Name + "] 서버가 " + itoa(rolloutTimeout/60) + "분 안에 " + rel.Version +
			"로 올라오지 않았습니다. 나머지 서버는 올리지 않았습니다.\n확인: " + s.cfg.PublicURL + "/servers")
	}
	return false
}

// rolloutNext는 아직 옛 판인 접속 중 서버 하나에 지시한다. 관리자 승인이 없거나 만료됐거나 승인 목록에 없는
// 서버는 건너뛰고, 지시할 서버가 그런 서버뿐이면 승인을 요청한다 (승인하면 /api/agent-release/approve가 다시 부른다).
func (s *Server) rolloutNext(r *rolloutState, rel *cluster.Release) {
	s.gw.mu.Lock()
	conns := make([]*agentConn, 0, len(s.gw.conns))
	for _, a := range s.gw.conns {
		if a.welcomed.Load() {
			conns = append(conns, a)
		}
	}
	s.gw.mu.Unlock()
	var pick *agentConn
	var picked store.Node
	waiting := false
	for _, a := range conns {
		n, err := store.FindNode(s.db, a.nodeID)
		if _, ok := rel.SHA256[n.Arch]; err != nil || !ok || n.AgentVersion == "" || n.AgentVersion == rel.Version {
			continue
		}
		if !s.releaseOKFor(rel, n.ID) {
			waiting = true
			continue
		}
		if pick == nil || (picked.Edge != n.Edge && picked.Edge) || (picked.Edge == n.Edge && n.ID < picked.ID) {
			pick, picked = a, n
		}
	}
	if pick == nil {
		if waiting && !r.asked {
			r.asked = true
			s.log.Info("Agent 업데이트 승인 대기: " + rel.Version)
			s.notify("🔐 새 Agent " + rel.Version + "를 올리려면 관리자 패스키 승인이 필요합니다.\n확인: " + s.cfg.PublicURL + "/dashboard")
		}
		return
	}
	r.node, r.offeredAt, r.okFrom = picked.ID, s.now(), 0
	s.offerUpdate(pick, picked, picked.AgentVersion, rel)
}

// agentDispatchTyped는 proto struct로 읽는 갈래면 처리하고 true. 아니면(또는 읽지 못하면) false.
func (s *Server) agentDispatchTyped(a *agentConn, raw []byte) (done bool) {
	if len(raw) > maxAgentMessage {
		return false
	}
	kind := peekType(raw)
	if h := s.gw.exact[kind]; h != nil {
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("Agent 메시지 처리 실패", "node", a.nodeID, "type", kind, "panic", v)
				done = true
			}
		}()
		reply, ok := h(a.nodeID, raw)
		if ok && reply != nil {
			_ = a.send(reply)
		}
		return ok
	}
	for p, h := range s.gw.typed {
		if strings.HasPrefix(kind, p) {
			defer func() {
				if v := recover(); v != nil {
					s.log.Error("Agent 메시지 처리 실패", "node", a.nodeID, "type", kind, "panic", v)
					done = true
				}
			}()
			return h(a.nodeID, raw)
		}
	}
	return false
}

func (s *Server) agentDispatch(a *agentConn, msg obj, raw []byte) {
	defer func() { // 메시지 하나의 처리 실패가 접속을 끊지 않도록
		if v := recover(); v != nil {
			s.log.Error("Agent 메시지 처리 실패", "node", a.nodeID, "type", msg.str("type"), "panic", v)
		}
	}()
	kind := msg.str("type")
	h := s.gw.handlers[kind]
	if eh := s.gw.exact[kind]; h == nil && eh != nil { // type 힌트가 틀렸던 메시지 (예전 Agent의 map은 키가 정렬돼 안쪽 type이 앞설 수 있다)
		if reply, _ := eh(a.nodeID, raw); reply != nil {
			_ = a.send(reply)
		}
		return
	}
	if h == nil {
		for p, ph := range s.gw.prefixes {
			if strings.HasPrefix(kind, p) {
				h = ph
				break
			}
		}
	}
	if h == nil {
		return
	}
	if res := h(a.nodeID, msg, raw); res != nil {
		_ = a.send(res)
	}
}

func (s *Server) agentClosed(a *agentConn) {
	if a.nodeID == 0 {
		return
	}
	s.gw.mu.Lock()
	current := s.gw.conns[a.nodeID] == a
	if current {
		delete(s.gw.conns, a.nodeID)
	}
	s.gw.mu.Unlock()
	if !current {
		return
	}
	t := s.now()
	_ = store.TouchNode(s.db, a.nodeID, a.ip, "", t)
	s.live.SetConnected(a.nodeID, false, t)
	for _, f := range s.onDisconnect {
		f(a.nodeID)
	}
	name := "node " + itoa(a.nodeID) // 접속 기록("Agent 접속: <이름>")과 같은 이름으로 (번호만 쓰면 다른 서버 이름과 헷갈린다)
	if n, err := store.FindNode(s.db, a.nodeID); err == nil {
		name = n.Name
	}
	s.log.Info("Agent 접속 종료: " + name)
}

// Agent 자신의 자원 기준: 넘으면 누수로 보고 알린다. 평소 값(node2·node3, 11-29 수정 뒤)은 메모리 40~70MB,
// 열린 파일 10~40개, 고루틴 수십~수백 개다. 터미널·원격 화면을 여러 개 열어도 이 기준에는 한참 못 미친다.
// 입구 서버는 사용자 연결마다 열린 파일 최대 2개(사용자·앱), 고루틴 최대 4개, 메모리 약 100KB를 쓰므로
// 보고된 입구 연결 수만큼 기준을 늘린다 (edge/upgrade.go 측정). 연결이 정말 새는 경우는 연결 수도 같이 늘어
// 이 기준으로는 잡지 못한다 — 그때는 입구 연결 상한(1500)에서 막힌다.
const (
	agentMaxFDs        = 500
	agentMaxGoroutines = 2000
	agentMaxMemory     = 160 << 20 // RSS + 스왑
	perEdgeConnFDs     = 2
	perEdgeConnGor     = 4
	perEdgeConnMemory  = 128 << 10
)

// agentOverLimit은 Agent 자원이 누수 기준을 넘었는지다.
func agentOverLimit(a *live.AgentStats) bool {
	return overLimit(a.FDs, a.Goroutines, a.RSS+a.Swap, a.EdgeConns)
}

// overLimit: 입구 연결 c개만큼 기준을 늘린다. 따로 도는 입구도 같은 기준 (평소 입구만 도는 프로세스는 Agent보다 작다).
func overLimit(fds, goroutines, mem, c int64) bool {
	return fds > agentMaxFDs+perEdgeConnFDs*c || goroutines > agentMaxGoroutines+perEdgeConnGor*c ||
		mem > agentMaxMemory+perEdgeConnMemory*c
}

// agentAlerts: Agent 자신의 자원이 기준을 넘으면 알림 (11-29: docker 연결 누수가 2주 동안 보이지 않았다)
func (s *Server) agentAlerts(desired map[int64]cluster.Conditions) {
	for id, c := range desired {
		if c.Stale {
			continue
		}
		x := s.live.Latest(id)
		if x == nil || x.Agent == nil {
			continue
		}
		a := x.Agent
		if agentOverLimit(a) {
			conns := ""
			if a.EdgeConns > 0 {
				conns = fmt.Sprintf(", 입구 연결 %d", a.EdgeConns)
			}
			c.Rules["agent:resources"] = fmt.Sprintf("Douve Agent 자원 이상: 메모리 %dMB(스왑 %dMB), 열린 파일 %d, 고루틴 %d%s — "+
				"누수일 수 있습니다. 임시로 sudo systemctl restart douve-agent", (a.RSS+a.Swap)>>20, a.Swap>>20, a.FDs, a.Goroutines, conns)
		}
		e := a.Edge
		if e == nil {
			continue
		}
		if e.Mode == "edge" && overLimit(e.FDs, e.Goroutines, e.RSS+e.Swap, e.Conns) {
			c.Rules["edge:resources"] = fmt.Sprintf("Douve 입구 자원 이상: 메모리 %dMB(스왑 %dMB), 열린 파일 %d, 고루틴 %d, 입구 연결 %d — "+
				"누수일 수 있습니다. 임시로 sudo systemctl restart douve-edge (열린 웹소켓이 끊깁니다)", (e.RSS+e.Swap)>>20, e.Swap>>20, e.FDs, e.Goroutines, e.Conns)
		}
		if e.Error != "" {
			c.Rules["edge:process"] = "Douve 입구: " + e.Error
		}
	}
}

// 기본 메시지: 메트릭·인벤토리
func (s *Server) agentMetricRoutes() {
	s.alertSources = append(s.alertSources, s.agentAlerts)
	s.onAgent("metrics", func(id int64, msg obj, _ []byte) any {
		if x, ok := live.ParseSample(msg, s.now()); ok {
			s.live.AddSample(id, x)
		}
		return nil
	})
	s.onAgent("inventory", func(id int64, _ obj, raw []byte) any {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		delete(m, "type")
		inv, _ := marshalNoEscape(m)
		if err := store.SaveInventory(s.db, id, string(inv)); err != nil {
			s.log.Error("인벤토리 저장 실패", "node", id, "err", err)
		}
		s.live.SetInventory(id, inv)
		if mesh := store.PickMeshAddress(inv); mesh != "" {
			s.updateMeshAddress(id, mesh)
		}
		return nil
	})
}

func (s *Server) updateMeshAddress(id int64, addr string) {
	n, err := store.FindNode(s.db, id)
	if err != nil || n.MeshAddress == addr {
		return
	}
	_, _ = store.SetMeshAddress(s.db, id, addr)
	if n.Edge {
		s.refreshEdgeAddresses()
	}
}

// refreshEdgeAddresses: 입구 노드 메시 주소는 신뢰 프록시다 (X-Real-IP를 믿는다).
func (s *Server) refreshEdgeAddresses() {
	nodes, _ := store.ListNodes(s.db)
	addrs := map[string]bool{}
	for _, n := range nodes {
		if n.Edge && n.MeshAddress != "" {
			addrs[n.MeshAddress] = true
		}
	}
	s.edgeMu.Lock()
	s.edgeAddrs = addrs
	s.edgeMu.Unlock()
}

// pushNode는 접속한 노드에 역할별 설정을 보낸다 (라우팅 표·터널·신뢰 목록 — 3·4단계에서 채운다).
func (s *Server) pushNode(nodeID int64) {
	for _, f := range s.onConnect {
		f(nodeID)
	}
}

// marshalNoEscape는 <>&를 그대로 둔다 (C++ jsoncpp 출력과 같게).
func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}
