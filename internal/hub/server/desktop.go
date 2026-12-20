package server

// 원격 화면 (docs/desktop.md). 브라우저(noVNC) ↔ Hub ↔ Agent ↔ 계정별 가상 화면(Xvnc).
//
//  1. POST /api/desktop/options {node_id, user, width, height} → 패스키 challenge
//     (서명 문장: douve-server-action:v1 · 서버 id · "desktop:<계정>" · 시각 · 1회용 값)
//  2. POST /api/desktop/ticket {pending, credential} → Hub가 서명을 Agent에 넘긴다(desk_prepare).
//     Agent가 신뢰 목록으로 서명을 직접 확인하고 화면 세션을 준비한 뒤 답한다. 준비되면 1회용 티켓.
//  3. GET /api/desktop/ws?ticket=… (WebSocket, RFB 바이트) → Hub가 통로를 예약하고 Agent에 알린다(desk_connect).
//     Agent는 2에서 확인해 둔 접속(sid)만, 한 번만 잇는다.
//
// Hub는 RFB 바이트를 그대로 지나가게 하므로 열려 있는 동안 화면과 입력을 볼 수 있다 (웹 터미널과 같은 한계).
// 녹화는 없다. 감사 기록: desktop_opened, desktop_closed(시간·전송량), desktop_stopped.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
	"github.com/5sick/douve/internal/termauth"
)

const (
	deskMaxPerNode = 8
	deskOffMessage = "원격 화면이 꺼져 있습니다 (설정 → 기능)"
)

var deskPrepareWait = 25 * time.Second // Agent가 화면 세션을 띄우는 시간 포함 (시험에서 줄인다)

type deskReply struct {
	Error   string
	Warning string
}

type deskConn struct {
	nodeID int64
	user   string
	cancel context.CancelFunc
}

type deskState struct {
	mu     sync.Mutex
	waits  map[string]chan deskReply // sid → Agent의 준비 결과
	active map[string]*deskConn      // sid → 열려 있는 접속
}

func (d *deskState) wait(sid string) chan deskReply {
	ch := make(chan deskReply, 1)
	d.mu.Lock()
	if d.waits == nil {
		d.waits = map[string]chan deskReply{}
	}
	d.waits[sid] = ch
	d.mu.Unlock()
	return ch
}

func (d *deskState) forget(sid string) {
	d.mu.Lock()
	delete(d.waits, sid)
	d.mu.Unlock()
}

func (d *deskState) count(nodeID int64) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.active {
		if c.nodeID == nodeID {
			n++
		}
	}
	return n
}

// deskFromAgent: desk_ready {sid, warning} / desk_error {sid, error}
func (s *Server) deskFromAgent(nodeID int64, msg *proto.Desk) any {
	s.desk.mu.Lock()
	ch := s.desk.waits[msg.SID]
	delete(s.desk.waits, msg.SID)
	s.desk.mu.Unlock()
	if ch == nil {
		return nil
	}
	r := deskReply{Warning: store.Clip(msg.Warning, 300)}
	if msg.Type != proto.DeskReady {
		r.Error = store.Clip(msg.Error, 300)
		if r.Error == "" {
			r.Error = "서버가 화면을 준비하지 못했습니다"
		}
	}
	ch <- r
	return nil
}

// deskInventory는 Agent가 알려 준 원격 화면 상태다 (설치 여부·떠 있는 세션).
func (s *Server) deskInventory(nodeID int64) (xvnc bool, known bool) {
	var inv struct {
		Desktop *struct {
			Xvnc bool `json:"xvnc"`
		} `json:"desktop"`
	}
	raw := s.live.Inventory(nodeID)
	if raw == nil || json.Unmarshal(raw, &inv) != nil || inv.Desktop == nil {
		return false, false
	}
	return inv.Desktop.Xvnc, true
}

// deskTarget: 기능 켜짐, 서버 권한·접속, 허용 계정(터미널과 같은 계정).
func (s *Server) deskTarget(w http.ResponseWriter, r *req, b obj) (store.Node, string, bool) {
	if !s.settings.Features().Desktop {
		writeError(w, 403, deskOffMessage)
		return store.Node{}, "", false
	}
	if b == nil {
		writeError(w, 400, "JSON 본문이 필요합니다")
		return store.Node{}, "", false
	}
	id := b.int("node_id")
	var n store.Node
	var err error = store.ErrNotFound
	if r.Access.Node(id) || r.Access.Logins[id] != "" {
		n, err = store.FindNode(s.db, id)
	}
	if err != nil {
		writeError(w, 404, "노드를 찾을 수 없습니다")
		return n, "", false
	}
	if !s.connected(n.ID) {
		writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
		return n, "", false
	}
	user := b.str("user")
	if !s.canEnter(r.Access, n.ID, user) {
		writeError(w, 403, "이 서버에서 화면을 열 수 없는 계정입니다")
		return n, "", false
	}
	return n, user, true
}

func (s *Server) desktopRoutes() {
	onAgentMsg(s, proto.DeskReady, s.deskFromAgent)
	onAgentMsg(s, proto.DeskError, s.deskFromAgent)
	s.onDisconnect = append(s.onDisconnect, func(nodeID int64) { // 제어 연결이 끊기면 그 서버의 화면 접속도 끊는다
		s.desk.mu.Lock()
		for _, c := range s.desk.active {
			if c.nodeID == nodeID {
				c.cancel()
			}
		}
		s.desk.mu.Unlock()
	})
	s.mux.HandleFunc("GET /api/desktop/ws", s.desktopWS)

	s.route("POST /api/desktop/options", Enter, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		n, user, okT := s.deskTarget(w, r, b)
		if !okT {
			return
		}
		if xvnc, known := s.deskInventory(n.ID); known && !xvnc {
			writeError(w, 409, "desktop_not_installed")
			return
		}
		creds := s.trustedCreds(w, r, n.ID)
		if creds == nil {
			return
		}
		t := ticket{NodeID: n.ID, NodeName: n.Name, User: user, UserID: r.Session.UserID, Action: actions.Desktop(user),
			Cols: min(max(b.intOr("width", 1600), 640), 3840), Rows: min(max(b.intOr("height", 900), 480), 2160),
			TS: r.Now, Nonce: store.RandomToken(18)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "deskauth", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(n.ID, t.Action, t.TS, t.Nonce)), 60000, creds)})
	})

	s.route("POST /api/desktop/ticket", Enter, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if !s.settings.Features().Desktop {
			writeError(w, 403, deskOffMessage)
			return
		}
		t := s.takeSigned(w, r, "deskauth", func(t *ticket) []byte {
			return sha256Sum(termauth.ActionStatement(t.NodeID, t.Action, t.TS, t.Nonce))
		}, "desktop")
		if t == nil {
			return
		}
		if t.Action != actions.Desktop(t.User) {
			writeError(w, 400, "만료된 요청입니다. 다시 시도하세요")
			return
		}
		_ = s.db.MarkReauth(sessionToken(r.Request), r.Now)
		t.SID = store.RandomToken(12)
		ch := s.desk.wait(t.SID)
		defer s.desk.forget(t.SID)
		if !s.sendAgent(t.NodeID, proto.Desk{Type: proto.DeskPrepare, SID: t.SID, User: t.User, Auth: t.Auth,
			Geometry: strconv.Itoa(t.Cols) + "x" + strconv.Itoa(t.Rows)}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		timer := time.NewTimer(deskPrepareWait)
		defer timer.Stop()
		var reply deskReply
		select {
		case reply = <-ch:
		case <-timer.C:
			reply.Error = "서버가 시간 안에 답하지 않았습니다 (Agent가 원격 화면을 지원하는 판인지 확인하세요)"
		case <-r.Context().Done():
			return
		}
		if reply.Error != "" {
			s.audit(uid(r.Session.UserID), "desktop_failed", s.clientIP(r.Request), t.NodeName+"/"+t.User+": "+reply.Error, s.now())
			writeError(w, 409, reply.Error)
			return
		}
		t.Auth = nil // 서명은 Agent가 이미 확인해 한 번 썼다
		p, _ := json.Marshal(t)
		tk, err := store.PutPending(s.db, "desk", string(p), 60, s.now())
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"ticket": tk, "warning": reply.Warning})
	})

	// 세션 끝내기: 그 계정 화면의 프로그램까지 끝난다.
	s.route("POST /api/desktop/stop", Enter, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		n, user, okT := s.deskTarget(w, r, body(r))
		if !okT {
			return
		}
		s.desk.mu.Lock()
		for _, c := range s.desk.active {
			if c.nodeID == n.ID && c.user == user {
				c.cancel()
			}
		}
		s.desk.mu.Unlock()
		if !s.sendAgent(n.ID, proto.Desk{Type: proto.DeskStop, User: user}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "desktop_stopped", s.clientIP(r.Request), n.Name+"/"+user, r.Now)
		ok(w)
	})
}

func deskReject(c *websocket.Conn, why string) {
	c.Close(websocket.StatusPolicyViolation, store.Clip(why, 100))
}

func (s *Server) desktopWS(w http.ResponseWriter, r *http.Request) {
	c, t, sess := s.acceptTicket(w, r, "desk", deskReject)
	if c == nil {
		return
	}
	defer c.CloseNow()
	if !s.settings.Features().Desktop || t.SID == "" {
		deskReject(c, deskOffMessage)
		return
	}
	if s.desk.count(t.NodeID) >= deskMaxPerNode {
		deskReject(c, "이 서버에 열린 화면이 너무 많습니다")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	token, sw := s.newStream(t.NodeID)
	defer close(sw.done)
	defer s.dropStream(token)
	if !s.sendAgent(t.NodeID, proto.Desk{Type: proto.DeskConnect, SID: t.SID, Stream: token}) {
		deskReject(c, "서버가 Douve에 접속해 있지 않습니다")
		return
	}
	up := sw.await(ctx)
	if up == nil {
		deskReject(c, "서버가 화면을 잇지 못했습니다")
		return
	}
	s.desk.mu.Lock()
	if s.desk.active == nil {
		s.desk.active = map[string]*deskConn{}
	}
	s.desk.active[t.SID] = &deskConn{nodeID: t.NodeID, user: t.User, cancel: cancel}
	s.desk.mu.Unlock()
	start := s.now()
	ip := s.clientIP(r)
	s.audit(uid(sess.UserID), "desktop_opened", ip, t.NodeName+"/"+t.User, start)
	s.log.Info("원격 화면 열림: " + t.NodeName + "/" + t.User)
	toServer, toBrowser := pipeWS(ctx, c, up)
	s.desk.mu.Lock()
	delete(s.desk.active, t.SID)
	s.desk.mu.Unlock()
	end := s.now()
	s.audit(uid(sess.UserID), "desktop_closed", ip, t.NodeName+"/"+t.User+" "+itoa(end-start)+"s in="+itoa(toServer)+" out="+itoa(toBrowser), end)
	s.log.Info("원격 화면 닫힘: " + t.NodeName + "/" + t.User)
}
