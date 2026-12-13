package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

// 파일 올리기·내려받기 중계 (/api/files/ws). 브라우저 ⇄ Hub ⇄ Agent(기존 WebSocket에 다중화).
//  1. /api/files/options → 패스키로 "이 서버·계정·경로(·크기·SHA-256)"에 서명
//  2. /api/files/ticket (60초) → 티켓 + 세션 쿠키 + Origin으로 접속
//  3. Hub가 서명을 실어 Agent에 file_put / file_get → Agent가 신뢰 목록으로 다시 확인한 뒤 그 계정 권한으로
//     읽고 쓴다. 끝나면 감사 로그.
//
// 브라우저 메시지: {"t":"chunk","d":b64} {"t":"end"}
// Hub→브라우저:    {"t":"ready"} {"t":"ack","n":받은 바이트} {"t":"data","d":b64}
//                  {"t":"done","size":n,"sha256":"…"} {"t":"error","error":"…"}

const maxFile = 100 << 20 // Agent files.MaxSize와 같다

type fileSession struct {
	sid, op, user, path, nodeName, ip string
	nodeID, userID, size              int64
	browser                           *websocket.Conn
	done                              bool // fileRelay.mu로 보호
}

type fileRelay struct {
	mu       sync.Mutex
	sessions map[string]*fileSession
}

func lowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *Server) filesWS(w http.ResponseWriter, r *http.Request) {
	reject := func(c *websocket.Conn, why string) {
		sendWS(c, map[string]string{"t": "error", "error": why})
		c.Close(websocket.StatusPolicyViolation, "rejected")
	}
	c, t, sess := s.acceptTicket(w, r, "file", reject)
	if c == nil {
		return
	}
	defer c.CloseNow()
	fs := &fileSession{sid: store.RandomToken(12), op: t.Op, user: t.User, path: t.Path, size: t.Size, nodeID: t.NodeID,
		nodeName: t.NodeName, userID: sess.UserID, ip: s.clientIP(r), browser: c}
	s.files.mu.Lock()
	s.files.sessions[fs.sid] = fs
	s.files.mu.Unlock()
	m := map[string]any{"type": "file_get", "sid": fs.sid, "user": fs.user, "path": fs.path, "auth": t.Auth}
	if fs.op == "put" {
		m["type"], m["size"], m["sha256"] = "file_put", fs.size, t.SHA256
	}
	if !s.sendAgent(fs.nodeID, m) {
		s.finishFile(fs, map[string]any{"error": "서버가 Douve에 접속해 있지 않습니다"})
		return
	}
	for {
		typ, data, err := c.Read(context.Background())
		if err != nil {
			break
		}
		if typ != websocket.MessageText || len(data) > 512<<10 || fs.op != "put" {
			continue
		}
		var msg obj
		if json.Unmarshal(data, &msg) != nil || msg == nil {
			continue
		}
		switch msg.str("t") {
		case "chunk":
			s.sendAgent(fs.nodeID, map[string]any{"type": "file_chunk", "sid": fs.sid, "data": msg.str("d")})
		case "end":
			s.sendAgent(fs.nodeID, map[string]any{"type": "file_end", "sid": fs.sid})
		}
	}
	s.files.mu.Lock()
	done := fs.done
	s.files.mu.Unlock()
	if !done {
		s.sendAgent(fs.nodeID, map[string]any{"type": "file_cancel", "sid": fs.sid})
		s.finishFile(fs, map[string]any{"error": "브라우저 연결이 끊겼습니다"})
	}
}

func (s *Server) fileFromAgent(nodeID int64, msg obj, _ []byte) any {
	s.files.mu.Lock()
	fs := s.files.sessions[msg.str("sid")]
	s.files.mu.Unlock()
	if fs == nil || fs.nodeID != nodeID { // 다른 노드의 전송에 끼어들 수 없다
		return nil
	}
	switch msg.str("type") {
	case "file_ready":
		sendWS(fs.browser, map[string]string{"t": "ready"})
	case "file_ack":
		sendWS(fs.browser, map[string]any{"t": "ack", "n": msg.int("bytes")})
	case "file_data":
		if fs.op == "get" {
			sendWS(fs.browser, map[string]string{"t": "data", "d": msg.str("data")})
		}
	case "file_done":
		s.finishFile(fs, map[string]any{"size": msg.int("size"), "sha256": store.Clip(msg.str("sha256"), 64)})
	case "file_error":
		s.finishFile(fs, map[string]any{"error": store.Clip(msg.str("error"), 300)})
	}
	return nil
}

func (s *Server) finishFile(fs *fileSession, result map[string]any) {
	s.files.mu.Lock()
	if fs.done {
		s.files.mu.Unlock()
		return
	}
	fs.done = true
	delete(s.files.sessions, fs.sid)
	s.files.mu.Unlock()
	why, failed := result["error"].(string)
	detail := fs.nodeName + " " + fs.user + " " + fs.path
	ev := "file_downloaded"
	if fs.op == "put" {
		ev = "file_uploaded"
	}
	if failed {
		ev, detail = "file_transfer_failed", detail+" ("+why+")"
	} else {
		detail += " " + itoa(result["size"].(int64)) + "B sha256:" + store.Clip(result["sha256"].(string), 16)
	}
	s.audit(uid(fs.userID), ev, fs.ip, detail, s.now())
	result["t"] = "done"
	if failed {
		result["t"] = "error"
	}
	sendWS(fs.browser, result)
	go fs.browser.Close(websocket.StatusNormalClosure, "done")
}

func (s *Server) fileNodeDisconnected(nodeID int64) {
	s.files.mu.Lock()
	var victims []*fileSession
	for _, fs := range s.files.sessions {
		if fs.nodeID == nodeID {
			victims = append(victims, fs)
		}
	}
	s.files.mu.Unlock()
	for _, fs := range victims {
		s.finishFile(fs, map[string]any{"error": "서버와의 연결이 끊겼습니다"})
	}
}

func (s *Server) fileRoutes() {
	s.onAgent("file_", s.fileFromAgent)
	s.onDisconnect = append(s.onDisconnect, s.fileNodeDisconnected)
	s.mux.HandleFunc("GET /api/files/ws", s.filesWS)

	// 1) 서명할 작업 (이 서버·계정·경로, 올리기면 크기·SHA-256까지). 터미널과 같은 권한·패스키.
	s.route("POST /api/files/options", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		n, okN := s.signTarget(w, r, b)
		if !okN {
			return
		}
		op, user, path := b.str("op"), b.str("user"), b.str("path")
		if op != "put" && op != "get" {
			writeError(w, 400, "잘못된 요청")
			return
		}
		if !actions.ValidFilePath(path) {
			writeError(w, 400, "잘못된 경로")
			return
		}
		if !s.terminalUserAllowed(n.ID, user) {
			writeError(w, 403, "이 서버에서 터미널을 열 수 없는 계정입니다")
			return
		}
		t := ticket{NodeID: n.ID, NodeName: n.Name, Op: op, User: user, Path: path, UserID: r.Session.UserID,
			TS: r.Now, Nonce: store.RandomToken(18), Action: actions.FileGet(user, path)}
		if op == "put" {
			size, okSize := b["size"].(float64)
			if !okSize || size < 0 || size > maxFile || size != float64(int64(size)) {
				writeError(w, 400, "파일은 100MB까지입니다")
				return
			}
			sha := b.str("sha256")
			if !lowerHex64(sha) {
				writeError(w, 400, "잘못된 SHA-256")
				return
			}
			t.Size, t.SHA256, t.Action = int64(size), sha, actions.FilePut(user, int64(size), sha, path)
		}
		creds := s.trustedCreds(w, r, n.ID)
		if creds == nil {
			return
		}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "fileauth", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(n.ID, t.Action, r.Now, t.Nonce)), 60000, creds)})
	})

	// 2) 서명 확인 → 1회용 티켓 (서명은 Agent에 그대로 전달)
	s.route("POST /api/files/ticket", Operator, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		t := s.takeSigned(w, r, "fileauth", func(t *ticket) []byte {
			return sha256Sum(termauth.ActionStatement(t.NodeID, t.Action, t.TS, t.Nonce))
		}, "file")
		if t == nil {
			return
		}
		p, _ := json.Marshal(t)
		tk, err := store.PutPending(s.db, "file", string(p), 60, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"ticket": tk})
	})
}
