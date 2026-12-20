package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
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

// 내려받기 흐름 제어: Agent는 Hub가 브라우저에 보낸 양보다 fileWindow바이트 넘게 앞서지 않고, Hub는 fileWindowEvery마다
// 보낸 양을 알린다. 브라우저 쓰기는 전송마다 따로(writer) 하므로 느린 브라우저가 Agent 연결 전체(같은 서버의 터미널 등)를
// 막지 않는다. 예전 Agent는 흐름 제어 없이 다 보내므로 줄(fileQueue)에 쌓인다 (100MB 파일 → 256KB 조각 약 540개).
//
// 올리기 흐름 제어: Hub는 Agent가 받았다고 알린 양(file_ack)보다 4×fileUpAck 넘게 앞서 보내지 않는다 (나머지는 브라우저
// 쪽에서 기다린다). Agent 연결은 터미널·다른 전송과 함께 쓰므로, 그 연결에 쌓인 전송 양이 곧 느린 링크에서 터미널 입력·
// 출력이 기다리는 시간이다 (2MB/s 링크에서 4MB면 2초). 두 창을 작게 둔다. 예전 Agent는 ack_every를 몰라 1MB마다 알리므로
// 올리기는 예전처럼 제한 없이 보낸다.
const (
	fileWindow      = 512 << 10
	fileWindowEvery = 128 << 10
	fileUpAck       = 128 << 10
	fileQueue       = 1024
)

type fileOut struct {
	b   []byte
	raw int64 // 내려받기 조각의 원래 크기
}

type fileSession struct {
	sid, op, user, path, nodeName, ip string
	nodeID, userID, size              int64
	browser                           *websocket.Conn
	done                              bool // fileRelay.mu로 보호

	outMu     sync.Mutex
	out       chan fileOut // 브라우저로 갈 메시지 (writer가 차례로 쓴다)
	outClosed bool
	wdone     chan struct{} // writer 끝

	upMu     sync.Mutex // 올리기 흐름 제어
	upCond   *sync.Cond
	upSent   int64 // Agent에 넘긴 양
	upAcked  int64 // Agent가 받았다고 알린 양
	upWindow int64 // 0이면 제한 없음 (예전 Agent)
	upStop   bool
}

// upWait는 Agent에 넘긴 양이 창 안에 들 때까지 기다린 뒤 n을 더한다 (브라우저를 읽는 고루틴에서만 부른다).
func (fs *fileSession) upWait(n int64) {
	fs.upMu.Lock()
	for fs.upWindow > 0 && fs.upSent-fs.upAcked >= fs.upWindow && !fs.upStop {
		fs.upCond.Wait()
	}
	fs.upSent += n
	fs.upMu.Unlock()
}

func (fs *fileSession) upUpdate(f func()) {
	fs.upMu.Lock()
	f()
	fs.upMu.Unlock()
	fs.upCond.Broadcast()
}

// send는 브라우저로 갈 메시지를 줄에 넣는다 (Agent 메시지를 읽는 쪽이 브라우저를 기다리지 않게).
func (fs *fileSession) send(v any, raw int64) {
	b, _ := json.Marshal(v)
	fs.outMu.Lock()
	defer fs.outMu.Unlock()
	if !fs.outClosed {
		fs.out <- fileOut{b, raw}
	}
}

// closeOut: 마지막 메시지 뒤. writer가 다 쓰고 브라우저 연결을 닫는다.
func (fs *fileSession) closeOut() {
	fs.outMu.Lock()
	if !fs.outClosed {
		fs.outClosed = true
		close(fs.out)
	}
	fs.outMu.Unlock()
}

// writer는 줄의 메시지를 브라우저에 쓰고, 내려받기면 쓴 양을 Agent에 알린다. 브라우저가 끊기면 나머지는 버린다.
func (s *Server) fileWriter(fs *fileSession) {
	broken := false
	var written, told int64
	for m := range fs.out {
		if broken {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := fs.browser.Write(ctx, websocket.MessageText, m.b)
		cancel()
		if err != nil {
			broken = true
			continue
		}
		if m.raw > 0 {
			written += m.raw
			if written-told >= fileWindowEvery {
				told = written
				s.sendAgent(fs.nodeID, proto.File{Type: proto.FileWindow, SID: fs.sid, Bytes: written})
			}
		}
	}
	fs.browser.Close(websocket.StatusNormalClosure, "done")
	close(fs.wdone)
}

// b64Len: base64 문자열이 담은 원래 바이트 수
func b64Len(d string) int64 {
	n := int64(len(d)) / 4 * 3
	for i := len(d) - 1; i >= 0 && i >= len(d)-2 && d[i] == '='; i-- {
		n--
	}
	return n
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
		nodeName: t.NodeName, userID: sess.UserID, ip: s.clientIP(r), browser: c, out: make(chan fileOut, fileQueue),
		wdone: make(chan struct{})}
	fs.upCond = sync.NewCond(&fs.upMu)
	go s.fileWriter(fs)
	s.files.mu.Lock()
	s.files.sessions[fs.sid] = fs
	s.files.mu.Unlock()
	m := proto.File{Type: proto.FileGet, SID: fs.sid, User: fs.user, Path: fs.path, Auth: t.Auth, Window: fileWindow}
	if fs.op == "put" {
		m.Type, m.Window, m.Size, m.SHA256, m.AckEvery = proto.FilePut, 0, fs.size, t.SHA256, fileUpAck
	}
	if !s.sendAgent(fs.nodeID, m) {
		s.finishFile(fs, map[string]any{"error": "서버가 Douve에 접속해 있지 않습니다"})
		<-fs.wdone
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
			d := msg.str("d")
			fs.upWait(b64Len(d))
			s.sendAgent(fs.nodeID, proto.File{Type: proto.FileChunk, SID: fs.sid, Data: d})
		case "end":
			s.sendAgent(fs.nodeID, proto.File{Type: proto.FileEnd, SID: fs.sid})
		}
	}
	s.files.mu.Lock()
	done := fs.done
	s.files.mu.Unlock()
	if !done {
		s.sendAgent(fs.nodeID, proto.File{Type: proto.FileCancel, SID: fs.sid})
		s.finishFile(fs, map[string]any{"error": "브라우저 연결이 끊겼습니다"})
	}
	<-fs.wdone
}

func (s *Server) fileFromAgent(nodeID int64, raw []byte) bool {
	var m proto.File
	if json.Unmarshal(raw, &m) != nil || !strings.HasPrefix(m.Type, "file_") {
		return false
	}
	s.files.mu.Lock()
	fs := s.files.sessions[m.SID]
	s.files.mu.Unlock()
	if fs == nil || fs.nodeID != nodeID { // 다른 노드의 전송에 끼어들 수 없다
		return true
	}
	switch m.Type {
	case proto.FileReady:
		if n := m.AckEvery; n > 0 { // 새 Agent: 그 간격으로 알려 주므로 창을 좁힌다
			fs.upUpdate(func() { fs.upWindow = 4 * n })
		}
		fs.send(map[string]string{"t": "ready"}, 0)
	case proto.FileAck:
		n := m.Bytes
		fs.upUpdate(func() { fs.upAcked = max(fs.upAcked, n) })
		fs.send(map[string]any{"t": "ack", "n": n}, 0)
	case proto.FileData:
		if fs.op == "get" {
			fs.send(map[string]string{"t": "data", "d": m.Data}, max(b64Len(m.Data), 1))
		}
	case proto.FileDone:
		s.finishFile(fs, map[string]any{"size": m.Size, "sha256": store.Clip(m.SHA256, 64)})
	case proto.FileError:
		s.finishFile(fs, map[string]any{"error": store.Clip(m.Error, 300)})
	}
	return true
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
	fs.upUpdate(func() { fs.upStop = true })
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
	fs.send(result, 0)
	fs.closeOut()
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
	s.onAgentTyped("file_", s.fileFromAgent)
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
