package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/hub/term"
	"github.com/5sick/douve/internal/termauth"
)

// 웹 터미널 중계 (/api/terminal/ws). 브라우저 ⇄ Hub ⇄ Agent(기존 WebSocket에 다중화).
//  1. /api/terminal/options → 사용자가 패스키로 "이 서버·계정·시각·1회용 값"에 서명
//  2. /api/terminal/ticket (60초) → 티켓 + 세션 쿠키 + Origin으로 이 WebSocket에 접속 → Agent에 term_open
//     (서명을 실어 보내고, Agent가 신뢰 목록으로 직접 확인한 뒤에만 셸을 띄운다)
//  3. 출력은 asciicast로 녹화(입력은 기록하지 않음), 열기·닫기는 감사 로그.
//  4. 끊겨도 이어서: 사용자가 닫지 않았는데 브라우저 연결이 끊기면(절전·와이파이) 셸은 그대로 두고 10분 기다린다.
//     같은 로그인 세션의 브라우저가 열 때 받은 재접속 토큰으로 다시 붙는다 (/api/terminal/ws?sid=&resume=&from=).
//     Hub는 최근 출력 256KB를 바이트 위치와 함께 갖고 있다가, 브라우저가 받은 위치(from) 뒤부터 다시 보낸다.
//     (Hub는 원래 중계하는 세션에 입력을 넣을 수 있으므로 — SECURITY.md — Agent 쪽 확인은 더하지 않는다.)
//
// 브라우저 메시지: {"t":"in","d":b64} {"t":"resize","c":열,"r":행} {"t":"close"} (사용자가 닫음) {"t":"cwd"} (지금 폴더)
// Hub→브라우저:    {"t":"opened","sid":…,"resume":토큰} {"t":"resumed","from":n} {"t":"out","d":b64}
//                  {"t":"exit","code":n,"error":"…"}

const termTailMax = 256 << 10

var termResumeWindow = 10 * time.Minute // 시험에서 줄인다

// ticket은 패스키 서명을 받고 WebSocket 접속에 쓰는 1회용 값의 내용이다 (터미널·파일 공통).
type ticket struct {
	NodeID   int64              `json:"node_id"`
	NodeName string             `json:"node_name"`
	User     string             `json:"user"`
	UserID   int64              `json:"user_id"`
	Cols     int                `json:"cols,omitempty"`
	Rows     int                `json:"rows,omitempty"`
	TS       int64              `json:"ts"`
	Nonce    string             `json:"nonce"`
	Op       string             `json:"op,omitempty"` // 파일: put | get
	Path     string             `json:"path,omitempty"`
	Size     int64              `json:"size,omitempty"`
	SHA256   string             `json:"sha256,omitempty"`
	Action   string             `json:"action,omitempty"`
	Check    string             `json:"check,omitempty"`   // 점검표 고치기 항목
	Project  string             `json:"project,omitempty"` // 앱(compose 프로젝트)
	Owner    string             `json:"owner,omitempty"`   // 계정(rootless Podman) 앱의 계정
	Name     string             `json:"name,omitempty"`    // 보관함 값 이름
	Epk      string             `json:"epk,omitempty"`     // 값 보기 결과를 받을 브라우저 임시 공개키
	To       string             `json:"to,omitempty"`      // 보관함 값 복사: 새 이름
	SID      string             `json:"sid,omitempty"`     // 원격 화면: Agent가 서명을 확인해 둔 접속
	Keys     []string           `json:"keys,omitempty"`    // 가져올 환경 변수 키 (되돌리기: 서비스)
	JobID    int64              `json:"job_id,omitempty"`  // 되돌리기: 백업
	Created  int64              `json:"created,omitempty"` // 되돌리기: 사본을 만든 시각
	Host     bool               `json:"host,omitempty"`    // 되돌리기: 서버 경로도
	Safety   bool               `json:"safety,omitempty"`  // 되돌리기: 먼저 지금 상태를 백업
	Nodes    []int64            `json:"nodes,omitempty"`   // Agent 업데이트 승인: 대상 서버
	Auth     *termauth.OpenAuth `json:"auth,omitempty"`
}

type termSession struct {
	sid, nodeName, user, ip, recName string
	nodeID, userID                   int64
	browser                          *websocket.Conn
	startedAt                        int64
	started                          time.Time

	mu       sync.Mutex // 아래 (Agent 고루틴과 브라우저 고루틴이 같이 쓴다)
	rec      *term.Recorder
	outBytes int
	opened   bool
	done     bool // termRelay.mu로 보호
	email    string
	resumes  int

	resume   [32]byte    // SHA-256(재접속 토큰)
	bind     [32]byte    // 로그인 세션 (같은 로그인 세션만 다시 붙는다)
	tail     []byte      // 최근 출력
	detached *time.Timer // 브라우저가 끊긴 동안: 10분 뒤 닫기
}

// send는 지금 붙어 있는 브라우저에 보낸다 (끊겨 있으면 버린다 — 출력은 tail에 남는다).
func (ts *termSession) send(v any) {
	ts.mu.Lock()
	c := ts.browser
	ts.mu.Unlock()
	sendWS(c, v)
}

// loginBinding은 요청의 로그인 세션을 나타낸다 (세션 쿠키, 없으면 Tailscale 신원).
func loginBinding(r *http.Request, sess *store.Session) [32]byte {
	if tok := sessionToken(r); tok != "" {
		return sha256.Sum256([]byte("cookie:" + tok))
	}
	return sha256.Sum256([]byte("user:" + strconv.FormatInt(sess.UserID, 10) + ":" + sess.AuthMethod))
}

type termRecord struct {
	sid        string
	nodeID     int64
	email      string
	start, end int64 // end 0 = 진행 중
}

type termRelay struct {
	mu       sync.Mutex
	sessions map[string]*termSession
	tokens   map[string]string // sid → 재접속 토큰 (열리면 브라우저에 한 번 주고 지운다)
	history  []termRecord      // 최근 500개 (보안 감시: 그 시각에 누가 터미널을 쓰고 있었나)
}

var recNameRe = regexp.MustCompile(`^(\d{8})-(\d{6})-([a-z0-9-]+)-([a-z0-9-]+)-([A-Za-z0-9_-]+)\.cast$`)

func (s *Server) recordingsDir() string {
	return filepath.Join(filepath.Dir(s.cfg.DatabasePath), "recordings")
}

// slug: 파일 이름에 넣을 수 있게 영문 소문자·숫자·하이픈만
func slug(v string) string {
	var out []byte
	for i := 0; i < len(v) && len(out) < 32; i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case len(out) > 0 && out[len(out)-1] != '-':
			out = append(out, '-')
		}
	}
	if len(out) == 0 {
		return "x"
	}
	return string(out)
}

func sendWS(c *websocket.Conn, v any) {
	if c == nil {
		return
	}
	b, _ := json.Marshal(v)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = c.Write(ctx, websocket.MessageText, b)
}

// acceptTicket은 브라우저 WebSocket을 받고 Origin·로그인·티켓·권한을 확인한다. 실패하면 이유를 보내고 끊는다.
func (s *Server) acceptTicket(w http.ResponseWriter, r *http.Request, kind string, reject func(c *websocket.Conn, why string)) (*websocket.Conn, *ticket, *store.Session) {
	// Origin은 아래에서 Hub 주소와 정확히 같은지 직접 확인한다 (CSRF: 다른 사이트가 쿠키로 열지 못하게)
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return nil, nil, nil
	}
	c.SetReadLimit(1 << 20)
	now := s.now()
	if r.Header.Get("Origin") != s.cfg.Origin() {
		reject(c, "잘못된 요청 출처")
		return nil, nil, nil
	}
	sess := s.currentSession(r, now)
	if sess == nil {
		reject(c, "로그인이 필요합니다")
		return nil, nil, nil
	}
	raw, err := s.db.TakePending(r.URL.Query().Get("ticket"), kind, now)
	var t ticket
	if err != nil || json.Unmarshal([]byte(raw), &t) != nil {
		reject(c, map[string]string{"term": "터미널 티켓이 없거나 만료되었습니다. 다시 여세요", "desk": "티켓이 없거나 만료되었습니다. 다시 여세요",
			"file": "티켓이 없거나 만료되었습니다. 다시 시도하세요"}[kind])
		return nil, nil, nil
	}
	if t.UserID != sess.UserID {
		reject(c, "다른 사용자의 티켓입니다")
		return nil, nil, nil
	}
	// 티켓을 받은 뒤 권한이 바뀌었을 수 있다
	if a := s.access(sess); !a.Node(t.NodeID) && (kind == "file" || !loginMatches(a, t.NodeID, t.User)) {
		reject(c, "이 서버의 권한이 없습니다")
		return nil, nil, nil
	}
	return c, &t, sess
}

func termReject(c *websocket.Conn, why string) {
	sendWS(c, map[string]any{"t": "exit", "code": -1, "error": why})
	c.Close(websocket.StatusPolicyViolation, "rejected")
}

func (s *Server) terminalWS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("resume") != "" {
		s.terminalResume(w, r)
		return
	}
	reject := termReject
	c, t, sess := s.acceptTicket(w, r, "term", reject)
	if c == nil {
		return
	}
	defer c.CloseNow()
	now := s.now()
	ts := &termSession{sid: store.RandomToken(12), nodeID: t.NodeID, nodeName: t.NodeName, user: t.User,
		userID: sess.UserID, ip: s.clientIP(r), browser: c, startedAt: now, started: time.Now(), bind: loginBinding(r, sess)}
	resumeToken := store.RandomToken(32)
	ts.resume = sha256.Sum256([]byte(resumeToken))
	cols, rows := t.Cols, t.Rows
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	ts.recName = time.Unix(now, 0).UTC().Format("20060102-150405") + "-" + slug(ts.nodeName) + "-" + slug(ts.user) + "-" + ts.sid + ".cast"
	if ts.rec = term.NewRecorder(filepath.Join(s.recordingsDir(), ts.recName), cols, rows, now, ts.nodeName+" "+ts.user); ts.rec == nil {
		s.log.Warn("터미널 녹화 파일을 만들 수 없음: " + ts.recName)
	}
	u, _ := store.FindUserByID(s.db, sess.UserID)
	ts.email = u.Email
	s.writeRecMeta(ts, 0, 0, "") // 누가 열었는지는 처음부터 (Hub가 죽어도 남게)
	s.terms.mu.Lock()
	s.terms.sessions[ts.sid] = ts
	s.terms.tokens[ts.sid] = resumeToken // term_opened 때 브라우저에 준다
	s.terms.history = append(s.terms.history, termRecord{ts.sid, ts.nodeID, u.Email, now, 0})
	if len(s.terms.history) > 500 {
		s.terms.history = s.terms.history[len(s.terms.history)-500:]
	}
	s.terms.mu.Unlock()

	// 사용자의 패스키 서명 (Agent가 신뢰 목록으로 직접 확인한 뒤에만 셸을 띄운다)
	if !s.sendAgent(ts.nodeID, map[string]any{"type": "term_open", "sid": ts.sid, "user": ts.user, "cols": cols,
		"rows": rows, "auth": t.Auth}) {
		s.finishTerm(ts, -1, "서버가 Douve에 접속해 있지 않습니다")
		return
	}
	s.audit(uid(ts.userID), "terminal_opened", ts.ip, ts.nodeName+" "+ts.user+" "+ts.sid, now)
	timer := time.AfterFunc(15*time.Second, func() {
		ts.mu.Lock()
		opened := ts.opened
		ts.mu.Unlock()
		if !opened {
			s.finishTerm(ts, -1, "서버에서 터미널이 열리지 않았습니다 (시간 초과)")
		}
	})
	defer timer.Stop()
	s.termBrowserGone(ts, c, s.termReadLoop(ts, c))
}

// termReadLoop는 브라우저 입력을 Agent에 넘긴다. 사용자가 닫았으면(close) true.
func (s *Server) termReadLoop(ts *termSession, c *websocket.Conn) bool {
	for {
		typ, data, err := c.Read(context.Background())
		if err != nil {
			return false
		}
		if typ != websocket.MessageText || len(data) > 128<<10 {
			continue
		}
		var m obj
		if json.Unmarshal(data, &m) != nil || m == nil {
			continue
		}
		out := map[string]any{"sid": ts.sid}
		switch m.str("t") {
		case "in":
			out["type"], out["data"] = "term_in", m.str("d")
		case "resize":
			cl, rw := min(max(m.intOr("c", 80), 1), 1000), min(max(m.intOr("r", 24), 1), 1000)
			out["type"], out["cols"], out["rows"] = "term_resize", cl, rw
			ts.mu.Lock()
			ts.rec.Resize(cl, rw, time.Since(ts.started).Seconds())
			ts.mu.Unlock()
		case "close":
			return true
		case "cwd": // 지금 셸 폴더 (파일 올리기·내려받기 기본 폴더)
			out["type"] = "term_cwd"
		default:
			continue
		}
		s.sendAgent(ts.nodeID, out)
	}
}

// termBrowserGone: 사용자가 닫았으면 세션을 끝내고, 그냥 끊겼으면 10분 동안 다시 붙기를 기다린다.
func (s *Server) termBrowserGone(ts *termSession, c *websocket.Conn, userClosed bool) {
	s.terms.mu.Lock()
	done := ts.done
	s.terms.mu.Unlock()
	if done {
		return
	}
	ts.mu.Lock()
	if ts.browser != c { // 다른 브라우저(새로 고침한 탭 등)가 이어받았다
		ts.mu.Unlock()
		return
	}
	if userClosed {
		ts.mu.Unlock()
		s.sendAgent(ts.nodeID, map[string]any{"type": "term_close", "sid": ts.sid})
		s.finishTerm(ts, 0, "")
		return
	}
	ts.browser = nil
	if ts.detached != nil {
		ts.detached.Stop()
	}
	ts.detached = time.AfterFunc(termResumeWindow, func() {
		ts.mu.Lock()
		gone := ts.browser == nil
		ts.mu.Unlock()
		if gone {
			s.sendAgent(ts.nodeID, map[string]any{"type": "term_close", "sid": ts.sid})
			s.finishTerm(ts, 0, "끊긴 뒤 10분 동안 다시 연결하지 않아 닫았습니다")
		}
	})
	ts.mu.Unlock()
}

// terminalResume: 끊긴 세션에 다시 붙는다 (같은 사용자·같은 로그인 세션·재접속 토큰).
func (s *Server) terminalResume(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // Origin은 아래에서 직접
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(1 << 20)
	now := s.now()
	q := r.URL.Query()
	if r.Header.Get("Origin") != s.cfg.Origin() {
		termReject(c, "잘못된 요청 출처")
		return
	}
	sess := s.currentSession(r, now)
	if sess == nil {
		termReject(c, "로그인이 필요합니다")
		return
	}
	s.terms.mu.Lock()
	ts := s.terms.sessions[q.Get("sid")]
	s.terms.mu.Unlock()
	h := sha256.Sum256([]byte(q.Get("resume")))
	bind := loginBinding(r, sess)
	if ts == nil || ts.userID != sess.UserID || subtle.ConstantTimeCompare(h[:], ts.resume[:]) != 1 ||
		subtle.ConstantTimeCompare(bind[:], ts.bind[:]) != 1 || !s.mayResume(s.access(sess), ts.nodeID, ts.user) {
		termReject(c, "다시 연결할 수 없습니다 (세션이 끝났거나 다른 로그인입니다)")
		return
	}
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	ts.mu.Lock()
	old := ts.browser
	ts.browser = c
	if ts.detached != nil {
		ts.detached.Stop()
		ts.detached = nil
	}
	// 받은 위치 뒤부터 다시 보낸다. 다 보낼 때까지 잠가 두어 새 출력이 앞질러 가지 않게 한다.
	total := int64(ts.outBytes)
	start := total - int64(len(ts.tail))
	from = min(max(from, start), total)
	sendWS(c, map[string]any{"t": "resumed", "from": from, "sid": ts.sid})
	for rest := ts.tail[from-start:]; len(rest) > 0; {
		n := min(len(rest), 32<<10)
		sendWS(c, map[string]string{"t": "out", "d": base64.StdEncoding.EncodeToString(rest[:n])})
		rest = rest[n:]
	}
	ts.mu.Unlock()
	if old != nil {
		old.Close(websocket.StatusNormalClosure, "taken over")
	}
	ts.mu.Lock()
	ts.resumes++
	ts.mu.Unlock()
	s.audit(uid(ts.userID), "terminal_resumed", s.clientIP(r), ts.nodeName+" "+ts.user+" "+ts.sid, now)
	s.termBrowserGone(ts, c, s.termReadLoop(ts, c))
}

// Agent에서 온 term_opened / term_out / term_exit
func (s *Server) termFromAgent(nodeID int64, msg obj, _ []byte) any {
	s.terms.mu.Lock()
	ts := s.terms.sessions[msg.str("sid")]
	s.terms.mu.Unlock()
	// 다른 노드의 세션에 끼어들 수 없도록 노드 일치 확인
	if ts == nil || ts.nodeID != nodeID {
		return nil
	}
	switch msg.str("type") {
	case "term_opened":
		s.terms.mu.Lock()
		tok := s.terms.tokens[ts.sid]
		delete(s.terms.tokens, ts.sid)
		s.terms.mu.Unlock()
		ts.mu.Lock()
		ts.opened = true
		ts.mu.Unlock()
		ts.send(map[string]string{"t": "opened", "sid": ts.sid, "resume": tok})
	case "term_out":
		d := msg.str("data")
		raw, err := base64.StdEncoding.DecodeString(d) // Agent는 표준 base64를 쓴다
		if err != nil {
			return nil
		}
		ts.mu.Lock()
		ts.outBytes += len(raw)
		ts.rec.Output(raw, time.Since(ts.started).Seconds())
		ts.tail = append(ts.tail, raw...)
		if over := len(ts.tail) - termTailMax; over > 0 {
			ts.tail = append(ts.tail[:0:0], ts.tail[over:]...)
		}
		c := ts.browser
		sendWS(c, map[string]string{"t": "out", "d": d}) // 잠근 채로: 다시 붙을 때 보내는 앞부분과 순서가 섞이지 않게
		ts.mu.Unlock()
	case "term_cwd":
		ts.send(map[string]string{"t": "cwd", "path": store.Clip(msg.str("path"), 4096)})
	case "term_exit":
		s.finishTerm(ts, msg.intOr("code", 0), msg.str("error"))
	}
	return nil
}

func (s *Server) finishTerm(ts *termSession, code int, why string) {
	s.terms.mu.Lock()
	if ts.done {
		s.terms.mu.Unlock()
		return
	}
	ts.done = true
	delete(s.terms.sessions, ts.sid)
	delete(s.terms.tokens, ts.sid)
	now := s.now()
	for i := range s.terms.history {
		if s.terms.history[i].sid == ts.sid {
			s.terms.history[i].end = now
		}
	}
	s.terms.mu.Unlock()
	ts.mu.Lock()
	detail := ts.nodeName + " " + ts.user + " " + ts.sid + " " + itoa(now-ts.startedAt) + "초 " + itoa(int64(ts.outBytes)) + "B"
	ts.rec.Close()
	ts.rec = nil
	ts.tail = nil
	if ts.detached != nil {
		ts.detached.Stop()
	}
	c := ts.browser
	ts.mu.Unlock()
	if why != "" {
		detail += " (" + why + ")"
	}
	s.writeRecMeta(ts, now, code, why)
	s.audit(uid(ts.userID), "terminal_closed", ts.ip, detail, now)
	if c != nil {
		sendWS(c, map[string]any{"t": "exit", "code": code, "error": why})
		go c.Close(websocket.StatusNormalClosure, "closed")
	}
}

func (s *Server) termNodeDisconnected(nodeID int64) {
	s.terms.mu.Lock()
	var victims []*termSession
	for _, ts := range s.terms.sessions {
		if ts.nodeID == nodeID {
			victims = append(victims, ts)
		}
	}
	s.terms.mu.Unlock()
	for _, ts := range victims {
		s.finishTerm(ts, -1, "서버와의 연결이 끊겼습니다")
	}
}

func (s *Server) termActive() int {
	s.terms.mu.Lock()
	defer s.terms.mu.Unlock()
	return len(s.terms.sessions)
}

// userForSid·userActiveAt: 보안 감시용 (세션 ID → 사용자, 그 시각 전후로 노드에서 터미널을 쓰던 사용자)
func (s *Server) userForSid(sid string) string {
	s.terms.mu.Lock()
	defer s.terms.mu.Unlock()
	for _, r := range s.terms.history {
		if r.sid == sid {
			return r.email
		}
	}
	return ""
}

func (s *Server) userActiveAt(nodeID, at int64) string {
	s.terms.mu.Lock()
	defer s.terms.mu.Unlock()
	for _, r := range s.terms.history {
		// 열기 1분 전 ~ 닫은 뒤 2분 (로그·파일 감시 지연 고려)
		if r.nodeID == nodeID && at >= r.start-60 && (r.end == 0 || at <= r.end+120) {
			return r.email
		}
	}
	return ""
}

func (s *Server) purgeRecordings(before int64) {
	entries, _ := os.ReadDir(s.recordingsDir())
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".cast" {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Unix() < before {
			_ = os.Remove(filepath.Join(s.recordingsDir(), e.Name()))
			_ = os.Remove(filepath.Join(s.recordingsDir(), e.Name()+".json"))
		}
	}
}

// terminalUsers: Agent가 인벤토리로 보고한 터미널 허용 계정
func (s *Server) terminalUsers(nodeID int64) []string {
	var inv struct {
		Users []string `json:"terminal_users"`
	}
	raw := s.live.Inventory(nodeID)
	if raw == nil || json.Unmarshal(raw, &inv) != nil || inv.Users == nil {
		return []string{}
	}
	return inv.Users
}

// terminalUserAllowed: Agent가 인벤토리로 보고한 터미널 허용 계정인가
func (s *Server) terminalUserAllowed(nodeID int64, user string) bool {
	var inv struct {
		Users []any `json:"terminal_users"`
	}
	raw := s.live.Inventory(nodeID)
	if raw == nil || json.Unmarshal(raw, &inv) != nil {
		return false
	}
	for _, u := range inv.Users {
		if u == user {
			return true
		}
	}
	return false
}

// loginMatches: 일반 사용자가 관리자에게 받은 서버 계정인가
func loginMatches(a store.Access, nodeID int64, user string) bool {
	return user != "" && a.Logins[nodeID] == user
}

func (s *Server) mayResume(a store.Access, nodeID int64, user string) bool {
	return a.Node(nodeID) || loginMatches(a, nodeID, user)
}

// canEnter: 그 서버에 그 계정으로 들어가도 되는 사람인가. 운영자 이상은 Agent가 알려 준 계정(sudo 권한 있는 계정),
// 일반 사용자는 관리자가 정해 준 자기 계정 하나. Agent가 패스키 서명으로 다시 확인한다 (termauth).
func (s *Server) canEnter(a store.Access, nodeID int64, user string) bool {
	if a.Node(nodeID) {
		return s.terminalUserAllowed(nodeID, user)
	}
	return loginMatches(a, nodeID, user)
}

// signTarget는 터미널·파일 열기 요청의 공통 확인이다: 기능 켜짐, 서버 권한·접속. 계정은 부르는 쪽이 확인한다.
func (s *Server) signTarget(w http.ResponseWriter, r *req, b obj) (store.Node, bool) {
	if !s.settings.Features().Terminal {
		writeError(w, 403, "웹 터미널이 꺼져 있습니다 (설정 → 기능)")
		return store.Node{}, false
	}
	if b == nil {
		writeError(w, 400, "JSON 본문이 필요합니다")
		return store.Node{}, false
	}
	id := b.int("node_id")
	var n store.Node
	var err error = store.ErrNotFound
	if r.Access.Node(id) || r.Access.Logins[id] != "" {
		n, err = store.FindNode(s.db, id)
	}
	if err != nil {
		writeError(w, 404, "노드를 찾을 수 없습니다")
		return n, false
	}
	if !s.connected(n.ID) {
		writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
		return n, false
	}
	return n, true
}

// trustedCreds: 이 서버가 믿는 내 패스키. 없으면 응답을 쓰고 nil.
func (s *Server) trustedCreds(w http.ResponseWriter, r *req, nodeID int64) []map[string]string {
	// Tailscale·Google로만 로그인한 사람: 서버가 확인할 패스키 서명이 필요하다
	if mine, _ := store.ListPasskeys(s.db, r.Session.UserID); len(mine) == 0 {
		writeError(w, 409, "passkey_required")
		return nil
	}
	creds := s.allowCredentials(r.Session.UserID, trustKeyIDs(s.trustState().snapshot, false, nodeID))
	if len(creds) == 0 {
		writeError(w, 409, "term_trust_missing")
		return nil
	}
	return creds
}

// takeSigned: options에서 저장한 요청을 꺼내 서명을 확인하고 Agent에 보낼 서명(auth)을 붙인다.
func (s *Server) takeSigned(w http.ResponseWriter, r *req, kind string, challenge func(t *ticket) []byte, label string) *ticket {
	b := body(r)
	if b == nil {
		writeError(w, 400, "JSON 본문이 필요합니다")
		return nil
	}
	raw, err := s.db.TakePending(b.str("pending"), kind, r.Now)
	var t ticket
	if err != nil || json.Unmarshal([]byte(raw), &t) != nil || t.UserID != r.Session.UserID {
		writeError(w, 400, "만료된 요청입니다. 다시 시도하세요")
		return nil
	}
	// 일반 사용자는 자기 계정으로 들어가는 요청(터미널·원격 화면·ssh)만
	entering := kind == "termauth" || kind == "deskauth" || kind == "sshauth"
	if !r.Access.Node(t.NodeID) && !(entering && loginMatches(r.Access, t.NodeID, t.User)) {
		writeError(w, 404, "노드를 찾을 수 없습니다")
		return nil
	}
	a := s.verifySigned(w, r, b.obj("credential"), challenge(&t), nil, "내 패스키가 아닙니다", label)
	if a == nil {
		return nil
	}
	t.Auth = &termauth.OpenAuth{TS: t.TS, Nonce: t.Nonce, Assertion: *a}
	return &t
}

func (s *Server) terminalRoutes() {
	_ = os.MkdirAll(s.recordingsDir(), 0o700)
	_ = os.Chmod(s.recordingsDir(), 0o700)
	s.onAgent("term_", s.termFromAgent)
	s.onDisconnect = append(s.onDisconnect, s.termNodeDisconnected)
	s.mux.HandleFunc("GET /api/terminal/ws", s.terminalWS)

	// 1) 서명할 문장(서버, 계정, 시각, 1회용 값)을 challenge로. Agent가 이 서명을 신뢰 목록으로 직접
	//    확인하므로, 이 서버가 믿는 내 패스키만 고르게 한다.
	s.route("POST /api/terminal/options", Enter, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		n, okN := s.signTarget(w, r, b)
		if !okN {
			return
		}
		user := b.str("user")
		if !s.canEnter(r.Access, n.ID, user) {
			writeError(w, 403, "이 서버에서 터미널을 열 수 없는 계정입니다")
			return
		}
		creds := s.trustedCreds(w, r, n.ID)
		if creds == nil {
			return
		}
		t := ticket{NodeID: n.ID, NodeName: n.Name, User: user, UserID: r.Session.UserID,
			Cols: min(max(b.intOr("cols", 80), 10), 1000), Rows: min(max(b.intOr("rows", 24), 3), 500),
			TS: r.Now, Nonce: store.RandomToken(18)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "termauth", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.OpenStatement(n.ID, user, r.Now, t.Nonce)), 60000, creds)})
	})

	// 2) 패스키 서명 확인 → 1회용 티켓. 서명은 티켓에 담겨 Agent에 그대로 전달된다.
	s.route("POST /api/terminal/ticket", Enter, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if !s.settings.Features().Terminal {
			writeError(w, 403, "웹 터미널이 꺼져 있습니다 (설정 → 기능)")
			return
		}
		t := s.takeSigned(w, r, "termauth", func(t *ticket) []byte {
			return sha256Sum(termauth.OpenStatement(t.NodeID, t.User, t.TS, t.Nonce))
		}, "terminal")
		if t == nil {
			return
		}
		_ = s.db.MarkReauth(sessionToken(r.Request), r.Now)
		p, _ := json.Marshal(t)
		tk, err := store.PutPending(s.db, "term", string(p), 60, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"ticket": tk})
	})

	s.recordingRoutes()
}
