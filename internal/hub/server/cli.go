package server

// 명령줄 도구(douve) 연결과 douve ssh (docs/douve-ssh.md).
//
// 연결(한 번): douve login → Hub가 코드를 준다 → 로그인된 브라우저에서 그 코드를 확인하고 승인(패스키 재확인)
//   → CLI가 토큰을 받는다. 토큰으로는 "접속 요청"만 만들 수 있다.
// 접속(매번): CLI가 임시 공개키로 요청 → 브라우저에서 서버·계정·키 지문을 보고 패스키 서명
//   → Hub가 서명을 Agent에 넘김 → Agent가 신뢰 목록으로 직접 확인하고 이 접속 전용 sshd -i를 통로에 잇는다.
// Hub는 SSH 바이트만 잇는다. 호스트 키를 고정한 뒤의 접속은 Hub가 내용을 보거나 끼어들 수 없다.
// 못 막는 것: 승인 화면은 Hub가 내주므로, 장악된 Hub는 화면에 다른 지문을 보여 주고 자기 키에 서명받을 수 있다.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/version"
)

const (
	cliLoginTTL   = 600 // 초
	sshRequestTTL = 180
	sshMaxPerNode = 8
	cliMaxPending = 200
)

type cliLogin struct {
	poll, code, name, ip string
	created              int64
	userID               int64 // 승인한 사람 (0이면 아직)
}

type sshRequest struct {
	id       string
	userID   int64
	nodeID   int64
	nodeName string
	user     string
	key      string
	ip       string
	created  int64
	auth     *termauth.OpenAuth
	approved chan struct{} // 승인되면 닫힌다
	used     bool
	errc     chan string // Agent의 거부 이유
}

type cliState struct {
	mu     sync.Mutex
	logins map[string]*cliLogin   // poll → 진행 중인 연결
	reqs   map[string]*sshRequest // id → 접속 요청
	open   map[int64]int          // 서버별 열린 ssh 접속 수
	sums   sync.Map               // 내려받기 파일 이름 → cliSum
}

func (c *cliState) sweep(now int64) {
	for k, l := range c.logins {
		if now-l.created > cliLoginTTL {
			delete(c.logins, k)
		}
	}
	for k, r := range c.reqs {
		if now-r.created > sshRequestTTL {
			delete(c.reqs, k)
		}
	}
}

// userCode는 사람이 화면과 터미널에서 견줘 볼 코드다 (헷갈리는 글자 없음, 40비트).
func userCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	out := make([]byte, 0, 9)
	for i, v := range b {
		if i == 4 {
			out = append(out, '-')
		}
		out = append(out, alphabet[int(v)%len(alphabet)])
	}
	return string(out)
}

func readJSON(r *http.Request) obj {
	var o obj
	if json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<16)).Decode(&o) != nil {
		return nil
	}
	return o
}

// cliUser는 Authorization: Bearer 토큰의 사용자와 권한이다. 쿠키는 보지 않는다 (브라우저에서 온 요청이 아니다).
func (s *Server) cliUser(w http.ResponseWriter, r *http.Request) (store.User, store.Access, bool) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var u store.User
	if found && token != "" {
		if t, err := store.FindCLIToken(s.db, token, s.now()); err == nil {
			u, err = store.FindUserByID(s.db, t.UserID)
			if err == nil {
				a := s.access(&store.Session{UserID: u.ID, Email: u.Email})
				if a.CanEnter() {
					return u, a, true
				}
			}
		}
	}
	writeError(w, 401, "douve login을 다시 하세요 (토큰이 없거나 지워졌습니다)")
	return u, store.Access{}, false
}

// cliFiles는 Hub가 내려 주는 명령줄 도구 파일 이름이다 (agent_dir/cli, make upgrade가 넣는다).
var cliFiles = []string{"douve-linux-amd64", "douve-linux-arm64", "douve-darwin-arm64", "douve-darwin-amd64", "douve-windows-amd64.exe"}

type cliSum struct {
	mod  time.Time
	size int64
	sum  string
}

// cliDownloads는 지금 내려받을 수 있는 파일과 SHA-256이다 (파일이 바뀔 때만 다시 계산).
func (s *Server) cliDownloads() []any {
	out := []any{}
	for _, name := range cliFiles {
		path := filepath.Join(s.cfg.AgentDir, "cli", name)
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		c, _ := s.cli.sums.Load(name)
		cs, _ := c.(cliSum)
		if cs.sum == "" || !cs.mod.Equal(st.ModTime()) || cs.size != st.Size() {
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				continue
			}
			cs = cliSum{st.ModTime(), st.Size(), hex.EncodeToString(h.Sum(nil))}
			s.cli.sums.Store(name, cs)
		}
		out = append(out, map[string]any{"name": name, "url": "/dl/cli/" + name, "size": st.Size(), "sha256": cs.sum})
	}
	return out
}

func (s *Server) cliRoutes() {
	// 명령줄 도구 내려받기. 공개 프로그램이라 로그인 없이 준다 (Agent 파일 /dl/과 같다).
	s.mux.HandleFunc("GET /dl/cli/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		if !slices.Contains(cliFiles, name) {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(filepath.Join(s.cfg.AgentDir, "cli", name))
		var st os.FileInfo
		if err == nil {
			defer f.Close()
			st, err = f.Stat()
		}
		if err != nil || !st.Mode().IsRegular() {
			writeError(w, 404, "이 Hub에는 명령줄 도구 파일이 없습니다 (릴리스에서 받으세요)")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "", st.ModTime(), f)
	})
	s.route("GET /api/cli/downloads", Login, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]any{"files": s.cliDownloads(), "version": version.Version, "hub": s.cfg.PublicURL})
	})

	s.cli.logins, s.cli.reqs, s.cli.open = map[string]*cliLogin{}, map[string]*sshRequest{}, map[int64]int{}
	s.onAgent("ssh_", s.sshFromAgent)
	for p, f := range map[string]string{"/cli": "approve.html", "/ssh-approve": "approve.html"} {
		s.mux.Handle("GET "+p, page(f, false))
	}
	s.mux.Handle("GET /static/approve.js", page("approve.js", false))

	// ---- 연결 (douve login) ----
	s.route("POST /api/cli/login/start", Public, limitCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		l := &cliLogin{poll: store.RandomToken(32), code: userCode(), name: store.Clip(b.str("name"), 64),
			ip: s.clientIP(r.Request), created: r.Now}
		s.cli.mu.Lock()
		s.cli.sweep(r.Now)
		full := len(s.cli.logins) >= cliMaxPending
		if !full {
			s.cli.logins[l.poll] = l
		}
		s.cli.mu.Unlock()
		if full {
			writeError(w, 429, "잠시 후 다시 시도하세요")
			return
		}
		writeJSON(w, 200, map[string]any{"poll": l.poll, "code": l.code, "url": s.cfg.PublicURL + "/cli?code=" + l.code, "expires_in": cliLoginTTL})
	})
	findLogin := func(code string, now int64) *cliLogin { // mu를 잡고 부른다
		s.cli.sweep(now)
		for _, l := range s.cli.logins {
			if l.code == code && l.userID == 0 {
				return l
			}
		}
		return nil
	}
	s.route("GET /api/cli/login/info", Enter, 0, func(w http.ResponseWriter, r *req) {
		s.cli.mu.Lock()
		l := findLogin(strings.ToUpper(r.URL.Query().Get("code")), r.Now)
		var out map[string]any
		if l != nil {
			out = map[string]any{"name": l.name, "ip": l.ip, "age": r.Now - l.created}
		}
		s.cli.mu.Unlock()
		if out == nil {
			writeError(w, 404, "없거나 만료된 코드입니다. 터미널에서 douve login을 다시 실행하세요")
			return
		}
		writeJSON(w, 200, out)
	})
	s.route("POST /api/cli/login/approve", Enter, sameOriginCheck|reauthCheck|limitCheck, func(w http.ResponseWriter, r *req) {
		code := strings.ToUpper(body(r).str("code"))
		s.cli.mu.Lock()
		l := findLogin(code, r.Now)
		name := ""
		if l != nil {
			l.userID = r.Session.UserID
			name = l.name
		}
		s.cli.mu.Unlock()
		if l == nil {
			writeError(w, 404, "없거나 만료된 코드입니다. 터미널에서 douve login을 다시 실행하세요")
			return
		}
		s.audit(uid(r.Session.UserID), "cli_login_approved", s.clientIP(r.Request), name, r.Now)
		ok(w)
	})
	s.route("POST /api/cli/login/poll", Public, 0, func(w http.ResponseWriter, r *req) {
		poll := body(r).str("poll")
		s.cli.mu.Lock()
		s.cli.sweep(r.Now)
		l := s.cli.logins[poll]
		var userID int64
		if l != nil && l.userID != 0 {
			userID = l.userID
			delete(s.cli.logins, poll)
		}
		s.cli.mu.Unlock()
		switch {
		case l == nil:
			writeError(w, 404, "만료되었습니다. douve login을 다시 실행하세요")
		case userID == 0:
			writeJSON(w, 200, map[string]any{"status": "pending"})
		default:
			u, err := store.FindUserByID(s.db, userID)
			var token string
			if err == nil {
				token, err = store.CreateCLIToken(s.db, userID, l.name, r.Now)
			}
			if err != nil {
				writeError(w, 500, "서버 오류")
				return
			}
			writeJSON(w, 200, map[string]any{"status": "ok", "token": token, "email": u.Email})
		}
	})
	s.route("GET /api/cli/tokens", Enter, 0, func(w http.ResponseWriter, r *req) {
		list, err := store.ListCLITokens(s.db, r.Session.UserID)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		out := []map[string]any{}
		for _, t := range list {
			out = append(out, map[string]any{"id": t.ID, "name": t.Name, "created_at": t.CreatedAt, "last_used_at": t.LastUsedAt})
		}
		writeJSON(w, 200, map[string]any{"tokens": out})
	})
	s.route("POST /api/cli/tokens/revoke", Enter, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if done, err := store.DeleteCLIToken(s.db, r.Session.UserID, body(r).int("id")); err != nil || !done {
			writeError(w, 404, "없는 토큰입니다")
			return
		}
		s.audit(uid(r.Session.UserID), "cli_token_revoked", s.clientIP(r.Request), "", r.Now)
		ok(w)
	})

	// ---- 접속 (douve ssh) ----
	s.mux.HandleFunc("POST /api/ssh/request", s.sshRequestCreate)
	s.mux.HandleFunc("GET /api/ssh/stream", s.sshStream)
	s.route("GET /api/ssh/request", Enter, 0, func(w http.ResponseWriter, r *req) {
		q := s.sshMine(r.URL.Query().Get("id"), r.Session.UserID, r.Now)
		if q == nil {
			writeError(w, 404, "없거나 만료된 요청입니다. 터미널에서 다시 실행하세요")
			return
		}
		writeJSON(w, 200, map[string]any{"node": q.nodeName, "node_id": q.nodeID, "user": q.user, "fingerprint": actions.KeyHash(q.key),
			"ip": q.ip, "age": r.Now - q.created, "approved": q.auth != nil})
	})
	s.route("POST /api/ssh/options", Enter, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		q := s.sshMine(body(r).str("id"), r.Session.UserID, r.Now)
		if q == nil || q.auth != nil {
			writeError(w, 404, "없거나 만료된 요청입니다. 터미널에서 다시 실행하세요")
			return
		}
		if !s.settings.Features().SSH {
			writeError(w, 403, "douve ssh가 꺼져 있습니다 (설정 → 켜는 기능)")
			return
		}
		if !s.canEnter(r.Access, q.nodeID, q.user) {
			writeError(w, 403, "이 서버에서 접속할 수 없는 계정입니다")
			return
		}
		creds := s.trustedCreds(w, r, q.nodeID)
		if creds == nil {
			return
		}
		t := ticket{NodeID: q.nodeID, NodeName: q.nodeName, User: q.user, UserID: r.Session.UserID, Name: q.id,
			Action: actions.SSHKey(q.user, q.key), TS: r.Now, Nonce: store.RandomToken(18)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "sshauth", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(t.NodeID, t.Action, t.TS, t.Nonce)), 60000, creds)})
	})
	s.route("POST /api/ssh/approve", Enter, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		t := s.takeSigned(w, r, "sshauth", func(t *ticket) []byte {
			return sha256Sum(termauth.ActionStatement(t.NodeID, t.Action, t.TS, t.Nonce))
		}, "ssh")
		if t == nil {
			return
		}
		s.cli.mu.Lock()
		s.cli.sweep(r.Now)
		q := s.cli.reqs[t.Name]
		done := q != nil && q.userID == r.Session.UserID && q.auth == nil && t.Action == actions.SSHKey(q.user, q.key) && t.NodeID == q.nodeID
		if done {
			q.auth = t.Auth
			close(q.approved)
		}
		s.cli.mu.Unlock()
		if !done {
			writeError(w, 404, "없거나 만료된 요청입니다. 터미널에서 다시 실행하세요")
			return
		}
		_ = s.db.MarkReauth(sessionToken(r.Request), r.Now)
		s.audit(uid(r.Session.UserID), "ssh_approved", s.clientIP(r.Request), t.NodeName+"/"+t.User+" "+actions.KeyHash(q.key), r.Now)
		ok(w)
	})
}

// sshMine은 userID가 만든 접속 요청이다 (남의 요청은 보이지 않는다).
func (s *Server) sshMine(id string, userID, now int64) *sshRequest {
	s.cli.mu.Lock()
	defer s.cli.mu.Unlock()
	s.cli.sweep(now)
	q := s.cli.reqs[id]
	if q == nil || q.userID != userID {
		return nil
	}
	return q
}

// POST /api/ssh/request (Bearer) {node: 이름 또는 id, user, public_key}
func (s *Server) sshRequestCreate(w http.ResponseWriter, r *http.Request) {
	u, access, okU := s.cliUser(w, r)
	if !okU {
		return
	}
	b := readJSON(r)
	if b == nil {
		writeError(w, 400, "JSON 본문이 필요합니다")
		return
	}
	if !s.settings.Features().SSH {
		writeError(w, 403, "douve ssh가 꺼져 있습니다 (설정 → 켜는 기능)")
		return
	}
	want := b.str("node")
	nodes, _ := store.ListNodes(s.db)
	var n *store.Node
	for i := range nodes {
		if (access.Node(nodes[i].ID) || access.Logins[nodes[i].ID] != "") && (nodes[i].Name == want || strconv.FormatInt(nodes[i].ID, 10) == want) {
			n = &nodes[i]
			break
		}
	}
	if n == nil {
		writeError(w, 404, "그런 서버가 없거나 권한이 없습니다: "+store.Clip(want, 64))
		return
	}
	if !s.connected(n.ID) {
		writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
		return
	}
	user, key := b.str("user"), b.str("public_key")
	if !s.canEnter(access, n.ID, user) {
		usable := s.terminalUsers(n.ID)
		if !access.Node(n.ID) {
			usable = []string{access.Logins[n.ID]}
		}
		writeError(w, 403, "이 서버에서 접속할 수 없는 계정입니다: "+store.Clip(user, 32)+" (쓸 수 있는 계정: "+strings.Join(usable, ", ")+")")
		return
	}
	parts := strings.Split(key, " ")
	if len(parts) != 2 || parts[0] != "ssh-ed25519" || len(parts[1]) != 68 {
		writeError(w, 400, "ssh-ed25519 공개키가 필요합니다")
		return
	}
	now := s.now()
	q := &sshRequest{id: store.RandomToken(24), userID: u.ID, nodeID: n.ID, nodeName: n.Name, user: user, key: key,
		ip: s.clientIP(r), created: now, approved: make(chan struct{}), errc: make(chan string, 1)}
	s.cli.mu.Lock()
	s.cli.sweep(now)
	full := len(s.cli.reqs) >= cliMaxPending
	if !full {
		s.cli.reqs[q.id] = q
	}
	s.cli.mu.Unlock()
	if full {
		writeError(w, 429, "잠시 후 다시 시도하세요")
		return
	}
	writeJSON(w, 200, map[string]any{"id": q.id, "url": s.cfg.PublicURL + "/ssh-approve?id=" + q.id, "node_id": n.ID, "node": n.Name,
		"user": user, "fingerprint": actions.KeyHash(key), "expires_in": sshRequestTTL})
}

func (s *Server) sshFromAgent(nodeID int64, msg obj, _ []byte) any {
	if msg.str("type") != "ssh_error" {
		return nil
	}
	s.cli.mu.Lock()
	q := s.cli.reqs[msg.str("sid")]
	s.cli.mu.Unlock()
	if q != nil && q.nodeID == nodeID {
		select {
		case q.errc <- store.Clip(msg.str("error"), 300):
		default:
		}
	}
	return nil
}

func sshTell(c *websocket.Conn, v map[string]any) {
	b, _ := json.Marshal(v)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = c.Write(ctx, websocket.MessageText, b)
}

// GET /api/ssh/stream?id= (WebSocket, Bearer). 승인을 기다렸다가 Agent의 통로와 잇는다.
// 글(text) 메시지는 상태({"t":"ready"} / {"t":"error"}), 바이너리는 SSH 통신이다.
func (s *Server) sshStream(w http.ResponseWriter, r *http.Request) {
	u, access, okU := s.cliUser(w, r)
	if !okU {
		return
	}
	q := s.sshMine(r.URL.Query().Get("id"), u.ID, s.now())
	if q == nil || !access.Node(q.nodeID) {
		writeError(w, 404, "없거나 만료된 요청입니다")
		return
	}
	s.cli.mu.Lock()
	taken := q.used
	q.used = true
	s.cli.mu.Unlock()
	if taken {
		writeError(w, 409, "이미 쓴 요청입니다")
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(streamReadMax)
	defer func() {
		s.cli.mu.Lock()
		delete(s.cli.reqs, q.id)
		s.cli.mu.Unlock()
	}()
	fail := func(why string) {
		sshTell(c, map[string]any{"t": "error", "error": why})
		c.Close(websocket.StatusPolicyViolation, "rejected")
	}
	wait := time.NewTimer(time.Duration(sshRequestTTL) * time.Second)
	defer wait.Stop()
	select {
	case <-q.approved:
	case <-wait.C:
		fail("시간 안에 승인되지 않았습니다")
		return
	}
	s.cli.mu.Lock()
	over := s.cli.open[q.nodeID] >= sshMaxPerNode
	if !over {
		s.cli.open[q.nodeID]++
	}
	s.cli.mu.Unlock()
	if over {
		fail("이 서버에 열린 접속이 너무 많습니다")
		return
	}
	defer func() {
		s.cli.mu.Lock()
		s.cli.open[q.nodeID]--
		s.cli.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	token, sw := s.newStream(q.nodeID)
	defer close(sw.done)
	defer s.dropStream(token)
	if !s.sendAgent(q.nodeID, map[string]any{"type": "ssh_open", "sid": q.id, "user": q.user, "key": q.key, "auth": q.auth, "stream": token}) {
		fail("서버가 Douve에 접속해 있지 않습니다")
		return
	}
	var up *websocket.Conn
	got := make(chan *websocket.Conn, 1)
	go func() { got <- sw.await(ctx) }()
	select {
	case up = <-got:
	case why := <-q.errc:
		fail(why)
		return
	}
	if up == nil {
		select {
		case why := <-q.errc:
			fail(why)
		default:
			fail("서버가 접속을 잇지 못했습니다 (Agent가 douve ssh를 지원하는 판인지 확인하세요)")
		}
		return
	}
	fp := actions.KeyHash(q.key)
	start := s.now()
	ip := s.clientIP(r)
	s.audit(uid(u.ID), "ssh_opened", ip, q.nodeName+"/"+q.user+" "+fp, start)
	s.log.Info("ssh 접속 열림: " + q.nodeName + "/" + q.user)
	sshTell(c, map[string]any{"t": "ready"})
	toServer, toClient := pipeWS(ctx, c, up)
	end := s.now()
	s.audit(uid(u.ID), "ssh_closed", ip, q.nodeName+"/"+q.user+" "+fp+" "+itoa(end-start)+"s in="+itoa(toServer)+" out="+itoa(toClient), end)
	s.log.Info("ssh 접속 닫힘: " + q.nodeName + "/" + q.user)
}
