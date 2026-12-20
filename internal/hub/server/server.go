// Package server는 Hub의 HTTP 서버다. 라우트는 등록할 때 필요한 역할과 검사(출처·재확인·횟수 제한)를
// 함께 선언한다 — C++ Hub의 경로 목록(apiNeed)과 핸들러마다의 손 검사를 대신한다.
package server

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/hub/auth"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
)

const (
	sessionCookie = "douve_session"
	deviceCookie  = "douve_device" // 기기(브라우저) 구분용. 로그인 정보가 아니며 Hub 주소에만 보낸다
)

// Server는 Hub HTTP 서버다.
type Server struct {
	cfg      *config.Config
	db       *store.DB
	google   *auth.Google
	settings *Settings
	log      *slog.Logger
	mux      *http.ServeMux
	now      func() int64

	loginLimiter  *auth.RateLimiter // IP당 5분에 30회 (패스키·Google 공통)
	enrollLimiter *auth.RateLimiter // Agent 등록: IP당 5분에 20회

	edgeMu    sync.Mutex
	edgeAddrs map[string]bool // 입구 노드 메시 주소 = 신뢰 프록시

	live         *live.State
	gw           *gateway
	streams      streamBook                    // 접속별 통로 (원격 화면)
	desk         deskState                     // 원격 화면
	cli          cliState                      // 명령줄 도구 연결·douve ssh 요청
	onConnect    []func(nodeID int64)          // Agent가 인증한 직후 (역할별 설정 보내기)
	onDisconnect []func(nodeID int64)          // 현재 접속이 끊긴 뒤 (터미널·파일 세션 정리)
	unitSeen     map[int64]cluster.UnitTracker // 알림 판단용 유닛 실패 기록 (알림 고루틴만 쓴다)
	startedAt    int64
	alertSources []func(desired map[int64]cluster.Conditions) // 노드 밖에서 오는 알림 조건 (서비스 상태 등)

	health     healthBook   // 서비스 상태
	devnet     devnetState  // 내부 길 입구 상태
	pm         portmapState // 공유기 포트 상태
	lastRoutes string
	exposeOps  map[string]func(n store.Node, req obj) map[string]any // Agent CLI 요청 (douve-agent deploy 등)       // 웹 밖에서 바뀐 라우팅 표를 알아채기 위한 지난 값

	trust trustBook  // 터미널 신뢰 목록 (서버별 반영 버전)
	terms termRelay  // 웹 터미널 세션
	files fileRelay  // 파일 전송 세션
	jobs  jobBook    // Agent에 보낸 서명된 작업의 결과
	reach reachState // 연결 진단
	diag  diagBook   // 서비스 길 점검 (마지막 결과)
	bk    backupBook // 앱·서버 데이터 백업 진행 중인 실행
	rel   struct {   // Agent 배포 파일 변화 (checkRelease)
		mu            sync.Mutex
		started       bool
		prev, offered string
		stepMu        sync.Mutex // 한 대씩 올리기 (stepRollout)
		roll          rolloutState
	}

	auditMu      sync.Mutex
	auditSending map[int64]bool // 감사 기록을 내보내는 중인 채널
}

// New는 서버를 만든다. db는 이미 열려 있어야 한다.
func New(cfg *config.Config, db *store.DB, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, db: db, google: auth.NewGoogle(cfg), log: log, mux: http.NewServeMux(),
		now:           func() int64 { return time.Now().Unix() },
		loginLimiter:  auth.NewRateLimiter(30, 300),
		enrollLimiter: auth.NewRateLimiter(20, 300),
		edgeAddrs:     map[string]bool{}, live: live.New(), gw: newGateway(), unitSeen: map[int64]cluster.UnitTracker{}, auditSending: map[int64]bool{}}
	s.health.m = map[int64]*health{}
	s.exposeOps = map[string]func(store.Node, obj) map[string]any{}
	s.pm.m = map[int64]map[string]any{}
	s.trust.nodes = map[int64]nodeTrust{}
	s.jobs.jobs = map[string]map[string]any{}
	s.reach.tunnels, s.reach.probes, s.reach.alerts = map[int64]map[int64]bool{}, map[string]*probeWait{}, map[int64]*reachAlert{}
	s.jobs.jobs = map[string]map[string]any{}
	s.reach.tunnels, s.reach.probes, s.reach.alerts = map[int64]map[int64]bool{}, map[string]*probeWait{}, map[int64]*reachAlert{}
	s.terms.sessions = map[string]*termSession{}
	s.terms.tokens = map[string]string{}
	s.files.sessions = map[string]*fileSession{}
	s.startedAt = s.now()
	if err := db.SealAuditLog(); err != nil { // 해시 체인 도입 전 기록을 봉인
		return nil, err
	}
	s.settings = &Settings{}
	if err := s.settings.Load(cfg, db); err != nil {
		return nil, err
	}
	s.refreshEdgeAddresses()
	s.routes()
	return s, nil
}

// ServeHTTP: 처리 중 패닉은 500 (내부 문구는 응답에 넣지 않는다).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			s.log.Error("요청 처리 실패", "path", r.URL.Path, "panic", v)
			writeError(w, http.StatusInternalServerError, "서버 오류")
		}
	}()
	s.mux.ServeHTTP(w, r)
}

// ---------- 라우트 선언 ----------

// Need는 라우트에 필요한 최소 역할이다.
type Need int

const (
	Public   Need = iota // 로그인 없이 (핸들러가 직접 확인)
	Login                // 로그인만
	Enter                // 서버에 들어갈 수 있는 사람: 운영자 이상 또는 서버 계정이 있는 일반 사용자 (서버·계정 확인은 핸들러가)
	Operator             // 운영자 이상 (서버별 확인은 핸들러가)
	Admin
)

// opt는 라우트 검사 선택이다.
type opt int

const (
	sameOriginCheck opt = 1 << iota // 상태를 바꾸는 요청: Hub 자신의 출처에서 온 것만 (CSRF)
	reauthCheck                     // 최근 패스키 재확인 필요 (reauth_required)
	limitCheck                      // 로그인 관련 요청 횟수 제한
)

// req는 핸들러가 받는 요청 정보다.
type req struct {
	*http.Request
	Now     int64
	Session *store.Session // Public 라우트에서는 nil일 수 있다
	Access  store.Access
}

type handler func(w http.ResponseWriter, r *req)

// route는 "GET /api/x" 같은 패턴에 역할·검사를 붙여 등록한다. 검사 순서는 C++ Hub와 같다:
// 횟수 제한 → 출처 → 로그인(401) → 역할(403) → 재확인(403 reauth_required).
func (s *Server) route(pattern string, need Need, opts opt, h handler) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, hr *http.Request) {
		r := &req{Request: hr, Now: s.now()}
		if opts&limitCheck != 0 && !s.loginAllowed(r) {
			writeError(w, http.StatusTooManyRequests, "요청이 너무 많습니다. 잠시 후 다시 시도하세요")
			return
		}
		if opts&sameOriginCheck != 0 && !s.sameOrigin(hr) {
			writeError(w, http.StatusForbidden, "잘못된 요청 출처")
			return
		}
		r.Session = s.currentSession(hr, r.Now)
		if r.Session != nil {
			r.Access = s.access(r.Session)
		}
		if need != Public {
			if r.Session == nil {
				writeError(w, http.StatusUnauthorized, "로그인이 필요합니다")
				return
			}
			if !satisfies(r.Access, need) {
				writeError(w, http.StatusForbidden, "권한이 없습니다")
				return
			}
			if opts&reauthCheck != 0 && !s.reauthFresh(r.Session, r.Now) {
				writeError(w, http.StatusForbidden, "reauth_required")
				return
			}
		}
		h(w, r)
	})
}

func satisfies(a store.Access, n Need) bool {
	switch n {
	case Enter:
		return a.CanEnter()
	case Operator:
		return a.AtLeastOperator()
	case Admin:
		return a.Admin()
	}
	return true
}

// ---------- 응답 ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code, b = http.StatusInternalServerError, []byte(`{"error":"서버 오류"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(b)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func ok(w http.ResponseWriter) { writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) }

// obj는 요청 JSON 객체다 (형식이 틀린 값은 없는 것으로 본다 — C++ jsonStr·jsonInt와 같은 너그러움).
type obj map[string]any

// body는 JSON 본문을 읽는다 (최대 1MB). 객체가 아니면 nil.
func body(r *req) obj {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil
	}
	var o obj
	if json.Unmarshal(b, &o) != nil {
		return nil
	}
	return o
}

func (o obj) str(k string) string {
	s, _ := o[k].(string)
	return s
}

func (o obj) int(k string) int64 {
	f, _ := o[k].(float64)
	if f != float64(int64(f)) {
		return 0
	}
	return int64(f)
}

func (o obj) obj(k string) obj {
	m, _ := o[k].(map[string]any)
	return obj(m)
}

func (o obj) ids(k string) []int64 {
	a, _ := o[k].([]any)
	var out []int64
	for _, v := range a {
		if f, ok := v.(float64); ok && f == float64(int64(f)) && len(out) < 1000 && !slices.Contains(out, int64(f)) {
			out = append(out, int64(f))
		}
	}
	return out
}

// ---------- 요청 정보 ----------

// sameOrigin: Origin이 있으면 Hub origin과 같아야 하고, 없으면 Sec-Fetch-Site: same-origin (둘 다 없으면 거부).
func (s *Server) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return o == s.cfg.Origin()
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

func peerIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// clientIP는 실제 클라이언트 IP다: 신뢰한 프록시(설정·입구 노드)에서 온 요청만 X-Real-IP·X-Forwarded-For(가장 오른쪽)를 믿는다.
func (s *Server) clientIP(r *http.Request) string {
	peer := peerIP(r)
	trusted := slices.Contains(s.cfg.TrustedProxies, peer)
	if !trusted {
		s.edgeMu.Lock()
		trusted = s.edgeAddrs[peer]
		s.edgeMu.Unlock()
	}
	if !trusted {
		return peer
	}
	if v := r.Header.Get("X-Real-IP"); v != "" {
		return clip(v, 64)
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.LastIndexByte(xff, ','); i >= 0 {
			xff = xff[i+1:]
		}
		return clip(strings.TrimLeft(xff, " "), 64)
	}
	return peer
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Server) loginAllowed(r *req) bool {
	ip := s.clientIP(r.Request)
	if s.loginLimiter.Allow(ip, r.Now) {
		return true
	}
	s.audit(nil, "rate_limited", ip, r.URL.Path, r.Now)
	return false
}

func (s *Server) audit(userID *int64, event, ip, detail string, now int64) {
	if err := s.db.Audit(userID, event, ip, detail, now); err != nil {
		s.log.Error("감사 기록 실패", "event", event, "err", err)
	}
}

func uid(id int64) *int64 { return &id }

// ---------- 세션 ----------

func (s *Server) times() store.SessionTimes {
	return store.SessionTimes{IdleDays: s.cfg.SessionIdleDays, MaxDays: s.cfg.SessionMaxDays}
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Server) currentSession(r *http.Request, now int64) *store.Session {
	if tok := sessionToken(r); tok != "" {
		if sess, err := s.db.ValidateSession(tok, now, s.times()); err == nil {
			return sess
		}
	}
	return s.tailscaleSession(r, now)
}

// tailscaleSession: Tailscale 내부 전용 모드에서 로컬 tailscaled(`tailscale serve`)가 붙인 사용자 헤더로 로그인.
// 직접 연결된 상대가 127.0.0.1/::1일 때만 믿는다 (X-Forwarded-For 등은 보지 않음).
func (s *Server) tailscaleSession(r *http.Request, now int64) *store.Session {
	if !s.cfg.TailscaleAuth {
		return nil
	}
	if p := peerIP(r); p != "127.0.0.1" && p != "::1" {
		return nil
	}
	login := strings.ToLower(r.Header.Get("Tailscale-User-Login"))
	if login == "" || len(login) > 254 || !s.emailAllowed(login) {
		return nil
	}
	u, err := store.FindOrCreateUser(s.db, login, now)
	if err != nil {
		return nil
	}
	return &store.Session{UserID: u.ID, Email: login, AuthMethod: "tailscale", CreatedAt: now, LastSeenAt: now,
		ReauthAt: now, IP: "tailscale", UserAgent: clip(r.Header.Get("User-Agent"), 300), IDHint: "tailscale"}
}

func (s *Server) reauthFresh(sess *store.Session, now int64) bool {
	return now-sess.ReauthAt <= int64(s.cfg.ReauthMinutes)*60
}

// emailAllowed: 설정 파일 allowed_emails 또는 초대를 수락한 사용자
func (s *Server) emailAllowed(email string) bool {
	return slices.Contains(s.cfg.AllowedEmails, email) || store.UserAllowed(s.db, email)
}

// access: 요청마다 DB에서 (바꾸면 바로 적용). allowed_emails의 사람은 서버 root가 정한 관리자라 항상 admin.
func (s *Server) access(sess *store.Session) store.Access {
	a, err := store.LoadAccess(s.db, sess.UserID)
	if err != nil {
		s.log.Error("권한 읽기 실패", "err", err)
	}
	if !a.Admin() && slices.Contains(s.cfg.AllowedEmails, sess.Email) {
		_ = s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, sess.UserID, store.RoleAdmin, nil, nil) })
		a = store.Access{Role: store.RoleAdmin, Nodes: map[int64]bool{}, Services: map[int64]bool{}, Logins: map[int64]string{}}
	}
	return a
}

func (s *Server) sessionCookieHeader(token string) string {
	c := sessionCookie + "=" + token + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + itoa(int64(s.cfg.SessionMaxDays)*86400)
	if s.cfg.CookieDomain != "localhost" {
		c += "; Domain=" + s.cfg.CookieDomain
	}
	if s.cfg.Secure() {
		c += "; Secure"
	}
	return c
}

func (s *Server) clearCookieHeader() string {
	c := sessionCookie + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
	if s.cfg.CookieDomain != "localhost" {
		c += "; Domain=" + s.cfg.CookieDomain
	}
	if s.cfg.Secure() {
		c += "; Secure"
	}
	return c
}

func validDevice(d string) bool {
	if len(d) < 22 || len(d) > 64 {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// startSession은 로그인 성공 처리다: 기존 세션 폐기(세션 고정 방지), 기기 쿠키, 새 세션, 감사 기록.
func (s *Server) startSession(w http.ResponseWriter, r *req, userID int64, method string) error {
	ip := s.clientIP(r.Request)
	if old := sessionToken(r.Request); old != "" {
		_ = s.db.RevokeSession(old)
	}
	device := ""
	if c, err := r.Cookie(deviceCookie); err == nil && validDevice(c.Value) {
		device = c.Value
	} else {
		device = store.RandomToken(16)
	}
	before, _ := s.db.ListSessions(userID, r.Now)
	tok, err := s.db.CreateSession(userID, method, ip, r.Header.Get("User-Agent"), r.Now, store.DeviceHash(device), s.times())
	if err != nil {
		return err
	}
	after, _ := s.db.ListSessions(userID, r.Now)
	replaced := len(before) + 1 - len(after)
	_ = store.TouchUserLogin(s.db, userID, r.Now)
	detail := method
	if replaced > 0 {
		detail += " (같은 기기 이전 세션 " + itoa(int64(replaced)) + "개 정리)"
	}
	s.audit(uid(userID), "login", ip, detail, r.Now)
	w.Header().Add("Set-Cookie", s.sessionCookieHeader(tok))
	dc := &http.Cookie{Name: deviceCookie, Value: device, Path: "/", HttpOnly: true, Secure: s.cfg.Secure(),
		SameSite: http.SameSiteLaxMode, MaxAge: 2 * 365 * 24 * 3600}
	http.SetCookie(w, dc)
	return nil
}

// finishLogin은 세션을 만들고 303으로 보낸다.
func (s *Server) finishLogin(w http.ResponseWriter, r *req, userID int64, method, to string) {
	if err := s.startSession(w, r, userID, method); err != nil {
		writeError(w, http.StatusInternalServerError, "서버 오류")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r.Request, to, http.StatusSeeOther)
}

var errNoBody = errors.New("JSON 본문이 필요합니다")
