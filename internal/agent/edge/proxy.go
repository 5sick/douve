package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/5sick/douve/internal/agent/i18n"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/agent/tunnel"
)

const sessionCookie = "douve_session"

type tlsKey struct{}

// verifier는 Hub /auth/verify 결과를 짧게 캐시한다 (요청마다 Hub를 부르지 않도록).
type verifier struct {
	client *http.Client
	ttlOK  time.Duration
	ttlBad time.Duration

	mu    sync.Mutex
	cache map[[32]byte]verdict
}

type verdict struct {
	ok        bool
	forbidden bool // 로그인은 했지만 이 앱 권한이 없음 (Hub 403)
	user      string
	expires   time.Time
}

func newVerifier() *verifier {
	return &verifier{
		client: &http.Client{Timeout: 5 * time.Second},
		ttlOK:  30 * time.Second,
		ttlBad: 5 * time.Second,
		cache:  map[[32]byte]verdict{},
	}
}

var errHubDown = &hubError{}

type hubError struct{}

func (*hubError) Error() string { return "로그인 서버에 연결할 수 없습니다" }

// check는 세션 쿠키 값으로 이 앱에 들어가도 되는지 확인한다. Hub에 닿지 못하면 errHubDown.
func (v *verifier) check(ctx context.Context, verifyURL, token string) (verdict, error) {
	key := sha256.Sum256([]byte(verifyURL + "\x00" + token))
	now := time.Now()
	v.mu.Lock()
	if d, ok := v.cache[key]; ok && now.Before(d.expires) {
		v.mu.Unlock()
		return d, nil
	}
	if len(v.cache) > 10000 { // 오래된 항목 정리
		for k, d := range v.cache {
			if now.After(d.expires) {
				delete(v.cache, k)
			}
		}
	}
	v.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return verdict{}, err
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	resp, err := v.client.Do(req)
	if err != nil {
		return verdict{}, errHubDown
	}
	resp.Body.Close()
	var d verdict
	switch resp.StatusCode {
	case http.StatusOK:
		d = verdict{ok: true, user: resp.Header.Get("X-Douve-User"), expires: now.Add(v.ttlOK)}
	case http.StatusUnauthorized:
		d = verdict{ok: false, expires: now.Add(v.ttlBad)}
	case http.StatusForbidden:
		d = verdict{ok: false, forbidden: true, expires: now.Add(v.ttlBad)}
	default:
		return verdict{}, errHubDown
	}
	v.mu.Lock()
	v.cache[key] = d
	v.mu.Unlock()
	return d, nil
}

// Handler는 라우팅 표에 따라 요청을 처리한다. 표는 원자적으로 교체된다.
type Handler struct {
	table    atomic.Pointer[Table]
	verifier *verifier
	log      *slog.Logger
	tunnels  *tunnel.Server

	directMu sync.Mutex
	direct   map[string]directResult // auto 모드: 업스트림별 직통 가능 여부 캐시

	downMu sync.Mutex
	down   map[string]time.Time // 업스트림이 연결을 거절하기 시작한 시각 (다시 붙으면 지움)

	mu      sync.Mutex
	proxies map[string]*httputil.ReverseProxy // 업스트림·옵션별

	restartWait, restartGrace time.Duration // 앱 재시작 기다리기 (시험에서 줄인다)
	maxUpgraded               int64
	// 직통 연결 (nil이면 보통 다이얼러). 시험에서 "닿지 않음(시간 초과)"을 네트워크와 상관없이 만들려고 바꾼다.
	directDial func(ctx context.Context, network, addr string) (net.Conn, error)

	upgraded atomic.Int64 // 지금 열려 있는 웹소켓 등 전환된 연결
	fullWarn atomic.Int64 // 마지막 "연결이 너무 많음" 기록 (유닉스 초)
}

func (r *Route) proxyKey(mode string) string {
	return fmt.Sprintf("%s|%d|%s|%d|%t|%s|%d|%s", r.Upstream, r.UpstreamTLS, r.HostHeader, r.Timeout, r.StripPrefix, r.prefix(), r.NodeID, mode)
}

type directResult struct {
	ok      bool
	expires time.Time
}

func NewHandler(log *slog.Logger) *Handler {
	h := &Handler{verifier: newVerifier(), log: log, proxies: map[string]*httputil.ReverseProxy{},
		direct: map[string]directResult{}, down: map[string]time.Time{},
		restartWait: defaultRestartWait, restartGrace: defaultRestartGrace, maxUpgraded: defaultMaxUpgraded}
	h.tunnels = tunnel.NewServer(h.nodeKey, log)
	return h
}

// Tunnels는 입구의 터널 서버다 (서비스가 있는 노드의 Agent가 접속).
func (h *Handler) Tunnels() *tunnel.Server { return h.tunnels }

func (h *Handler) nodeKey(id int64) (ed25519.PublicKey, bool) {
	t := h.table.Load()
	if t == nil {
		return nil, false
	}
	n := t.node(id)
	if n == nil {
		return nil, false
	}
	k, err := base64.RawURLEncoding.DecodeString(n.PubKey)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(k), true
}

// 앱이 다시 시작하는 동안(포트가 잠깐 닫힘) 요청을 바로 502로 돌려보내지 않고 기다렸다가 잇는다.
// 연결이 거절됐다는 것은 아직 요청을 하나도 보내지 않았다는 뜻이라 POST도 다시 시도해도 안전하다.
// 오래 내려가 있는 앱에는 기다리지 않는다 (방문자가 매번 몇 초씩 기다리지 않게).
const (
	defaultRestartWait  = 8 * time.Second  // 한 요청이 기다리는 최대 시간
	defaultRestartGrace = 30 * time.Second // 이보다 오래 거절하고 있는 앱은 바로 502
)

// isRefused: 그 주소까지는 닿았지만 듣는 프로그램이 없다 (직접이든 터널 너머든).
func isRefused(err error) bool {
	return err != nil && (errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "connection refused"))
}

// dial은 라우트의 노드로 가는 길을 고르고, 앱이 잠깐 내려가 있으면 기다렸다가 다시 시도한다.
func (h *Handler) dial(nodeID int64, mode string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	path := h.dialPath(nodeID, mode)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := path(ctx, network, addr)
		if !isRefused(err) {
			if err == nil {
				h.markUp(addr)
			}
			return c, err
		}
		since := h.markDown(addr)
		if time.Since(since) > h.restartGrace {
			return nil, err
		}
		deadline := time.Now().Add(h.restartWait)
		wait := 100 * time.Millisecond
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			wait = min(wait*2, time.Second)
			if c, err = path(ctx, network, addr); !isRefused(err) {
				if err == nil {
					h.markUp(addr)
				}
				return c, err
			}
		}
		return nil, err
	}
}

func (h *Handler) markDown(addr string) time.Time {
	h.downMu.Lock()
	defer h.downMu.Unlock()
	t, ok := h.down[addr]
	if !ok {
		t = time.Now()
		h.down[addr] = t
	}
	return t
}

func (h *Handler) markUp(addr string) {
	h.downMu.Lock()
	delete(h.down, addr)
	h.downMu.Unlock()
}

// dialPath는 라우트의 노드로 가는 길을 고른다:
//   - 외부(노드 없음)·자기 노드: 직접
//   - direct: 직접 (WireGuard·Tailscale·같은 사설망)
//   - tunnel: 그 노드 Agent가 연 터널
//   - auto(기본): 직접 2초 시도 → 안 되면 터널. 직통 실패는 1분 기억해 그동안은 바로 터널로.
//     연결 거절이면 터널로 한 번 가 본다: 앱이 꺼진 것이면 터널도 거절당하므로 거절을 그대로 돌려주고(앱 재시작
//     기다리기는 dial이 한다), 터널로는 되면 대상 서버 방화벽이 입구의 직접 연결만 거절(tcp-reset)한 것이므로
//     직통 실패로 1분 기억한다.
//     터널이 없으면 기억과 상관없이 직접 다시 시도한다 (갈 길이 직접뿐이므로).
func (h *Handler) dialPath(nodeID int64, mode string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	direct := d.DialContext
	if h.directDial != nil {
		direct = h.directDial
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		t := h.table.Load()
		if nodeID == 0 || t == nil || nodeID == t.SelfNode {
			return d.DialContext(ctx, network, addr)
		}
		// 127.0.0.1 같은 루프백 업스트림은 그 노드 안에서만 닿는다 — 직접 걸면 입구 자신에 붙는다
		if mode == "tunnel" || isLoopback(addr) {
			return h.tunnels.Dial(ctx, nodeID, addr)
		}
		if mode == "direct" {
			return direct(ctx, network, addr)
		}
		h.directMu.Lock()
		cached, ok := h.direct[addr]
		h.directMu.Unlock()
		tunnelUp := h.tunnels.Connected(nodeID)
		if !ok || cached.ok || time.Now().After(cached.expires) || !tunnelUp {
			qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			c, err := direct(qctx, network, addr)
			cancel()
			if err == nil {
				h.setDirect(addr, true, 5*time.Minute)
				return c, nil
			}
			if isRefused(err) {
				if tunnelUp {
					if tc, terr := h.tunnels.Dial(ctx, nodeID, addr); terr == nil {
						h.setDirect(addr, false, time.Minute)
						return tc, nil
					}
				}
				h.setDirect(addr, true, 5*time.Minute)
				return nil, err
			}
			h.setDirect(addr, false, time.Minute)
			if !tunnelUp {
				return nil, err
			}
		}
		return h.tunnels.Dial(ctx, nodeID, addr)
	}
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h *Handler) setDirect(addr string, ok bool, ttl time.Duration) {
	h.directMu.Lock()
	h.direct[addr] = directResult{ok: ok, expires: time.Now().Add(ttl)}
	h.directMu.Unlock()
}

func (h *Handler) SetTable(t *Table) { h.table.Store(t) }
func (h *Handler) Table() *Table     { return h.table.Load() }

func hostOnly(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.TrimSuffix(hostport, "."))
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *Handler) proxy(route *Route) *httputil.ReverseProxy {
	mode := "auto"
	if t := h.table.Load(); t != nil {
		if n := t.node(route.NodeID); n != nil && n.Mode != "" {
			mode = n.Mode
		}
	}
	key := route.proxyKey(mode)
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.proxies[key]; ok {
		return p
	}
	r := *route // 표가 바뀌어도 이 프록시는 만든 시점의 설정을 쓴다
	scheme := "http"
	if r.UpstreamTLS > 0 {
		scheme = "https"
	}
	target := &url.URL{Scheme: scheme, Host: r.Upstream}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = h.dial(r.NodeID, mode)
	// 기본값(업스트림마다 쉬는 연결 2개)이면 동시 요청이 조금만 몰려도 매번 새 연결을 맺는다
	// (12-11 측정: 동시 50·요청 2000에 새 연결 903개). 업스트림 하나에 프록시 하나라 여기 값이 곧 앱별 값이다.
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 64
	if r.UpstreamTLS == 2 {
		// 사용자가 명시적으로 고른 경우에만 (Proxmox 등 자체 서명 인증서 장비)
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	}
	if r.Timeout > 0 {
		transport.ResponseHeaderTimeout = time.Duration(r.Timeout) * time.Second
	}
	p := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			if r.StripPrefix && r.prefix() != "/" {
				rest := strings.TrimPrefix(pr.In.URL.Path, r.prefix())
				if !strings.HasPrefix(rest, "/") {
					rest = "/" + rest
				}
				pr.Out.URL.Path = rest
				pr.Out.URL.RawPath = ""
				pr.Out.Header.Set("X-Forwarded-Prefix", r.prefix())
			}
			pr.Out.Host = pr.In.Host // 원래 도메인 유지 (nginx의 Host $host)
			if r.HostHeader != "" {
				pr.Out.Host = r.HostHeader
			}
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Real-IP", clientIP(pr.In))
		},
		FlushInterval: -1, // 스트리밍(SSE·LLM 응답) 즉시 전달
		ModifyResponse: func(res *http.Response) error {
			// HTTPS로 받은 요청이면 HSTS (업스트림이 이미 보냈으면 그 값 유지)
			if res.Request.Context().Value(tlsKey{}) != nil && res.Header.Get("Strict-Transport-Security") == "" {
				res.Header.Set("Strict-Transport-Security", "max-age=15552000")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			h.log.Warn("업스트림 오류", "host", req.Host, "upstream", r.Upstream, "err", err)
			errorPage(w, req, http.StatusBadGateway, "서비스에 연결할 수 없습니다",
				"서비스가 내려가 있거나 응답하지 않습니다. 잠시 후 다시 시도하세요.")
		},
	}
	h.proxies[key] = p
	return p
}

// stripSession은 업스트림 서비스로 Douve 세션 쿠키가 넘어가지 않게 한다
// (서비스가 쿠키를 훔쳐 다른 서비스에 로그인하는 것 방지).
func stripSession(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name != sessionCookie {
			r.AddCookie(c)
		}
	}
}

func scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := h.table.Load()
	host := hostOnly(r.Host)
	var route *Route
	if t != nil && !t.Disabled {
		route = t.lookup(host, r.URL.Path)
	}
	if route == nil {
		errorPage(w, r, http.StatusNotFound, "알 수 없는 주소", "이 도메인은 Douve에 등록되어 있지 않습니다.")
		return
	}
	dropIdentityHeaders(r)
	if route.Kind == "redirect" {
		redirect(w, r, route)
		return
	}

	switch {
	case route.Auth == "hub":
		// Hub 자신: 쿠키 그대로, Hub가 로그인을 직접 처리
	case route.Auth == "public" || route.isPublicPath(r.URL.Path):
		stripSession(r)
	default: // douve
		token := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			token = c.Value
		}
		var d verdict
		if token != "" {
			var err error
			d, err = h.verifier.check(r.Context(), route.verifyURL(t.VerifyURL), token)
			if err != nil {
				errorPage(w, r, http.StatusBadGateway, "로그인 서버에 연결할 수 없습니다",
					"Douve Hub가 응답하지 않습니다. 잠시 후 다시 시도하세요.")
				return
			}
		}
		if d.forbidden {
			errorPage(w, r, http.StatusForbidden, "이 앱을 쓸 권한이 없습니다",
				"Douve 관리자에게 이 앱 권한을 요청하세요.")
			return
		}
		if !d.ok {
			h.toLogin(w, r, t)
			return
		}
		stripSession(r)
		r.Header.Set("X-Douve-User", d.user)
	}
	h.forward(w, r, route)
}

// forward는 업스트림으로 넘긴다. 웹소켓 같은 프로토콜 전환이면 열린 연결 수를 세고 복사 버퍼를 작게 쓴다.
func (h *Handler) forward(w http.ResponseWriter, r *http.Request, route *Route) {
	if r.TLS != nil {
		r = r.WithContext(context.WithValue(r.Context(), tlsKey{}, true))
	}
	if r.Header.Get("Upgrade") == "" {
		h.proxy(route).ServeHTTP(w, r)
		return
	}
	if n := h.upgraded.Add(1); n > h.maxUpgraded {
		h.upgraded.Add(-1)
		h.warnFull()
		errorPage(w, r, http.StatusServiceUnavailable, "연결이 너무 많습니다",
			"이 입구에 열린 실시간 연결이 너무 많습니다. 잠시 후 다시 시도하세요.")
		return
	}
	defer h.upgraded.Add(-1)
	h.proxy(route).ServeHTTP(&upgradeWriter{ResponseWriter: w}, r)
}

// dropIdentityHeaders: 클라이언트가 보낸 사용자 헤더는 절대 믿지 않는다. Tailscale 신원 헤더도 지운다
// (Hub가 Tailscale 모드면 127.0.0.1에서 온 이 헤더를 로그인으로 인정하는데, 입구도 127.0.0.1에서 Hub로 간다)
func dropIdentityHeaders(r *http.Request) {
	r.Header.Del("X-Douve-User")
	for _, h := range []string{"Tailscale-User-Login", "Tailscale-User-Name", "Tailscale-User-Profile-Pic", "Tailscale-Headers-Info"} {
		r.Header.Del(h)
	}
}

// redirect: 경로·쿼리는 그대로 붙인다 (접두사는 떼고)
func redirect(w http.ResponseWriter, r *http.Request, route *Route) {
	rest := r.URL.RequestURI()
	if p := route.prefix(); p != "/" {
		rest = strings.TrimPrefix(rest, p)
	}
	target := strings.TrimRight(route.RedirectTo, "/")
	if rest == "" || rest[0] != '/' {
		rest = "/" + rest
	}
	http.Redirect(w, r, target+rest, http.StatusFound)
}

// ServeInternal은 내부 길(기기 WireGuard)로 온 요청을 넘긴다. 신원·권한은 호출자(devnet)가 기기 주소로
// 이미 확인했다 — 로그인 검사 없이 user를 X-Douve-User로 붙인다. Hub 자신(auth=hub)은 쿠키 그대로.
func (h *Handler) ServeInternal(w http.ResponseWriter, r *http.Request, route *Route, user string) {
	dropIdentityHeaders(r)
	if route.Kind == "redirect" {
		redirect(w, r, route)
		return
	}
	if route.Auth != "hub" {
		stripSession(r)
		r.Header.Set("X-Douve-User", user)
	}
	h.forward(w, r, route)
}

// ErrorPage는 사용자 언어로 짧은 오류 화면을 쓴다.
func ErrorPage(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	errorPage(w, r, code, title, msg)
}

func (h *Handler) toLogin(w http.ResponseWriter, r *http.Request, t *Table) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "로그인이 필요합니다", http.StatusUnauthorized)
		return
	}
	back := scheme(r) + "://" + r.Host + r.URL.RequestURI()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, t.LoginURL+"?rd="+url.QueryEscape(back), http.StatusFound)
}

func errorPage(w http.ResponseWriter, r *http.Request, code int, title, msg string) {
	lang := i18n.ForRequest(r)
	title, msg = i18n.In(lang, title), i18n.In(lang, msg)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(`<!doctype html><html lang="` + lang + `"><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>` + html.EscapeString(title) +
		`</title><body style="font-family:sans-serif;max-width:520px;margin:15vh auto;padding:0 16px">` +
		`<h1 style="font-size:22px">` + html.EscapeString(title) + `</h1><p style="color:#666">` +
		html.EscapeString(msg) + `</p><p style="color:#999;font-size:13px">Douve</p></body></html>`))
}
