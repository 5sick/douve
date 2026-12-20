package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/hub/auth"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/version"
	"github.com/5sick/douve/web"
)

func (s *Server) routes() {
	s.pageRoutes()
	s.authRoutes()
	s.passkeyRoutes()
	s.accountRoutes()
	s.userRoutes()
	s.homeRoutes()
	s.nodeRoutes()
	s.settingsRoutes()
	s.serviceRoutes()
	s.homeExtraRoutes()
	s.devnetRoutes()
	s.portmapRoutes()
	s.exposeRoutes()
	s.trustRoutes()
	s.terminalRoutes()
	s.fileRoutes()
	s.securityRoutes()
	s.checkupRoutes()
	s.reachRoutes()
	s.diagnoseRoutes()
	s.accessRoutes()
	s.appRoutes()
	s.backupRoutes()
	s.agentReleaseRoutes()
	s.desktopRoutes()
	s.cliRoutes()
	s.onConnect = append(s.onConnect, s.pushRoutesTo) // 입구면 라우팅 표, 모든 노드에 터널·상태 확인 설정
}

// ---------- 웹 화면 (바이너리 내장, 모든 화면에 보안 헤더) ----------

func page(name string, inlineStyle bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, mime, ok := web.Asset(name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", mime)
		style := "style-src 'self'"
		if inlineStyle { // xterm.js가 동적 <style>을 쓰므로 터미널 화면에서만 (스크립트는 계속 'self')
			style += " 'unsafe-inline'"
		}
		// 터미널 화면만 같은 출처의 탭 화면(/terminals) 안에 넣을 수 있다
		ancestors, xfo := "'none'", "DENY"
		if name == "terminal.html" {
			ancestors, xfo = "'self'", "SAMEORIGIN"
		}
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; "+style+
			"; img-src 'self' data:; connect-src 'self'; frame-ancestors "+ancestors+"; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", xfo)
		h.Set("Referrer-Policy", "same-origin")
		if strings.HasSuffix(name, ".html") {
			h.Set("Cache-Control", "no-store")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		w.Write(data)
	}
}

func (s *Server) pageRoutes() {
	pages := map[string]string{
		"/login": "login.html", "/account": "account.html", "/privacy": "privacy.html", "/invite": "invite.html",
		"/dashboard": "dashboard.html", "/node": "node.html", "/services": "services.html", "/settings": "settings.html",
		"/security": "security.html", "/apps": "apps.html", "/backups": "backups.html", "/recordings": "recordings.html",
		"/people": "people.html", "/access": "access.html",
	}
	for p, f := range pages {
		s.mux.Handle("GET "+p, page(f, false))
	}
	s.mux.Handle("GET /{$}", page("home.html", false))
	s.mux.Handle("GET /terminal", page("terminal.html", true))
	s.mux.Handle("GET /terminals", page("terminals.html", false))
	s.mux.Handle("GET /desktop", page("desktop.html", false))
	for _, f := range []string{"apps.js", "commands.js", "backups.js", "terminal.js", "xterm.js", "xterm.css", "addon-fit.js", "qrcode.js",
		"ui.js", "servers.js", "node.js", "services.js", "settings.js", "security.js", "home.js", "app.js", "style.css", "icons.js", "i18n.js", "theme.js", "view.js", "terminals.js", "recordings.js", "novnc.js", "desktop.js", "people.js", "access.js"} {
		s.mux.Handle("GET /static/"+f, page(f, false))
	}
	for _, f := range []string{"favicon.svg", "favicon.ico", "apple-touch-icon.png", "icon-192.png", "icon-512.png",
		"icon-maskable-512.png", "manifest.webmanifest"} {
		s.mux.Handle("GET /"+f, page(f, false))
	}
	// 번역 사전: <head>에서 동기로 읽도록 JSON을 스크립트로 감싼다
	s.mux.HandleFunc("GET /static/i18n-en.js", func(w http.ResponseWriter, r *http.Request) {
		data, _, _ := web.Asset("i18n-en.json")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write([]byte("window.DOUVE_I18N_EN = "))
		w.Write(data)
		w.Write([]byte(";\n"))
	})
	s.route("GET /healthz", Public, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": version.Version})
	})
	// 개인정보처리방침의 운영자 연락처 (로그인 없이)
	s.route("GET /api/privacy", Public, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]string{"contact": s.cfg.PrivacyContact})
	})
}

// ---------- 로그인·세션 ----------

func loginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+code, http.StatusSeeOther)
}

func (s *Server) authRoutes() {
	// 입구·nginx auth_request 대상: 200(X-Douve-User) / 401 로그인 필요 / 403 이 앱 권한 없음.
	// ?service=<id>: 그 서비스(앱)의 권한. 없으면 관리자만.
	verify := func(w http.ResponseWriter, r *req) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Session == nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		allowed := r.Access.Admin()
		if !allowed {
			if sid := r.URL.Query().Get("service"); sid != "" && len(sid) <= 18 {
				if id, err := strconv.ParseInt(sid, 10, 64); err == nil && id > 0 {
					var node sql.NullInt64
					if s.db.QueryRow("SELECT node_id FROM services WHERE id = ?", id).Scan(&node) == nil {
						var np *int64
						if node.Valid {
							np = &node.Int64
						}
						allowed = r.Access.Service(id, np)
					}
				}
			}
		}
		if !allowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("X-Douve-User", r.Session.Email)
		w.WriteHeader(http.StatusOK)
	}
	s.route("GET /auth/verify", Public, 0, verify)
	s.route("HEAD /auth/verify", Public, 0, verify)

	s.route("GET /auth/methods", Public, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]bool{"google": s.settings.Get().GoogleEnabled(), "passkey": true})
	})

	s.route("GET /api/me", Login, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]any{"email": r.Session.Email, "auth_method": r.Session.AuthMethod,
			"reauth_fresh": s.reauthFresh(r.Session, r.Now), "role": r.Access.Role.String()})
	})

	// Google 로그인 시작: state(=pending id), nonce, PKCE를 만들어 Google로 보낸다.
	s.route("GET /auth/google/start", Public, limitCheck, func(w http.ResponseWriter, r *req) {
		creds := s.settings.Get()
		if !creds.GoogleEnabled() {
			loginError(w, r.Request, "google_disabled")
			return
		}
		_ = store.PurgeExpiredPending(s.db, r.Now)
		pk := auth.NewPKCE(store.RandomToken)
		nonce := store.RandomToken(24)
		p, _ := json.Marshal(map[string]string{"nonce": nonce, "verifier": pk.Verifier,
			"rd": auth.SafeRedirect(r.URL.Query().Get("rd"), s.cfg, "/")})
		state, err := store.PutPending(s.db, "oidc", string(p), 600, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r.Request, auth.AuthorizeURL(s.cfg, creds.GoogleClientID, state, nonce, pk.Challenge), http.StatusFound)
	})

	s.route("GET /auth/google/callback", Public, limitCheck, func(w http.ResponseWriter, r *req) {
		ip := s.clientIP(r.Request)
		q := r.URL.Query()
		if q.Get("error") != "" {
			loginError(w, r.Request, "google_cancelled")
			return
		}
		raw, err := s.db.TakePending(q.Get("state"), "oidc", r.Now)
		if err != nil {
			s.audit(nil, "login_failed", ip, "google: invalid state", r.Now)
			loginError(w, r.Request, "state")
			return
		}
		var p struct{ Nonce, Verifier, Rd string }
		_ = json.Unmarshal([]byte(raw), &p)
		creds := s.settings.Get()
		ctx, cancel := context.WithTimeout(r.Context(), 30e9)
		defer cancel()
		id, err := s.google.CompleteLogin(ctx, q.Get("code"), p.Verifier, p.Nonce, r.Now, creds.GoogleClientID, creds.GoogleClientSecret)
		if err != nil {
			s.audit(nil, "login_failed", ip, "google: "+err.Error(), r.Now)
			s.log.Warn("Google 로그인 실패", "err", err)
			loginError(w, r.Request, "google")
			return
		}
		if !s.emailAllowed(id.Email) {
			s.audit(nil, "login_denied", ip, "google: "+id.Email, r.Now)
			loginError(w, r.Request, "not_allowed")
			return
		}
		u, err := store.FindOrCreateUser(s.db, id.Email, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		next := p.Rd
		if n, _ := store.CountPasskeys(s.db, u.ID); n == 0 {
			next = "/account?setup=passkey" // 패스키가 아직 없으면 등록 화면으로
		}
		s.finishLogin(w, r, u.ID, "google", next)
	})

	s.route("POST /auth/logout", Public, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if tok := sessionToken(r.Request); tok != "" {
			if sess, err := s.db.ValidateSession(tok, r.Now, s.times()); err == nil {
				s.audit(uid(sess.UserID), "logout", s.clientIP(r.Request), "", r.Now)
			}
			_ = s.db.RevokeSession(tok)
		}
		w.Header().Add("Set-Cookie", s.clearCookieHeader())
		http.Redirect(w, r.Request, auth.SafeRedirect(r.URL.Query().Get("rd"), s.cfg, "/login"), http.StatusSeeOther)
	})

	// 복구 코드: 패스키·기기를 모두 잃었을 때 코드 하나로 로그인 → (재인증 상태로) 새 패스키 등록
	s.route("POST /auth/recovery", Public, sameOriginCheck|limitCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "잘못된 요청")
			return
		}
		ip := s.clientIP(r.Request)
		userID, err := s.db.UseRecoveryCode(b.str("code"), r.Now)
		var u store.User
		if err == nil {
			u, err = store.FindUserByID(s.db, userID)
		}
		if err != nil || !s.emailAllowed(u.Email) {
			var who *int64
			if userID != 0 {
				who = uid(userID)
			}
			s.audit(who, "recovery_failed", ip, "", r.Now)
			writeError(w, 401, "복구 코드가 맞지 않거나 이미 사용되었습니다")
			return
		}
		left, _, _ := store.RecoveryStatus(s.db, u.ID)
		s.audit(uid(u.ID), "recovery_login", ip, "남은 코드 "+itoa(int64(left)), r.Now)
		s.notify("🔑 복구 코드로 로그인: " + u.Email + " (" + ip + ", 남은 코드 " + itoa(int64(left)) +
			"개). 본인이 아니면 즉시 복구 코드를 새로 만들고 세션을 정리하세요.")
		if err := s.startSession(w, r, u.ID, "recovery"); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "remaining": left})
	})
}

// ---------- 홈·요약 ----------

// homeTodo는 홈의 "확인할 것"이다: 열린 알림(서버 응답 없음·디스크·서비스·백업·Agent 자원 등), 보안 이슈,
// 승인을 기다리는 Agent 업데이트. 그 사람이 볼 수 있는 서버의 것만.
func (s *Server) homeTodo(a store.Access) []map[string]any {
	todo := []map[string]any{}
	if !a.AtLeastOperator() {
		return todo
	}
	names := map[int64]string{}
	if nodes, err := store.ListNodes(s.db); err == nil {
		for _, n := range nodes {
			names[n.ID] = n.Name
		}
	}
	alerts, _ := store.OpenAlerts(s.db)
	for _, al := range alerts {
		href, where := "/dashboard", ""
		if al.NodeID != nil {
			if !a.Node(*al.NodeID) {
				continue
			}
			href, where = "/node?id="+itoa(*al.NodeID), names[*al.NodeID]
		} else if !a.Admin() {
			continue
		}
		todo = append(todo, map[string]any{"kind": "alert", "text": al.Message, "where": where, "since": al.StartedAt, "href": href})
	}
	if a.Admin() {
		var sec int64
		s.db.QueryRow("SELECT count(*) FROM security_issues WHERE status = 'open'").Scan(&sec)
		if sec > 0 {
			todo = append(todo, map[string]any{"kind": "security", "count": sec, "href": "/security"})
		}
		if rel := cluster.LoadRelease(s.cfg.AgentDir); rel != nil && !s.releaseSignedByTrustedKey(rel) {
			nodes, _ := store.ListNodes(s.db)
			for _, n := range nodes {
				if _, ok := rel.SHA256[n.Arch]; ok && n.AgentVersion != rel.Version && !s.releaseOKFor(rel, n.ID) {
					todo = append(todo, map[string]any{"kind": "release", "version": rel.Version, "href": "/dashboard"})
					break
				}
			}
		}
	}
	return todo
}

func (s *Server) summary(a store.Access) map[string]any {
	total, online, alerts := 0, 0, 0
	rows, err := s.db.Query("SELECT id FROM nodes")
	if err == nil {
		for rows.Next() {
			var id int64
			rows.Scan(&id)
			if a.Node(id) {
				total++
				if s.connected(id) {
					online++
				}
			}
		}
		rows.Close()
	}
	rows, err = s.db.Query("SELECT node_id FROM alerts WHERE resolved_at IS NULL")
	if err == nil {
		for rows.Next() {
			var n *int64
			rows.Scan(&n)
			if a.Admin() || (n != nil && a.Node(*n)) {
				alerts++
			}
		}
		rows.Close()
	}
	var sec int64
	if a.Admin() {
		s.db.QueryRow("SELECT count(*) FROM security_issues WHERE status = 'open'").Scan(&sec)
	}
	return map[string]any{"servers": total, "online": online, "alerts": alerts, "security_open": sec}
}

func (s *Server) homeRoutes() {
	s.route("GET /api/summary", Login, 0, func(w http.ResponseWriter, r *req) {
		v := s.summary(r.Access)
		v["email"] = r.Session.Email
		v["role"] = r.Access.Role.String()
		v["features"] = s.settings.Features()
		writeJSON(w, 200, v)
	})
	s.route("GET /api/home", Login, 0, func(w http.ResponseWriter, r *req) {
		items := []any{}
		services, _ := store.ListServices(s.db)
		for _, sv := range services {
			if !sv.OnHome || !r.Access.Service(sv.ID, sv.NodeID) {
				continue
			}
			items = append(items, map[string]any{"type": "service", "id": sv.ID, "name": sv.Name, "url": "https://" + sv.Host,
				"group": sv.Group, "description": sv.Description, "icon": sv.Icon, "position": sv.Position, "auth": sv.Auth,
				"icon_url": "/api/icons/service/" + itoa(sv.ID) + "?v=" + sv.Icon, "health": s.health.upDown(sv.ID)})
		}
		writeJSON(w, 200, map[string]any{"email": r.Session.Email, "role": r.Access.Role.String(), "items": items,
			"summary": s.summary(r.Access), "logins": s.myLogins(r.Access), "todo": s.homeTodo(r.Access)})
	})
	// 일반 사용자의 서버 계정 (터미널·원격 화면 화면이 서버 이름과 계정을 여기서 얻는다)
	s.route("GET /api/logins", Login, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, map[string]any{"logins": s.myLogins(r.Access)})
	})
}

// myLogins는 일반 사용자가 들어갈 수 있는 서버와 계정이다. 서버 정보는 이름과 접속 여부만 준다.
func (s *Server) myLogins(a store.Access) []any {
	out := []any{}
	f := s.settings.Features()
	for _, id := range slices.Sorted(maps.Keys(a.Logins)) {
		n, err := store.FindNode(s.db, id)
		if err != nil {
			continue
		}
		var inv struct {
			Desktop *struct {
				Xvnc     bool `json:"xvnc"`
				Sessions []struct {
					Account string `json:"account"`
				} `json:"sessions"`
			} `json:"desktop"`
		}
		_ = json.Unmarshal(s.live.Inventory(id), &inv)
		e := map[string]any{"node_id": id, "name": n.Name, "account": a.Logins[id], "connected": s.connected(id),
			"terminal": f.Terminal, "desktop": f.Desktop && inv.Desktop != nil, "xvnc": inv.Desktop != nil && inv.Desktop.Xvnc, "desktop_running": false}
		if inv.Desktop != nil {
			for _, ds := range inv.Desktop.Sessions {
				if ds.Account == a.Logins[id] {
					e["desktop_running"] = true
				}
			}
		}
		out = append(out, e)
	}
	return out
}
