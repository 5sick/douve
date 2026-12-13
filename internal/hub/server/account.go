package server

import (
	"maps"
	"net/http"
	"slices"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

// 계정: 내 패스키·세션·복구 코드. 지우기·복구 코드 새로 만들기는 최근 재인증이 필요하다.
func (s *Server) accountRoutes() {
	s.route("GET /api/account/recovery", Login, 0, func(w http.ResponseWriter, r *req) {
		left, at, _ := store.RecoveryStatus(s.db, r.Session.UserID)
		writeJSON(w, 200, map[string]any{"remaining": left, "created_at": at, "total": store.RecoveryCodeCount})
	})

	// 새로 만들기: 기존 코드는 모두 무효. 비상 로그인 수단을 바꾸는 일이라 재인증 필요.
	s.route("POST /api/account/recovery/generate", Login, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		codes, err := s.db.GenerateRecoveryCodes(r.Session.UserID, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "recovery_codes_created", s.clientIP(r.Request), "web", r.Now)
		writeJSON(w, 200, map[string]any{"codes": codes})
	})

	s.route("GET /api/passkeys", Login, 0, func(w http.ResponseWriter, r *req) {
		keys, _ := store.ListPasskeys(s.db, r.Session.UserID)
		out := []any{}
		for _, k := range keys {
			out = append(out, map[string]any{"id": k.ID, "name": k.Name, "created_at": k.CreatedAt,
				"last_used_at": k.LastUsedAt, "transports": k.Transports})
		}
		writeJSON(w, 200, map[string]any{"passkeys": out})
	})

	s.route("POST /api/passkeys/delete", Login, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		id := b.int("id")
		if done, _ := store.DeletePasskey(s.db, r.Session.UserID, id); b == nil || !done {
			writeError(w, 404, "패스키를 찾을 수 없습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "passkey_deleted", s.clientIP(r.Request), itoa(id), r.Now)
		ok(w)
	})

	s.route("POST /api/passkeys/rename", Login, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		name := clipRunes(b.str("name"), 60)
		if done, _ := store.RenamePasskey(s.db, r.Session.UserID, b.int("id"), name); name == "" || !done {
			writeError(w, 400, "이름을 바꿀 수 없습니다")
			return
		}
		ok(w)
	})

	s.route("GET /api/sessions", Login, 0, func(w http.ResponseWriter, r *req) {
		list, _ := s.db.ListSessions(r.Session.UserID, r.Now)
		out := []any{}
		for _, x := range list {
			out = append(out, map[string]any{"hint": x.IDHint, "current": x.IDHint == r.Session.IDHint,
				"auth_method": x.AuthMethod, "created_at": x.CreatedAt, "last_seen_at": x.LastSeenAt,
				"ip": x.IP, "user_agent": x.UserAgent})
		}
		writeJSON(w, 200, map[string]any{"sessions": out})
	})

	s.route("POST /api/sessions/revoke", Login, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		hint := body(r).str("hint")
		if hint == "all" {
			_, _ = s.db.RevokeAllSessions(r.Session.UserID)
		} else {
			_ = s.db.RevokeSessionByHint(r.Session.UserID, hint)
		}
		s.audit(uid(r.Session.UserID), "session_revoked", s.clientIP(r.Request), hint, r.Now)
		ok(w)
	})
}

// 사용자·역할 관리 (관리자)
func (s *Server) userRoutes() {
	s.route("GET /api/users", Admin, 0, func(w http.ResponseWriter, r *req) {
		users, err := store.ListUsers(s.db)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		out := []any{}
		for _, u := range users {
			out = append(out, map[string]any{"id": u.ID, "email": u.Email, "role": u.Access.Role.String(),
				"nodes": store.SortedIDs(u.Access.Nodes), "services": store.SortedIDs(u.Access.Services), "logins": loginsJSON(u.Access),
				"created_at": u.CreatedAt, "last_login_at": u.LastLoginAt, "passkeys": u.Passkeys, "me": u.ID == r.Session.UserID})
		}
		writeJSON(w, 200, map[string]any{"users": out})
	})

	exists := func(table string, id int64) bool {
		var one int
		return s.db.QueryRow("SELECT 1 FROM "+table+" WHERE id = ?", id).Scan(&one) == nil
	}

	s.route("POST /api/users/update", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		id := b.int("id")
		u, err := store.FindUserByID(s.db, id)
		if err != nil {
			writeError(w, 404, "사용자를 찾을 수 없습니다")
			return
		}
		role, okRole := store.ParseRole(b.str("role"))
		if !okRole {
			writeError(w, 400, "역할은 admin, operator, app 중 하나입니다")
			return
		}
		var nodes, services []int64 // 없는 서버·서비스 id는 버린다
		for _, n := range b.ids("nodes") {
			if exists("nodes", n) {
				nodes = append(nodes, n)
			}
		}
		for _, sv := range b.ids("services") {
			if exists("services", sv) {
				services = append(services, sv)
			}
		}
		// 일반 사용자의 서버 계정 [{node, account}] (역할 app에만 저장된다)
		logins := map[int64]string{}
		if list, isList := b["logins"].([]any); isList {
			for _, e := range list {
				m, _ := e.(map[string]any)
				node, account := obj(m).int("node"), obj(m).str("account")
				if account == "" || !exists("nodes", node) {
					continue
				}
				if !termauth.ValidAccount(account) {
					writeError(w, 400, "서버 계정 이름이 잘못되었습니다 (영문 소문자·숫자·_.- 32자까지, root 제외): "+store.Clip(account, 40))
					return
				}
				logins[node] = account
			}
		}
		errLast := false
		err = s.db.Tx(func(tx *sqlTx) error {
			cur, err := store.LoadAccess(tx, id)
			if err != nil {
				return err
			}
			if cur.Admin() && role != store.RoleAdmin {
				if n, _ := store.CountAdmins(tx); n <= 1 {
					errLast = true
					return store.ErrExists
				}
			}
			if err := store.SetAccess(tx, id, role, nodes, services); err != nil {
				return err
			}
			return store.SetLogins(tx, id, logins)
		})
		if errLast {
			writeError(w, 409, "마지막 관리자는 바꿀 수 없습니다. 다른 관리자를 먼저 두세요")
			return
		}
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		a, _ := store.LoadAccess(s.db, id)
		detail := u.Email + " role=" + a.Role.String()
		for _, n := range store.SortedIDs(a.Nodes) {
			detail += " node:" + itoa(n)
		}
		for _, sv := range store.SortedIDs(a.Services) {
			detail += " service:" + itoa(sv)
		}
		for _, n := range slices.Sorted(maps.Keys(a.Logins)) {
			detail += " login:" + itoa(n) + "=" + a.Logins[n]
		}
		s.audit(uid(r.Session.UserID), "user_access_changed", s.clientIP(r.Request), detail, r.Now)
		s.pushRoutes() // 내부 길의 기기 권한도 바뀐다
		writeJSON(w, 200, map[string]any{"ok": true, "role": a.Role.String(), "nodes": store.SortedIDs(a.Nodes),
			"services": store.SortedIDs(a.Services), "logins": loginsJSON(a)})
	})

	s.route("POST /api/users/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		id := body(r).int("id")
		u, err := store.FindUserByID(s.db, id)
		if err != nil {
			writeError(w, 404, "사용자를 찾을 수 없습니다")
			return
		}
		if id == r.Session.UserID {
			writeError(w, 409, "자기 자신은 지울 수 없습니다")
			return
		}
		errLast := false
		err = s.db.Tx(func(tx *sqlTx) error {
			cur, err := store.LoadAccess(tx, id)
			if err != nil {
				return err
			}
			if cur.Admin() {
				if n, _ := store.CountAdmins(tx); n <= 1 {
					errLast = true
					return store.ErrExists
				}
			}
			_, err = store.DeleteUser(tx, id)
			return err
		})
		if errLast {
			writeError(w, 409, "마지막 관리자는 지울 수 없습니다")
			return
		}
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "user_deleted", s.clientIP(r.Request), u.Email, r.Now)
		s.pushRoutes() // 그 사람 기기를 내부 길에서 뺀다
		ok(w)
	})
}

func loginsJSON(a store.Access) []any {
	out := []any{}
	for _, n := range slices.Sorted(maps.Keys(a.Logins)) {
		out = append(out, map[string]any{"node": n, "account": a.Logins[n]})
	}
	return out
}
