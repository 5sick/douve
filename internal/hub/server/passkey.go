package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/5sick/douve/internal/hub/auth"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/webauthn"
)

// 패스키(WebAuthn) 로그인·등록·재인증·초대 수락.
// 흐름: options(챌린지 발급, pending에 저장) → 브라우저 navigator.credentials → verify(챌린지 1회 소모 후 확인)

const (
	challengeTTL = 300
	timeoutMs    = 120000
)

var b64 = base64.RawURLEncoding

// userHandle은 개인정보가 없는 고정 값이다 (userId에서 유도, C++과 같다).
func userHandle(userID int64) []byte {
	h := sha256.Sum256([]byte("douve-user:" + itoa(userID)))
	return h[:16]
}

// challengePayload는 pending에 담는 값이다 (C++과 같은 JSON 키 — 전환 중 남은 값도 읽는다).
type challengePayload struct {
	Challenge string `json:"challenge"`
	Purpose   string `json:"purpose"`
	UserID    int64  `json:"user_id"`
	Rd        string `json:"rd"`
}

func (s *Server) newChallenge(purpose string, userID int64, rd string, now int64) (pending string, ch []byte, err error) {
	ch = make([]byte, 32)
	if _, err := rand.Read(ch); err != nil {
		return "", nil, err
	}
	p := challengePayload{Challenge: b64.EncodeToString(ch), Purpose: purpose, UserID: userID, Rd: rd}
	raw, _ := json.Marshal(p)
	pending, err = store.PutPending(s.db, "webauthn", string(raw), challengeTTL, now)
	return pending, ch, err
}

func (s *Server) takeChallenge(id, purpose string, now int64) (*challengePayload, []byte, error) {
	raw, err := s.db.TakePending(id, "webauthn", now)
	if err != nil {
		return nil, nil, err
	}
	var p challengePayload
	if json.Unmarshal([]byte(raw), &p) != nil || p.Purpose != purpose {
		return nil, nil, store.ErrNotFound
	}
	ch, err := b64.DecodeString(p.Challenge)
	if err != nil {
		return nil, nil, store.ErrNotFound
	}
	return &p, ch, nil
}

func descriptors(keys []store.Passkey) []map[string]string {
	out := []map[string]string{}
	for _, k := range keys {
		out = append(out, map[string]string{"type": "public-key", "id": b64.EncodeToString(k.CredentialID)})
	}
	return out
}

// registrationOptions는 등록용 publicKey 옵션이다 (로그인 사용자 등록·초대 수락 공통).
func (s *Server) registrationOptions(userID int64, email string, ch []byte, existing []store.Passkey) map[string]any {
	params := []map[string]any{}
	for _, alg := range []int{webauthn.AlgES256, webauthn.AlgEdDSA, webauthn.AlgRS256} {
		params = append(params, map[string]any{"type": "public-key", "alg": alg})
	}
	return map[string]any{
		"challenge":        b64.EncodeToString(ch),
		"rp":               map[string]string{"id": s.cfg.EffectiveRPID(), "name": s.cfg.RPName},
		"user":             map[string]string{"id": b64.EncodeToString(userHandle(userID)), "name": email, "displayName": email},
		"pubKeyCredParams": params,
		"timeout":          timeoutMs,
		"attestation":      "none",
		"authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true,
			"userVerification": "required"},
		"excludeCredentials": descriptors(existing),
	}
}

func (s *Server) expect(ch []byte) webauthn.Expectations {
	return webauthn.Expectations{Challenge: ch, Origin: s.cfg.Origin(), RPID: s.cfg.EffectiveRPID(), RequireUV: true}
}

// assertion은 브라우저가 보낸 인증 응답이다.
type assertion struct {
	ID, ClientData, AuthData, Sig []byte
	UserHandle                    []byte
	HasUserHandle                 bool
}

func decodeB64(o obj, k string) ([]byte, bool) {
	v, ok := o[k].(string)
	if !ok {
		return nil, false
	}
	b, err := b64.DecodeString(strings.TrimRight(v, "="))
	return b, err == nil
}

func parseAssertion(cred obj) (*assertion, bool) {
	resp := cred.obj("response")
	if cred == nil || resp == nil {
		return nil, false
	}
	a := &assertion{}
	var ok1, ok2, ok3, ok4 bool
	a.ID, ok1 = decodeB64(cred, "id")
	a.ClientData, ok2 = decodeB64(resp, "clientDataJSON")
	a.AuthData, ok3 = decodeB64(resp, "authenticatorData")
	a.Sig, ok4 = decodeB64(resp, "signature")
	if v, present := resp["userHandle"]; present && v != nil {
		a.HasUserHandle = true
		a.UserHandle, _ = decodeB64(resp, "userHandle")
	}
	return a, ok1 && ok2 && ok3 && ok4
}

func transportsOf(resp obj) string {
	var out []string
	arr, _ := resp["transports"].([]any)
	for _, t := range arr {
		if v, ok := t.(string); ok && len(v) < 16 && !strings.Contains(v, ",") {
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
}

func defaultKeyName(n int) string { return "패스키 " + itoa(int64(n+1)) }

func (s *Server) passkeyRoutes() {
	// ---- 로그인 (아이디 입력 없이 패스키만으로: discoverable credential) ----
	s.route("POST /auth/passkey/login/options", Public, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		_ = store.PurgeExpiredPending(s.db, r.Now)
		b := body(r)
		rd := auth.SafeRedirect(b.str("rd"), s.cfg, "/")
		pending, ch, err := s.newChallenge("login", 0, rd, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": map[string]any{
			"challenge": b64.EncodeToString(ch), "rpId": s.cfg.EffectiveRPID(), "timeout": timeoutMs,
			"userVerification": "required", "allowCredentials": []any{}}})
	})

	s.route("POST /auth/passkey/login/verify", Public, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		ip := s.clientIP(r.Request)
		b := body(r)
		if b == nil {
			writeError(w, 400, "잘못된 요청")
			return
		}
		p, ch, err := s.takeChallenge(b.str("pending"), "login", r.Now)
		if err != nil {
			writeError(w, 400, "만료되었거나 이미 사용된 요청입니다. 다시 시도하세요")
			return
		}
		a, ok := parseAssertion(b.obj("credential"))
		if !ok {
			writeError(w, 400, "잘못된 응답 형식")
			return
		}
		key, err := store.FindPasskeyByCredentialID(s.db, a.ID)
		if err != nil {
			s.audit(nil, "login_failed", ip, "passkey: 등록되지 않은 패스키", r.Now)
			writeError(w, 401, "등록되지 않은 패스키입니다")
			return
		}
		if a.HasUserHandle && subtle.ConstantTimeCompare(a.UserHandle, userHandle(key.UserID)) != 1 {
			s.audit(uid(key.UserID), "login_failed", ip, "passkey: userHandle 불일치", r.Now)
			writeError(w, 401, "패스키 확인 실패")
			return
		}
		count, err := webauthn.VerifyAssertion(a.ClientData, a.AuthData, a.Sig, key.PublicKeyCOSE, key.SignCount, s.expect(ch))
		if err != nil {
			s.audit(uid(key.UserID), "login_failed", ip, "passkey: "+err.Error(), r.Now)
			writeError(w, 401, "패스키 확인 실패")
			return
		}
		u, err := store.FindUserByID(s.db, key.UserID)
		// 허용 목록에서 빠진 사용자는 패스키가 있어도 로그인 불가
		if err != nil || !s.emailAllowed(u.Email) {
			s.audit(uid(key.UserID), "login_denied", ip, "passkey: 허용 목록에 없음", r.Now)
			writeError(w, 403, "로그인이 허용되지 않은 계정입니다")
			return
		}
		_ = store.UpdatePasskeyUse(s.db, key.ID, count, r.Now)
		if err := s.startSession(w, r, u.ID, "passkey"); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		// fetch로 부르므로 리다이렉트 대신 JSON으로 다음 주소
		writeJSON(w, 200, map[string]string{"redirect": p.Rd})
	})

	// ---- 등록 (로그인한 상태에서만, 기존 패스키가 있으면 재인증 필요) ----
	s.route("POST /auth/passkey/register/options", Public, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if r.Session == nil {
			writeError(w, 401, "로그인이 필요합니다")
			return
		}
		existing, _ := store.ListPasskeys(s.db, r.Session.UserID)
		if len(existing) > 0 && !s.reauthFresh(r.Session, r.Now) {
			writeError(w, 403, "reauth_required")
			return
		}
		pending, ch, err := s.newChallenge("register", r.Session.UserID, "", r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending,
			"publicKey": s.registrationOptions(r.Session.UserID, r.Session.Email, ch, existing)})
	})

	s.route("POST /auth/passkey/register/verify", Public, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if r.Session == nil {
			writeError(w, 401, "로그인이 필요합니다")
			return
		}
		b := body(r)
		if b == nil {
			writeError(w, 400, "잘못된 요청")
			return
		}
		p, ch, err := s.takeChallenge(b.str("pending"), "register", r.Now)
		if err != nil || p.UserID != r.Session.UserID {
			writeError(w, 400, "만료되었거나 이미 사용된 요청입니다. 다시 시도하세요")
			return
		}
		resp := b.obj("credential").obj("response")
		cd, ok1 := decodeB64(resp, "clientDataJSON")
		att, ok2 := decodeB64(resp, "attestationObject")
		if !ok1 || !ok2 {
			writeError(w, 400, "잘못된 응답 형식")
			return
		}
		cred, err := webauthn.VerifyRegistration(cd, att, s.expect(ch))
		if err != nil {
			s.audit(uid(r.Session.UserID), "passkey_register_failed", s.clientIP(r.Request), err.Error(), r.Now)
			writeError(w, 400, "패스키 등록 실패: "+err.Error())
			return
		}
		name := clipRunes(b.str("name"), 60)
		if name == "" {
			n, _ := store.ListPasskeys(s.db, r.Session.UserID)
			name = defaultKeyName(len(n))
		}
		if _, err := s.db.InsertPasskey(store.Passkey{UserID: r.Session.UserID, CredentialID: cred.CredentialID,
			PublicKeyCOSE: cred.KeyBytes, SignCount: cred.SignCount, Name: name, Transports: transportsOf(resp), CreatedAt: r.Now}); err != nil {
			if errors.Is(err, store.ErrExists) {
				writeError(w, 409, "이미 등록된 패스키입니다")
			} else {
				writeError(w, 500, "서버 오류")
			}
			return
		}
		if tok := sessionToken(r.Request); tok != "" {
			_ = s.db.MarkReauth(tok, r.Now)
		}
		s.audit(uid(r.Session.UserID), "passkey_registered", s.clientIP(r.Request), name, r.Now)
		writeJSON(w, 200, map[string]any{"ok": true, "name": name})
	})

	// ---- 초대 수락 (로그인 없이, 1회용 초대 토큰으로 첫 패스키 등록 → 사용자 허용 + 로그인) ----
	tokenHash := func(token string) string {
		h := sha256.Sum256([]byte(token))
		return hex.EncodeToString(h[:])
	}
	s.route("POST /auth/invite/options", Public, sameOriginCheck|limitCheck, func(w http.ResponseWriter, r *req) {
		token := body(r).str("token")
		email, err := store.PeekInvite(s.db, token, r.Now)
		if err != nil {
			s.audit(nil, "invite_invalid", s.clientIP(r.Request), "", r.Now)
			writeError(w, 404, "초대 링크가 없거나 만료되었거나 이미 사용되었습니다")
			return
		}
		u, err := store.FindOrCreateUser(s.db, email, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		// 챌린지는 이 초대 토큰으로 발급된 것 (rd 칸에 토큰 해시)
		pending, ch, err := s.newChallenge("invite", u.ID, tokenHash(token), r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		existing, _ := store.ListPasskeys(s.db, u.ID)
		writeJSON(w, 200, map[string]any{"pending": pending, "email": email,
			"publicKey": s.registrationOptions(u.ID, email, ch, existing)})
	})

	s.route("POST /auth/invite/verify", Public, sameOriginCheck|limitCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "잘못된 요청")
			return
		}
		token := b.str("token")
		p, ch, err := s.takeChallenge(b.str("pending"), "invite", r.Now)
		if err != nil || p.Rd != tokenHash(token) {
			writeError(w, 400, "만료되었거나 이미 사용된 요청입니다. 링크를 다시 여세요")
			return
		}
		u, uerr := store.FindUserByID(s.db, p.UserID)
		resp := b.obj("credential").obj("response")
		cd, ok1 := decodeB64(resp, "clientDataJSON")
		att, ok2 := decodeB64(resp, "attestationObject")
		if uerr != nil || !ok1 || !ok2 {
			writeError(w, 400, "잘못된 응답 형식")
			return
		}
		ip := s.clientIP(r.Request)
		cred, err := webauthn.VerifyRegistration(cd, att, s.expect(ch))
		if err != nil {
			s.audit(uid(u.ID), "passkey_register_failed", ip, "invite: "+err.Error(), r.Now)
			writeError(w, 400, "패스키 등록 실패: "+err.Error())
			return
		}
		// 이미 들어올 수 있던 사람(내 새 기기 추가)은 역할을 바꾸지 않는다 — 역할은 사용자 관리에서
		keys, _ := store.ListPasskeys(s.db, u.ID)
		existing := len(keys) > 0 || store.UserAllowed(s.db, u.Email)
		if okc, _ := store.ConsumeInvite(s.db, token, r.Now); !okc {
			writeError(w, 409, "초대 링크가 이미 사용되었거나 만료되었습니다")
			return
		}
		name := clipRunes(b.str("name"), 60)
		if name == "" {
			name = defaultKeyName(len(keys))
		}
		if _, err := s.db.InsertPasskey(store.Passkey{UserID: u.ID, CredentialID: cred.CredentialID,
			PublicKeyCOSE: cred.KeyBytes, SignCount: cred.SignCount, Name: name, Transports: transportsOf(resp), CreatedAt: r.Now}); err != nil {
			if errors.Is(err, store.ErrExists) {
				writeError(w, 409, "이미 등록된 패스키입니다")
			} else {
				writeError(w, 500, "서버 오류")
			}
			return
		}
		_ = store.SetUserAllowed(s.db, u.ID, true)
		acc, _ := store.LoadAccess(s.db, u.ID)
		role := acc.Role.String()
		if !existing { // 새 사용자는 초대할 때 정한 역할·권한으로
			ia, err := store.InviteAccessOf(s.db, token)
			if err != nil {
				ia = store.InviteAccess{Role: store.RoleApp}
			}
			_ = s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, u.ID, ia.Role, ia.Nodes, ia.Services) })
			role = ia.Role.String()
		}
		s.audit(uid(u.ID), "invite_accepted", ip, u.Email+" "+name+" role="+role, r.Now)
		if err := s.startSession(w, r, u.ID, "passkey"); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		ok(w)
	})

	// ---- 재인증 (민감한 작업 전, 내 패스키 중 하나로) ----
	s.route("POST /auth/passkey/reauth/options", Public, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if r.Session == nil {
			writeError(w, 401, "로그인이 필요합니다")
			return
		}
		keys, _ := store.ListPasskeys(s.db, r.Session.UserID)
		if len(keys) == 0 {
			writeError(w, 409, "등록된 패스키가 없습니다")
			return
		}
		pending, ch, err := s.newChallenge("reauth", r.Session.UserID, "", r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "publicKey": map[string]any{
			"challenge": b64.EncodeToString(ch), "rpId": s.cfg.EffectiveRPID(), "timeout": timeoutMs,
			"userVerification": "required", "allowCredentials": descriptors(keys)}})
	})

	s.route("POST /auth/passkey/reauth/verify", Public, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		if r.Session == nil {
			writeError(w, 401, "로그인이 필요합니다")
			return
		}
		b := body(r)
		if b == nil {
			writeError(w, 400, "잘못된 요청")
			return
		}
		p, ch, err := s.takeChallenge(b.str("pending"), "reauth", r.Now)
		if err != nil || p.UserID != r.Session.UserID {
			writeError(w, 400, "만료된 요청입니다")
			return
		}
		a, okA := parseAssertion(b.obj("credential"))
		if !okA {
			writeError(w, 400, "잘못된 응답 형식")
			return
		}
		key, err := store.FindPasskeyByCredentialID(s.db, a.ID)
		if err != nil || key.UserID != r.Session.UserID {
			writeError(w, 401, "내 패스키가 아닙니다")
			return
		}
		count, err := webauthn.VerifyAssertion(a.ClientData, a.AuthData, a.Sig, key.PublicKeyCOSE, key.SignCount, s.expect(ch))
		if err != nil {
			s.audit(uid(r.Session.UserID), "reauth_failed", s.clientIP(r.Request), err.Error(), r.Now)
			writeError(w, 401, "패스키 확인 실패")
			return
		}
		_ = store.UpdatePasskeyUse(s.db, key.ID, count, r.Now)
		if tok := sessionToken(r.Request); tok != "" {
			_ = s.db.MarkReauth(tok, r.Now)
		}
		s.audit(uid(r.Session.UserID), "reauth", s.clientIP(r.Request), key.Name, r.Now)
		ok(w)
	})
}

// clipRunes는 C++ substr(0, n)처럼 바이트로 자르되 UTF-8 글자 중간은 피한다.
func clipRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
