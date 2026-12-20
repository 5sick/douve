package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sync"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/webauthn"
)

// 터미널 신뢰 목록: Agent가 터미널 열기·파일 전송·서버 작업 요청의 패스키 서명을 직접 확인하는 데 쓰는
// 키 목록. Hub가 장악돼도 사용자의 패스키 없이는 터미널을 열 수 없게 한다.
//   - Agent는 처음(과 관리자 패스키가 아직 없는 동안) 받은 목록만 그대로 믿고, 그다음 변경은 그 목록에
//     있는 관리자 패스키 서명이 있어야 받는다 (버전은 늘기만 한다).
//   - 형식과 서명 문장은 internal/termauth (Agent가 쓰는 바로 그 타입)를 그대로 쓴다.

type nodeTrust struct {
	version int64
	err     string
	at      int64
}

type trustBook struct {
	mu    sync.Mutex // 첫 판 만들기·승인을 한 줄로
	nodes map[int64]nodeTrust
}

func marshalCompact(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return string(bytes.TrimRight(b.Bytes(), "\n"))
}

// trustKey는 패스키 → 신뢰 목록의 키 항목이다. Agent(termauth)가 받지 않는 키면 false.
func trustKey(p store.Passkey) (termauth.Key, bool) {
	k, _, err := webauthn.ParseKey(p.PublicKeyCOSE)
	if err != nil {
		return termauth.Key{}, false
	}
	e := termauth.Key{ID: b64.EncodeToString(p.CredentialID), Alg: k.Alg}
	switch {
	case k.Alg == webauthn.AlgES256 && len(k.X) == 32 && len(k.Y) == 32:
		e.X, e.Y = b64.EncodeToString(k.X), b64.EncodeToString(k.Y)
	case k.Alg == webauthn.AlgEdDSA && len(k.X) == 32:
		e.X = b64.EncodeToString(k.X)
	case k.Alg == webauthn.AlgRS256 && len(k.N) >= 256 && len(k.N) <= 1024 && len(k.E) > 0 && len(k.E) <= 4:
		e.N, e.E = b64.EncodeToString(k.N), b64.EncodeToString(k.E)
	default:
		return termauth.Key{}, false
	}
	return e, true
}

// buildTrustSnapshot은 지금 사용자·패스키로 신뢰 목록을 만든다 (관리자: 모든 서버, 운영자: 허락된 서버,
// 일반 사용자: 정해 준 서버 계정만, 그 밖의 앱 사용자는 빠짐). hub.json allowed_emails는 항상 관리자.
func (s *Server) buildTrustSnapshot(version int64) string {
	t := termauth.Trust{V: 1, Version: version, Origin: s.cfg.Origin(), RPID: s.cfg.EffectiveRPID(), Keys: []termauth.Key{}}
	t.BackupKey, _ = store.GetSetting(s.db, recoveryKeySetting) // 데이터 백업 복구 공개키 (backups.go)
	users, _ := store.ListUsers(s.db)
	for _, u := range users {
		admin := u.Access.Admin() || slices.Contains(s.cfg.AllowedEmails, u.Email)
		operator := u.Access.Role == store.RoleOperator && len(u.Access.Nodes) > 0
		var logins []termauth.Login
		if !admin && !operator {
			for _, id := range slices.Sorted(maps.Keys(u.Access.Logins)) {
				if a := u.Access.Logins[id]; termauth.ValidAccount(a) {
					logins = append(logins, termauth.Login{Node: id, Account: a})
				}
			}
			if len(logins) == 0 {
				continue
			}
		}
		keys, _ := store.ListPasskeys(s.db, u.ID)
		for _, p := range keys {
			k, ok := trustKey(p)
			if !ok {
				continue
			}
			k.User = u.Email
			switch {
			case admin:
				k.Admin = true
			case operator:
				k.Nodes = store.SortedIDs(u.Access.Nodes)
			default:
				k.Logins = logins
			}
			t.Keys = append(t.Keys, k)
		}
	}
	return marshalCompact(t)
}

func parseTrust(snapshot string) termauth.Trust {
	var t termauth.Trust
	_ = json.Unmarshal([]byte(snapshot), &t)
	return t
}

// trustKeyIDs: nodeID가 0이 아니면 그 서버 터미널을 열 수 있는 키만, adminOnly면 관리자 키만.
func trustKeyIDs(snapshot string, adminOnly bool, nodeID int64) map[string]bool {
	out := map[string]bool{}
	for _, k := range parseTrust(snapshot).Keys {
		if adminOnly && !k.Admin {
			continue
		}
		if nodeID != 0 && !k.Admin && !slices.Contains(k.Nodes, nodeID) &&
			!slices.ContainsFunc(k.Logins, func(l termauth.Login) bool { return l.Node == nodeID }) {
			continue
		}
		out[k.ID] = true
	}
	return out
}

// sameTrustContent: 버전을 뺀 내용이 같은지 (C++ Hub가 만든 판과도 비교된다 — 글자가 아닌 내용으로)
func sameTrustContent(a, b string) bool {
	var x, y map[string]any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	delete(x, "version")
	delete(y, "version")
	return reflect.DeepEqual(x, y)
}

type trustState struct {
	version  int64
	snapshot string
	pending  bool // 지금 사용자·패스키와 달라 관리자 승인이 필요하다
}

// trustState는 지금 판이다. 첫 판, 또는 관리자 패스키가 아직 없는 동안(아무도 서명할 수 없음)은 서명 없이
// 새 판을 만든다. Agent도 이 경우에만 서명 없는 판을 받는다.
func (s *Server) trustState() trustState {
	s.trust.mu.Lock()
	created := false
	latest, err := store.LatestTrust(s.db)
	found := err == nil
	if !found || len(trustKeyIDs(latest.Snapshot, true, 0)) == 0 {
		v := latest.Version
		if !found || !sameTrustContent(latest.Snapshot, s.buildTrustSnapshot(v)) {
			r := store.TrustRecord{Version: v + 1, Snapshot: s.buildTrustSnapshot(v + 1), CreatedAt: s.now()}
			created, _ = store.InsertTrust(s.db, r)
			latest = r
		}
	}
	st := trustState{version: latest.Version, snapshot: latest.Snapshot,
		pending: !sameTrustContent(latest.Snapshot, s.buildTrustSnapshot(latest.Version))}
	s.trust.mu.Unlock()
	if created {
		s.sendTrust(0)
	}
	return st
}

func (s *Server) trustMessage() proto.TrustRecords {
	recs, _ := store.TrustRecords(s.db, 50)
	out := []termauth.Record{}
	for _, r := range recs {
		rec := termauth.Record{Snapshot: r.Snapshot}
		if r.Sig != "" {
			var a termauth.Assertion
			if json.Unmarshal([]byte(r.Sig), &a) == nil {
				rec.Sig = &a
			}
		}
		out = append(out, rec)
	}
	return proto.TrustRecords{Type: proto.TermTrust, Records: out}
}

// sendTrust: nodeID 0이면 모든 노드
func (s *Server) sendTrust(nodeID int64) {
	msg := s.trustMessage()
	if nodeID != 0 {
		s.sendAgent(nodeID, msg)
		return
	}
	s.broadcastAgents(msg)
}

func (s *Server) pushTrustTo(nodeID int64) {
	s.trustState() // 첫 판 준비 (새로 만들었으면 이미 모두에게 보냄)
	s.sendTrust(nodeID)
}

func (s *Server) trustStatusJSON() map[string]any {
	st := s.trustState()
	keys := func(snap string) []any {
		out := []any{}
		for _, k := range parseTrust(snap).Keys {
			nodes := k.Nodes
			if nodes == nil {
				nodes = []int64{}
			}
			logins := k.Logins
			if logins == nil {
				logins = []termauth.Login{}
			}
			out = append(out, map[string]any{"id": k.ID, "user": k.User, "admin": k.Admin, "nodes": nodes, "logins": logins})
		}
		return out
	}
	v := map[string]any{"version": st.version, "pending": st.pending, "keys": keys(st.snapshot),
		"backup_key": parseTrust(st.snapshot).BackupKey}
	if st.pending {
		want := s.buildTrustSnapshot(st.version)
		v["desired"], v["desired_backup_key"] = keys(want), parseTrust(want).BackupKey
	}
	names := map[string]string{} // 패스키 이름 (화면 표시용)
	users, _ := store.ListUsers(s.db)
	for _, u := range users {
		ks, _ := store.ListPasskeys(s.db, u.ID)
		for _, k := range ks {
			names[b64.EncodeToString(k.CredentialID)] = k.Name
		}
	}
	v["key_names"] = names
	nodes := []any{}
	list, _ := store.ListNodes(s.db)
	s.trust.mu.Lock()
	for _, n := range list {
		e := map[string]any{"id": n.ID, "name": n.Name, "connected": s.connected(n.ID)}
		if nt, ok := s.trust.nodes[n.ID]; ok {
			e["version"] = nt.version
			if nt.err != "" {
				e["error"] = nt.err
			}
		}
		nodes = append(nodes, e)
	}
	s.trust.mu.Unlock()
	v["nodes"] = nodes
	return v
}

// allowCredentials는 내 패스키 중 keys에 있는 것이다.
func (s *Server) allowCredentials(userID int64, keys map[string]bool) []map[string]string {
	mine, _ := store.ListPasskeys(s.db, userID)
	out := []map[string]string{}
	for _, k := range mine {
		if id := b64.EncodeToString(k.CredentialID); keys[id] {
			out = append(out, map[string]string{"type": "public-key", "id": id})
		}
	}
	return out
}

func (s *Server) publicKeyRequest(challenge []byte, timeout int, creds []map[string]string) map[string]any {
	return map[string]any{"challenge": b64.EncodeToString(challenge), "rpId": s.cfg.EffectiveRPID(), "timeout": timeout,
		"userVerification": "required", "allowCredentials": creds}
}

// verifySigned는 브라우저가 보낸 패스키 서명을 확인한다 (내 패스키·challenge·origin·카운터).
// allowed가 있으면 그 키만. 실패하면 응답을 쓰고 nil.
func (s *Server) verifySigned(w http.ResponseWriter, r *req, cred obj, challenge []byte, allowed map[string]bool,
	notAllowed, label string) *termauth.Assertion {
	a, okA := parseAssertion(cred)
	if !okA {
		writeError(w, 400, "잘못된 응답 형식")
		return nil
	}
	key, err := store.FindPasskeyByCredentialID(s.db, a.ID)
	if err != nil || key.UserID != r.Session.UserID || allowed != nil && !allowed[b64.EncodeToString(a.ID)] {
		writeError(w, 401, notAllowed)
		return nil
	}
	count, err := webauthn.VerifyAssertion(a.ClientData, a.AuthData, a.Sig, key.PublicKeyCOSE, key.SignCount, s.expect(challenge))
	if err != nil {
		s.audit(uid(r.Session.UserID), "reauth_failed", s.clientIP(r.Request), label+": "+err.Error(), r.Now)
		writeError(w, 401, "패스키 확인 실패")
		return nil
	}
	_ = store.UpdatePasskeyUse(s.db, key.ID, count, r.Now)
	return &termauth.Assertion{ID: b64.EncodeToString(a.ID), ClientData: b64.EncodeToString(a.ClientData),
		AuthData: b64.EncodeToString(a.AuthData), Signature: b64.EncodeToString(a.Sig)}
}

func (s *Server) trustRoutes() {
	onAgentMsg(s, proto.TrustStatus, func(nodeID int64, msg *proto.TrustState) any {
		s.trust.mu.Lock()
		s.trust.nodes[nodeID] = nodeTrust{msg.Version, store.Clip(msg.Error, 300), s.now()}
		s.trust.mu.Unlock()
		return nil
	})
	s.onConnect = append(s.onConnect, s.pushTrustTo) // Agent가 터미널 열기 서명을 직접 확인한다

	// 신뢰 목록 상태 (관리자): 승인 대기 변경, 서버별 반영 버전
	s.route("GET /api/terminal/trust", Admin, 0, func(w http.ResponseWriter, r *req) {
		writeJSON(w, 200, s.trustStatusJSON())
	})

	// 변경 승인 1) 서명할 새 판 (관리자 패스키 중 서버들이 이미 믿는 것만)
	s.route("POST /api/terminal/trust/options", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		st := s.trustState()
		if !st.pending {
			writeError(w, 409, "승인할 변경이 없습니다")
			return
		}
		next := st.version
		s.trust.mu.Lock()
		for _, nt := range s.trust.nodes {
			next = max(next, nt.version)
		}
		s.trust.mu.Unlock()
		next++
		creds := s.allowCredentials(r.Session.UserID, trustKeyIDs(st.snapshot, true, 0))
		if len(creds) == 0 {
			writeError(w, 409, "서버들이 믿는 관리자 패스키가 이 계정에 없습니다. 기존 관리자 패스키가 있는 계정·기기에서 승인하세요")
			return
		}
		snapshot := s.buildTrustSnapshot(next)
		p, _ := json.Marshal(map[string]any{"user_id": r.Session.UserID, "base": st.version, "snapshot": snapshot})
		pending, err := store.PutPending(s.db, "termtrust", string(p), 300, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending,
			"publicKey": s.publicKeyRequest(termauth.TrustChallenge(snapshot), 120000, creds)})
	})

	// 변경 승인 2) 서명 확인 → 저장 → 모든 Agent에 전송
	s.route("POST /api/terminal/trust/sign", Admin, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		raw, err := s.db.TakePending(b.str("pending"), "termtrust", r.Now)
		var p struct {
			UserID   int64  `json:"user_id"`
			Base     int64  `json:"base"`
			Snapshot string `json:"snapshot"`
		}
		if err != nil || json.Unmarshal([]byte(raw), &p) != nil || p.UserID != r.Session.UserID {
			writeError(w, 400, "만료된 요청입니다. 다시 시도하세요")
			return
		}
		st := s.trustState()
		if p.Base != st.version {
			writeError(w, 409, "그사이 신뢰 목록이 바뀌었습니다. 다시 시도하세요")
			return
		}
		a := s.verifySigned(w, r, b.obj("credential"), termauth.TrustChallenge(p.Snapshot), trustKeyIDs(st.snapshot, true, 0),
			"서버들이 믿는 관리자 패스키가 아닙니다", "terminal trust")
		if a == nil {
			return
		}
		t := parseTrust(p.Snapshot)
		rec := store.TrustRecord{Version: t.Version, Snapshot: p.Snapshot, Sig: marshalCompact(a),
			SignerID: uid(r.Session.UserID), CreatedAt: r.Now}
		s.trust.mu.Lock()
		inserted, _ := store.InsertTrust(s.db, rec)
		s.trust.mu.Unlock()
		if !inserted {
			writeError(w, 409, "그사이 신뢰 목록이 바뀌었습니다. 다시 시도하세요")
			return
		}
		keyName := ""
		if id, err := b64.DecodeString(a.ID); err == nil {
			if k, err := store.FindPasskeyByCredentialID(s.db, id); err == nil {
				keyName = k.Name
			}
		}
		s.audit(uid(r.Session.UserID), "terminal_trust_signed", s.clientIP(r.Request),
			"v"+itoa(t.Version)+" 키 "+itoa(int64(len(t.Keys)))+"개 ("+keyName+")", r.Now)
		s.sendTrust(0)
		writeJSON(w, 200, s.trustStatusJSON())
	})
}

func sha256Sum(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
