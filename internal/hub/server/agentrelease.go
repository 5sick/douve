package server

// Agent 업데이트 승인. 공식 릴리스 키(또는 hub.json release_keys)로 서명되지 않은 Agent 판은 관리자가 패스키로
// 한 번 승인해야 올린다. 서명 문장에 판·체크섬 목록·대상 서버 목록을 담고(termauth.ReleaseStatement),
// Agent가 자기 신뢰 목록으로 승인을 직접 확인하므로 Hub가 목록이나 파일을 바꾸면 Agent가 받지 않는다.
// 다만 승인 화면은 Hub가 내주므로, 장악된 Hub는 화면과 다른 판에 서명받을 수 있다 (SECURITY.md).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/sign"
	"github.com/5sick/douve/internal/termauth"
)

const settingReleaseApproval = "agent_release_approval"

type storedReleaseApproval struct {
	Key      string                   `json:"key"` // rolloutHaltValue(releaseKey)
	Version  string                   `json:"version"`
	By       string                   `json:"by"`
	At       int64                    `json:"at"`
	Approval termauth.ReleaseApproval `json:"approval"`
}

func releaseSumsSHA256(rel *cluster.Release) string {
	sum := sha256.Sum256([]byte(rel.Sums))
	return hex.EncodeToString(sum[:])
}

// releaseSignedByTrustedKey: 공식 키나 hub.json release_keys로 서명된 판인가 (승인 없이 올린다).
func (s *Server) releaseSignedByTrustedKey(rel *cluster.Release) bool {
	if rel.Signature == "" {
		return false
	}
	keys := sign.OfficialKeys()
	for _, k := range s.cfg.ReleaseKeys {
		if p, err := sign.ParsePublicKey(k); err == nil {
			keys = append(keys, p)
		}
	}
	trusted, err := sign.Verify(keys, []byte(rel.Sums), rel.Signature)
	return err == nil && sign.CommentField(trusted, "version") == rel.Version
}

func (s *Server) storedApproval(rel *cluster.Release) *storedReleaseApproval {
	v, ok := store.GetSetting(s.db, settingReleaseApproval)
	var a storedReleaseApproval
	if !ok || json.Unmarshal([]byte(v), &a) != nil || a.Key != rolloutHaltValue(releaseKey(rel)) {
		return nil
	}
	return &a
}

// releaseApproval은 지금 판의 관리자 승인이다 (없으면 nil).
func (s *Server) releaseApproval(rel *cluster.Release) *termauth.ReleaseApproval {
	if a := s.storedApproval(rel); a != nil {
		return &a.Approval
	}
	return nil
}

// releaseReady: 올려도 되는 판인가 (믿는 키의 서명 또는 관리자 승인).
func (s *Server) releaseReady(rel *cluster.Release) bool {
	return s.releaseSignedByTrustedKey(rel) || s.releaseApproval(rel) != nil
}

// 승인 유효 기간에서 빼 두는 여유: 지시받은 Agent가 내려받고 확인할 시간, Hub·Agent 시계 차이.
const releaseApprovalMargin = 10 * 60

// releaseOKFor: 이 서버에 지금 판을 지시해도 되는가. 믿는 키의 서명이 있거나, 관리자 승인이 아직 유효하고
// 이 서버를 담고 있어야 한다. 승인 뒤에 추가한 서버나 승인이 만료된 뒤 붙은 서버는 Agent가 거부하므로
// 지시하지 않고 다시 승인받는다 (지시하면 "올라오지 않음"으로 전체가 멈춘다).
func (s *Server) releaseOKFor(rel *cluster.Release, nodeID int64) bool {
	if s.releaseSignedByTrustedKey(rel) {
		return true
	}
	a := s.storedApproval(rel)
	return a != nil && slices.Contains(a.Approval.Nodes, nodeID) &&
		s.now()-a.Approval.TS < int64(termauth.ReleaseApprovalMaxAge.Seconds())-releaseApprovalMargin
}

// releaseTargets는 이 판을 받을 수 있는 등록된 서버 id다 (오름차순). 꺼져 있는 서버도 넣는다.
func releaseTargets(nodes []store.Node, rel *cluster.Release) []int64 {
	var ids []int64
	for _, n := range nodes {
		if _, ok := rel.SHA256[n.Arch]; ok {
			ids = append(ids, n.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

func (s *Server) agentReleaseRoutes() {
	s.route("GET /api/agent-release", Admin, 0, func(w http.ResponseWriter, r *req) {
		rel := cluster.LoadRelease(s.cfg.AgentDir)
		if rel == nil {
			writeJSON(w, 200, map[string]any{"release": nil})
			return
		}
		nodes, _ := store.ListNodes(s.db)
		list := []map[string]any{}
		for _, n := range nodes {
			_, ok := rel.SHA256[n.Arch]
			list = append(list, map[string]any{"id": n.ID, "name": n.Name, "version": n.AgentVersion,
				"connected": s.connected(n.ID), "edge": n.Edge, "target": ok, "current": n.AgentVersion == rel.Version, "approved": s.releaseOKFor(rel, n.ID)})
		}
		out := map[string]any{"release": map[string]any{"version": rel.Version, "sums_sha256": releaseSumsSHA256(rel)},
			"needs_approval": !s.releaseSignedByTrustedKey(rel), "approved": nil, "nodes": list}
		if a := s.storedApproval(rel); a != nil {
			out["approved"] = map[string]any{"by": a.By, "at": a.At, "nodes": a.Approval.Nodes}
		}
		s.rel.stepMu.Lock()
		roll := s.rel.roll
		s.rel.stepMu.Unlock()
		if roll.key == releaseKey(rel) {
			out["rollout"] = map[string]any{"node": roll.node, "halted": roll.halted}
		}
		writeJSON(w, 200, out)
	})

	// 승인 1) 서명할 문장: 지금 판·체크섬 목록·등록된 서버 전부. 서버들이 믿는 관리자 패스키만 고르게 한다.
	s.route("POST /api/agent-release/options", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		rel := cluster.LoadRelease(s.cfg.AgentDir)
		if rel == nil {
			writeError(w, 404, "올릴 Agent 판이 없습니다")
			return
		}
		if s.releaseSignedByTrustedKey(rel) {
			writeError(w, 409, "믿는 키로 서명된 판이라 승인이 필요 없습니다")
			return
		}
		nodes, err := store.ListNodes(s.db)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		targets := releaseTargets(nodes, rel)
		if len(targets) == 0 {
			writeError(w, 409, "이 판을 받을 서버가 없습니다")
			return
		}
		if mine, _ := store.ListPasskeys(s.db, r.Session.UserID); len(mine) == 0 {
			writeError(w, 409, "passkey_required")
			return
		}
		creds := s.allowCredentials(r.Session.UserID, trustKeyIDs(s.trustState().snapshot, true, 0))
		if len(creds) == 0 {
			writeError(w, 409, "term_trust_missing")
			return
		}
		t := ticket{UserID: r.Session.UserID, Name: rel.Version, SHA256: releaseSumsSHA256(rel), Nodes: targets,
			Action: rolloutHaltValue(releaseKey(rel)), TS: r.Now, Nonce: store.RandomToken(18)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "agentrelease", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "nodes": targets, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ReleaseStatement(t.Name, t.SHA256, t.Nodes, t.TS, t.Nonce)), 60000, creds)})
	})

	// 멈춘 업데이트 다시 시작 (관리자). 멈춘 원인(서버가 느리거나 꺼져 있었음)을 해결한 뒤에 쓴다.
	// 승인·서명 확인은 그대로다: 승인 없는 판을 올리게 하지는 않는다.
	s.route("POST /api/agent-release/resume", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		rel := cluster.LoadRelease(s.cfg.AgentDir)
		if rel == nil {
			writeError(w, 404, "올릴 Agent 판이 없습니다")
			return
		}
		key := releaseKey(rel)
		s.rel.stepMu.Lock()
		v, _ := store.GetSetting(s.db, settingRolloutHalted)
		halted := v == rolloutHaltValue(key) || s.rel.roll.key == key && s.rel.roll.halted
		if halted {
			_ = store.DeleteSetting(s.db, settingRolloutHalted)
			s.rel.roll = rolloutState{key: key}
		}
		s.rel.stepMu.Unlock()
		if !halted {
			writeError(w, 409, "멈춘 업데이트가 없습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "agent_release_resumed", s.clientIP(r.Request), rel.Version, r.Now)
		s.log.Info("Agent 업데이트 다시 시작: " + rel.Version)
		go s.stepRollout(rel)
		ok(w)
	})

	// 승인 2) 서명을 확인해 저장하고 한 대씩 올리기를 시작한다. Agent가 승인을 다시 직접 확인한다.
	s.route("POST /api/agent-release/approve", Admin, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		raw, err := s.db.TakePending(b.str("pending"), "agentrelease", r.Now)
		var t ticket
		if err != nil || json.Unmarshal([]byte(raw), &t) != nil || t.UserID != r.Session.UserID {
			writeError(w, 400, "만료된 요청입니다. 다시 시도하세요")
			return
		}
		a := s.verifySigned(w, r, b.obj("credential"), sha256Sum(termauth.ReleaseStatement(t.Name, t.SHA256, t.Nodes, t.TS, t.Nonce)),
			trustKeyIDs(s.trustState().snapshot, true, 0), "서버들이 믿는 관리자 패스키가 아닙니다", "agent release")
		if a == nil {
			return
		}
		rel := cluster.LoadRelease(s.cfg.AgentDir)
		if rel == nil || rolloutHaltValue(releaseKey(rel)) != t.Action {
			writeError(w, 409, "그사이 Agent 판이 바뀌었습니다. 다시 승인하세요")
			return
		}
		u, _ := store.FindUserByID(s.db, r.Session.UserID)
		v, _ := json.Marshal(storedReleaseApproval{Key: t.Action, Version: t.Name, By: u.Email, At: r.Now,
			Approval: termauth.ReleaseApproval{Nodes: t.Nodes, OpenAuth: termauth.OpenAuth{TS: t.TS, Nonce: t.Nonce, Assertion: *a}}})
		if err := store.PutSetting(s.db, settingReleaseApproval, string(v), r.Now); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "agent_release_approved", s.clientIP(r.Request), t.Name, r.Now)
		s.rel.stepMu.Lock()
		s.rel.roll.asked = false // 이 승인도 만료되면 다시 알린다
		s.rel.stepMu.Unlock()
		go s.stepRollout(rel)
		ok(w)
	})
}
