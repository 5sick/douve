package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/sign"
	"github.com/5sick/douve/internal/termauth"
)

func testServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	cfg, err := config.Parse([]byte(`{"public_url":"http://localhost:1","cookie_domain":"localhost","database_path":":memory:","agent_dir":"` + t.TempDir() + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s)
	t.Cleanup(func() { hs.Close(); db.Close() })
	return s, hs
}

func enroll(t *testing.T, s *Server, name string) (int64, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok, err := store.CreateJoinToken(s.db, nil, name, 60, s.now())
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.db.EnrollNode(store.EnrollRequest{Token: tok.Token, Pubkey: pub, Arch: "amd64"}, s.now())
	if err != nil {
		t.Fatal(err)
	}
	return n.ID, priv
}

type wsClient struct {
	t *testing.T
	c *websocket.Conn
}

func dial(t *testing.T, hs *httptest.Server) *wsClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs.URL, "http")+"/api/agent/connect", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return &wsClient{t, c}
}

func (w *wsClient) send(v any) {
	b, _ := json.Marshal(v)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.c.Write(ctx, websocket.MessageText, b); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wsClient) sendRaw(b string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = w.c.Write(ctx, websocket.MessageText, []byte(b))
}

// read는 다음 메시지다 (접속 직후 받는 역할별 설정 tunnel·portmap·routes는 건너뛴다). 끊겼으면 nil과 close 상태.
func (w *wsClient) read() (map[string]any, websocket.StatusCode) {
	for {
		m, code := w.readAny()
		switch m["type"] {
		case "tunnel", "portmap", "routes", "term_trust":
			continue
		}
		return m, code
	}
}

func (w *wsClient) readAny() (map[string]any, websocket.StatusCode) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := w.c.Read(ctx)
	if err != nil {
		return nil, websocket.CloseStatus(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m, -1
}

// expectRejected: error 메시지 뒤 정책 위반(1008)으로 끊긴다 (Agent는 이것을 거부로 본다).
func (w *wsClient) expectRejected(why string) {
	w.t.Helper()
	m, _ := w.read()
	if m["type"] != "error" || m["error"] != why {
		w.t.Fatalf("want error %q, got %v", why, m)
	}
	if _, code := w.read(); code != websocket.StatusPolicyViolation {
		w.t.Fatalf("close code %v", code)
	}
}

func (w *wsClient) auth(id int64, key ed25519.PrivateKey, version string) map[string]any {
	w.t.Helper()
	ch, _ := w.read()
	nonce, _ := ch["nonce"].(string)
	if ch["type"] != "challenge" || len(nonce) < 40 {
		w.t.Fatalf("challenge %v", ch)
	}
	w.send(map[string]any{"type": "auth", "node_id": id, "version": version,
		"sig": b64.EncodeToString(ed25519.Sign(key, []byte(AgentAuthMessage(nonce, id))))})
	m, _ := w.read()
	return m
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("시간 초과")
}

func auditCount(s *Server, event string) int {
	var n int
	s.db.QueryRow("SELECT count(*) FROM audit_log WHERE event = ?", event).Scan(&n)
	return n
}

func TestAgentAuthAndMetrics(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	w := dial(t, hs)
	m := w.auth(id, key, "v9")
	if m["type"] != "welcome" || m["name"] != "web" || m["features"] == nil {
		t.Fatalf("welcome %v", m)
	}
	waitFor(t, func() bool { return s.connected(id) })
	w.send(map[string]any{"type": "metrics", "cpu": 12.5, "mem": map[string]any{"used": 1, "total": 2}})
	w.send(map[string]any{"type": "inventory", "system": map[string]any{"addresses": []any{
		map[string]any{"interface": "wg0", "cidr": "10.200.0.9/24"}}}, "note": "<a&b>"})
	waitFor(t, func() bool {
		n, _ := store.FindNode(s.db, id)
		return s.live.Latest(id) != nil && n.MeshAddress != ""
	})
	if s.live.Latest(id).CPU != 12.5 {
		t.Fatal("cpu")
	}
	n, _ := store.FindNode(s.db, id)
	if n.AgentVersion != "v9" || n.MeshAddress != "10.200.0.9" || strings.Contains(n.Inventory, `"type"`) ||
		!jsonHas(n.Inventory, "note", "<a&b>") {
		t.Fatalf("%+v", n)
	}
	// 인증 뒤에도 형식이 틀린 메시지는 끊는다
	w.sendRaw("not json")
	w.expectRejected("잘못된 메시지")
	waitFor(t, func() bool { return !s.connected(id) })
}

func TestAgentImpersonationRejected(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	_, other := enroll(t, s, "other")

	good := dial(t, hs)
	if m := good.auth(id, key, ""); m["type"] != "welcome" {
		t.Fatal(m)
	}
	// 다른 노드의 키로 서명 → 거부, 감사 기록, 정상 접속은 유지
	bad := dial(t, hs)
	if m := bad.auth(id, other, ""); m["type"] != "error" || m["error"] != "인증 실패" {
		t.Fatal(m)
	}
	if auditCount(s, "agent_auth_failed") != 1 {
		t.Fatal("audit")
	}
	if !s.connected(id) || !s.sendAgent(id, map[string]string{"type": "ping-test"}) {
		t.Fatal("정상 접속이 끊김")
	}
	if m, _ := good.read(); m["type"] != "ping-test" {
		t.Fatal(m)
	}

	// 다른 nonce에 대한 서명(재사용) → 거부
	replay := dial(t, hs)
	replay.read()
	replay.send(map[string]any{"type": "auth", "node_id": id,
		"sig": b64.EncodeToString(ed25519.Sign(key, []byte(AgentAuthMessage("old-nonce", id))))})
	replay.expectRejected("인증 실패")

	// 없는 노드, 형식이 틀린 값
	for _, v := range []string{`{"type":"auth","node_id":999,"sig":"AAAA"}`, `{"type":"auth","node_id":"x","sig":{}}`,
		`{"type":[1]}`, `[[[[`, `{"type":"metrics","cpu":1}`} {
		c := dial(t, hs)
		c.read()
		c.sendRaw(v)
		want := "인증 실패"
		switch v {
		case `{"type":[1]}`, `{"type":"metrics","cpu":1}`:
			want = "인증이 필요합니다"
		case `[[[[`:
			want = "잘못된 메시지"
		}
		c.expectRejected(want)
	}
	if !s.connected(id) {
		t.Fatal("정상 접속이 끊김")
	}
}

func TestAgentReconnectReplacesOld(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	first := dial(t, hs)
	first.auth(id, key, "")
	second := dial(t, hs)
	second.auth(id, key, "")
	if _, code := first.read(); code != websocket.StatusNormalClosure {
		t.Fatalf("old close %v", code)
	}
	// 옛 접속이 끊겨도 새 접속은 그대로
	time.Sleep(100 * time.Millisecond)
	if !s.connected(id) {
		t.Fatal("새 접속까지 끊긴 것으로 기록")
	}
	s.disconnectAgent(id)
	if _, code := second.read(); code != websocket.StatusNormalClosure {
		t.Fatalf("delete close %v", code)
	}
}

func TestAgentUpdateInstruction(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	writeRel := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	writeRel("VERSION", "v2\n")
	writeRel("SHA256SUMS", strings.Repeat("a", 64)+"  douve-agent-linux-amd64\n")
	approveCurrent(t, s)
	w := dial(t, hs)
	w.auth(id, key, "v1")
	m, _ := w.read()
	if m["type"] != "update" || m["version"] != "v2" || m["path"] != "/dl/douve-agent-linux-amd64" ||
		m["sha256"] != strings.Repeat("a", 64) || m["sig"] != "" {
		t.Fatal(m)
	}
	// 복사 중인 판은 새로 접속한 Agent에도 지시하지 않는다 (안정된 뒤 한 번만)
	s.checkRelease() // Hub가 시작할 때 본 판 (v2)
	writeRel("VERSION", "v3\n")
	s.checkRelease()
	w3 := dial(t, hs)
	w3.auth(id, key, "v1")
	s.sendAgent(id, map[string]string{"type": "marker"})
	if m, _ := w3.read(); m["type"] != "marker" {
		t.Fatal("복사 중인 판을 접속 때 지시", m)
	}
	writeRel("VERSION", "v2\n")
	s.checkRelease()
	// 같은 버전이면 지시하지 않는다
	w2 := dial(t, hs)
	w2.auth(id, key, "v2")
	s.sendAgent(id, map[string]string{"type": "marker"})
	if m, _ := w2.read(); m["type"] != "marker" {
		t.Fatal(m)
	}
}

// 새 Agent 파일을 넣으면 접속 중인 Agent에도 (파일이 1분 동안 그대로일 때) 업데이트를 지시한다
func TestAgentUpdateWhileConnected(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	writeRel := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	writeRel("VERSION", "v1\n")
	writeRel("SHA256SUMS", strings.Repeat("a", 64)+"  douve-agent-linux-amd64\n")
	w := dial(t, hs)
	w.auth(id, key, "v1")
	waitWelcomed(t, s, id)
	s.checkRelease() // 시작할 때 판 (v1, Agent와 같음)
	writeRel("VERSION", "v2\n")
	s.checkRelease() // 복사 중일 수 있다 — 아직 지시하지 않는다
	writeRel("SHA256SUMS", strings.Repeat("b", 64)+"  douve-agent-linux-amd64\n")
	approveCurrent(t, s)
	s.checkRelease() // 또 바뀜
	s.checkRelease() // 1분 동안 그대로 → 지시
	s.checkRelease() // 같은 판은 한 번만
	s.sendAgent(id, map[string]string{"type": "marker"})
	m, _ := w.read()
	if m["type"] != "update" || m["version"] != "v2" || m["sha256"] != strings.Repeat("b", 64) {
		t.Fatal(m)
	}
	if m, _ := w.read(); m["type"] != "marker" {
		t.Fatal("두 번 지시", m)
	}
}

// Hub 시작 직후 첫 1분 점검 전에 새 판이 들어와도, 이미 접속한 Agent에 지시해야 한다.
func TestAgentUpdateAfterStartBeforeFirstTick(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	writeRel := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	writeRel("VERSION", "v1\n")
	writeRel("SHA256SUMS", strings.Repeat("a", 64)+"  douve-agent-linux-amd64\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.RunBackground(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.rel.mu.Lock()
		started := s.rel.started
		s.rel.mu.Unlock()
		if started {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("시작할 때 판을 기록하지 않음")
		}
		time.Sleep(5 * time.Millisecond)
	}
	w := dial(t, hs)
	w.auth(id, key, "v1")
	waitWelcomed(t, s, id)
	writeRel("VERSION", "v2\n")
	writeRel("SHA256SUMS", strings.Repeat("b", 64)+"  douve-agent-linux-amd64\n")
	approveCurrent(t, s)
	s.checkRelease() // 새 판을 처음 봄 — 복사 중일 수 있어 아직 지시하지 않는다
	s.checkRelease() // 1분 동안 그대로 → 지시
	m, _ := w.read()
	if m["type"] != "update" || m["version"] != "v2" {
		t.Fatal(m)
	}
}

// 시험용: 모든 Agent가 v1인 상태에서 v2가 들어와 안정된 상황
func rolloutServer(t *testing.T) (*Server, *httptest.Server, *atomic.Int64, func()) {
	t.Helper()
	s, hs := testServer(t)
	var clock atomic.Int64
	clock.Store(1_000_000)
	s.now = clock.Load
	write := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	write("VERSION", "v1\n")
	write("SHA256SUMS", strings.Repeat("a", 64)+"  douve-agent-linux-amd64\n")
	s.checkRelease()
	return s, hs, &clock, func() {
		write("VERSION", "v2\n")
		write("SHA256SUMS", strings.Repeat("b", 64)+"  douve-agent-linux-amd64\n")
		approveCurrent(t, s)
		s.checkRelease() // 복사 중일 수 있어 아직 아니다
		s.checkRelease() // 안정 → 첫 서버에 지시
	}
}

func expectUpdate(t *testing.T, w *wsClient) {
	t.Helper()
	if m, _ := w.read(); m["type"] != "update" || m["version"] != "v2" {
		t.Fatal("업데이트 지시가 와야 한다", m)
	}
}

func expectNoUpdate(t *testing.T, s *Server, id int64, w *wsClient) {
	t.Helper()
	s.sendAgent(id, map[string]string{"type": "marker"})
	if m, _ := w.read(); m["type"] != "marker" {
		t.Fatal("지시가 오면 안 된다", m)
	}
}

func TestRolloutOneAtATimeEntryLast(t *testing.T) {
	s, hs, clock, release := rolloutServer(t)
	edgeID, edgeKey := enroll(t, s, "entry") // 입구가 id가 가장 작아도 마지막이어야 한다
	aID, aKey := enroll(t, s, "a")
	bID, bKey := enroll(t, s, "b")
	if _, err := s.db.Exec("UPDATE nodes SET edge=1 WHERE id=?", edgeID); err != nil {
		t.Fatal(err)
	}
	e, a, b := dial(t, hs), dial(t, hs), dial(t, hs)
	e.auth(edgeID, edgeKey, "v1")
	waitWelcomed(t, s, edgeID)
	a.auth(aID, aKey, "v1")
	waitWelcomed(t, s, aID)
	b.auth(bID, bKey, "v1")
	waitWelcomed(t, s, bID)
	release()
	expectUpdate(t, a)
	expectNoUpdate(t, s, bID, b)
	expectNoUpdate(t, s, edgeID, e)

	// 새 판으로 다시 붙어도 충분히 지나기 전에는 다음 서버로 넘어가지 않는다
	a2 := dial(t, hs)
	a2.auth(aID, aKey, "v2")
	waitWelcomed(t, s, aID)
	s.checkRelease() // welcome 뒤에 도는 접속 때 판단과 시계 변경이 겹치지 않게 지금 시각을 기록한다
	clock.Add(rolloutSoak - 1)
	s.checkRelease()
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)
	clock.Add(2)
	s.checkRelease()
	s.checkRelease()
	expectUpdate(t, b)
	expectNoUpdate(t, s, edgeID, e)

	b2 := dial(t, hs)
	b2.auth(bID, bKey, "v2")
	waitWelcomed(t, s, bID)
	s.checkRelease()
	clock.Add(rolloutSoak + 1)
	s.checkRelease()
	expectUpdate(t, e)
	expectNoUpdate(t, s, aID, a2)
}

func TestRolloutHaltsWhenServerDoesNotComeBack(t *testing.T) {
	s, hs, clock, release := rolloutServer(t)
	aID, aKey := enroll(t, s, "a")
	bID, bKey := enroll(t, s, "b")
	a, b := dial(t, hs), dial(t, hs)
	a.auth(aID, aKey, "v1")
	waitWelcomed(t, s, aID)
	b.auth(bID, bKey, "v1")
	waitWelcomed(t, s, bID)
	release()
	expectUpdate(t, a)
	clock.Add(rolloutTimeout + 1)
	s.checkRelease()
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)
	if !s.rel.roll.halted {
		t.Fatal("멈추지 않음")
	}
	// Hub를 재시작해도 멈춘 판을 이어서 올리지 않는다
	s.rel.stepMu.Lock()
	s.rel.roll = rolloutState{}
	s.rel.stepMu.Unlock()
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)
	// 관리자가 다시 시작하면 남은 서버에 이어서 올린다 (멈춤 기록도 지운다)
	a.c.CloseNow() // 안 올라오던 서버가 꺼진 상태에서
	for i := 0; i < 100 && s.connected(aID); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	tok := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	if code, m := call(t, hs, tok, "POST", "/api/agent-release/resume", "{}"); code != 200 {
		t.Fatalf("다시 시작: %d %v", code, m)
	}
	if v, _ := store.GetSetting(s.db, settingRolloutHalted); v != "" {
		t.Fatal("멈춤 기록이 남음")
	}
	s.checkRelease()
	expectUpdate(t, b) // 남은 서버에 지시
	if code, _ := call(t, hs, tok, "POST", "/api/agent-release/resume", "{}"); code != 409 {
		t.Fatalf("멈추지 않았는데 다시 시작: %d", code)
	}
	// 다시 멈추게 한 뒤 아래를 확인한다
	clock.Add(rolloutTimeout + 1)
	s.checkRelease()
	s.checkRelease()
	if !s.rel.roll.halted {
		t.Fatal("다시 멈추지 않음")
	}
	// 나중에 접속한 서버도 멈춘 판을 받지 않는다
	cID, cKey := enroll(t, s, "c")
	c := dial(t, hs)
	c.auth(cID, cKey, "v1")
	waitWelcomed(t, s, cID)
	expectNoUpdate(t, s, cID, c)
	// 새 판이 들어오면 다시 시작한다
	if err := writeFile(s.cfg.AgentDir+"/VERSION", "v3\n"); err != nil {
		t.Fatal(err)
	}
	approveCurrent(t, s)
	s.checkRelease()
	s.checkRelease()
	if m, _ := b.read(); m["type"] != "update" || m["version"] != "v3" {
		t.Fatal(m)
	}
}

// 되돌린 Agent가 옛 판으로 다시 붙으면 새 판으로 인정하지 않는다.
func TestRolloutRollbackIsNotSuccess(t *testing.T) {
	s, hs, clock, release := rolloutServer(t)
	aID, aKey := enroll(t, s, "a")
	bID, bKey := enroll(t, s, "b")
	a, b := dial(t, hs), dial(t, hs)
	a.auth(aID, aKey, "v1")
	waitWelcomed(t, s, aID)
	b.auth(bID, bKey, "v1")
	waitWelcomed(t, s, bID)
	release()
	expectUpdate(t, a)
	a2 := dial(t, hs)
	a2.auth(aID, aKey, "v1") // 새 접속이라 한 번 더 알림을 받는다 (Agent가 기록으로 거절)
	expectUpdate(t, a2)
	clock.Add(rolloutSoak + 1)
	s.checkRelease()
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)
}

// waitWelcomed: 시험 클라이언트는 welcome을 받자마자 돌아오므로 Hub가 welcome 보냄을 기록할 때까지 기다린다.
func waitWelcomed(t *testing.T, s *Server, id int64) {
	t.Helper()
	waitFor(t, func() bool { return s.connOf(id) != nil })
}

// approveCurrent: 지금 판에 관리자 승인이 있는 것처럼 저장한다 (승인 서명은 Agent가 확인하므로 Hub 시험에서는 내용만).
func approveCurrent(t *testing.T, s *Server) *termauth.ReleaseApproval {
	t.Helper()
	rel := cluster.LoadRelease(s.cfg.AgentDir)
	if rel == nil {
		t.Fatal("판 없음")
	}
	a := termauth.ReleaseApproval{Nodes: []int64{1, 2, 3, 4, 5}, OpenAuth: termauth.OpenAuth{TS: s.now(), Nonce: "nonce-" + rel.Version}}
	v, _ := json.Marshal(storedReleaseApproval{Key: rolloutHaltValue(releaseKey(rel)), Version: rel.Version, Approval: a})
	if err := store.PutSetting(s.db, settingReleaseApproval, string(v), s.now()); err != nil {
		t.Fatal(err)
	}
	return &a
}

// 믿는 키로 서명되지 않은 판은 관리자 승인 전에는 올리지 않고, 승인하면 승인을 실어 보낸다.
func TestReleaseWaitsForApproval(t *testing.T) {
	s, hs := testServer(t)
	id, key := enroll(t, s, "web")
	writeRel := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	writeRel("VERSION", "v1\n")
	writeRel("SHA256SUMS", strings.Repeat("a", 64)+"  douve-agent-linux-amd64\n")
	s.checkRelease()
	w := dial(t, hs)
	w.auth(id, key, "v1")
	waitWelcomed(t, s, id)
	writeRel("VERSION", "v2\n")
	s.checkRelease()
	s.checkRelease()
	s.checkRelease()
	expectNoUpdate(t, s, id, w)
	if !s.rel.roll.asked {
		t.Error("승인 요청 알림을 보내지 않음")
	}
	a := approveCurrent(t, s)
	s.checkRelease()
	m, _ := w.read()
	ap, _ := m["approval"].(map[string]any)
	if m["type"] != "update" || ap == nil || ap["nonce"] != a.Nonce {
		t.Fatal("승인을 실어 보내야 한다", m)
	}
	// 다른 판의 승인은 쓰지 않는다
	writeRel("VERSION", "v3\n")
	s.checkRelease()
	s.checkRelease()
	if s.releaseApproval(cluster.LoadRelease(s.cfg.AgentDir)) != nil || s.releaseReady(cluster.LoadRelease(s.cfg.AgentDir)) {
		t.Fatal("v2 승인을 v3에 씀")
	}
}

// hub.json release_keys로 서명된 판은 승인 없이 올린다. 서명이 맞지 않으면 승인을 기다린다.
func TestReleaseSignedByTrustedKey(t *testing.T) {
	s, _ := testServer(t)
	sk, pk, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := sign.Generate()
	sums := strings.Repeat("a", 64) + "  douve-agent-linux-amd64\n"
	write := func(name, v string) {
		if err := writeFile(s.cfg.AgentDir+"/"+name, v); err != nil {
			t.Fatal(err)
		}
	}
	signWith := func(k sign.SecretKey, version string) {
		sig, err := sign.Sign(k, []byte(sums), sign.TrustedComment(version, "SHA256SUMS", time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		write("SHA256SUMS.minisig", sig)
	}
	write("VERSION", "v2\n")
	write("SHA256SUMS", sums)
	signWith(sk, "v2")
	ready := func() bool { return s.releaseReady(cluster.LoadRelease(s.cfg.AgentDir)) }
	if ready() {
		t.Fatal("믿지 않는 키인데 승인 없이 올림")
	}
	s.cfg.ReleaseKeys = []string{pk.String()}
	if !ready() {
		t.Fatal("믿는 키의 서명인데 승인을 기다림")
	}
	signWith(sk, "v9") // 서명된 판 이름이 다르다
	if ready() {
		t.Fatal("판 이름이 다른 서명을 믿음")
	}
	signWith(other, "v2")
	if ready() {
		t.Fatal("다른 키의 서명을 믿음")
	}
}

func TestReleaseTargets(t *testing.T) {
	rel := &cluster.Release{SHA256: map[string]string{"amd64": "x"}}
	got := releaseTargets([]store.Node{{ID: 9, Arch: "amd64"}, {ID: 3, Arch: "arm64"}, {ID: 2, Arch: "amd64"}}, rel)
	if !slices.Equal(got, []int64{2, 9}) {
		t.Fatal(got)
	}
}

func writeFile(p, v string) error { return os.WriteFile(p, []byte(v), 0o644) }

func jsonHas(js, k, v string) bool {
	var m map[string]any
	return json.Unmarshal([]byte(js), &m) == nil && m[k] == v
}

// 승인이 만료됐거나 승인 목록에 없는 서버에는 지시하지 않고 다시 승인을 기다린다 (지시하면 Agent가 거부해 전체가 멈춘다).
func TestRolloutWaitsWhenApprovalDoesNotCoverServer(t *testing.T) {
	s, hs, clock, release := rolloutServer(t)
	aID, aKey := enroll(t, s, "a")
	bID, bKey := enroll(t, s, "b")
	a, b := dial(t, hs), dial(t, hs)
	a.auth(aID, aKey, "v1")
	waitWelcomed(t, s, aID)
	b.auth(bID, bKey, "v1")
	waitWelcomed(t, s, bID)
	release()
	expectUpdate(t, a)
	a2 := dial(t, hs)
	a2.auth(aID, aKey, "v2")
	waitWelcomed(t, s, aID)
	s.checkRelease()

	clock.Add(int64(termauth.ReleaseApprovalMaxAge.Seconds())) // 승인 만료
	s.checkRelease()
	s.checkRelease()
	clock.Add(rolloutTimeout + 1)
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)
	s.rel.stepMu.Lock()
	asked, halted := s.rel.roll.asked, s.rel.roll.halted
	s.rel.roll.asked = false // 승인 API가 하는 일
	s.rel.stepMu.Unlock()
	if !asked || halted {
		t.Fatalf("다시 승인을 요청하고 멈추지 않아야 한다: asked=%v halted=%v", asked, halted)
	}

	rel := cluster.LoadRelease(s.cfg.AgentDir)
	only := termauth.ReleaseApproval{Nodes: []int64{aID}, OpenAuth: termauth.OpenAuth{TS: s.now(), Nonce: "only-a"}}
	v, _ := json.Marshal(storedReleaseApproval{Key: rolloutHaltValue(releaseKey(rel)), Version: rel.Version, Approval: only})
	if err := store.PutSetting(s.db, settingReleaseApproval, string(v), s.now()); err != nil {
		t.Fatal(err)
	}
	if !s.releaseOKFor(rel, aID) || s.releaseOKFor(rel, bID) {
		t.Fatal("승인 목록에 있는 서버만 지시해야 한다")
	}
	s.checkRelease()
	expectNoUpdate(t, s, bID, b)

	approveCurrent(t, s) // 새 승인 (b 포함)
	s.checkRelease()
	expectUpdate(t, b)
}

// Agent 자신의 자원이 기준을 넘으면 알림 (11-29 누수: 열린 파일 2만, 스왑 0.8GB).
func TestAgentResourceAlert(t *testing.T) {
	s, _ := testServer(t)
	cond := func() map[int64]cluster.Conditions {
		return map[int64]cluster.Conditions{1: {Rules: map[string]string{}}}
	}
	sample := func(a *live.AgentStats) {
		x, _ := live.ParseSample(map[string]any{"cpu": 1.0, "mem": map[string]any{"used": 1, "total": 2}}, s.now())
		x.Agent = a
		s.live.AddSample(1, x)
	}
	sample(&live.AgentStats{RSS: 45 << 20, FDs: 25, Goroutines: 80})
	d := cond()
	s.agentAlerts(d)
	if len(d[1].Rules) != 0 {
		t.Fatalf("평소 값으로 알림: %v", d[1].Rules)
	}
	for name, a := range map[string]*live.AgentStats{
		"열린 파일": {RSS: 45 << 20, FDs: 20500, Goroutines: 80},
		"스왑":    {RSS: 96 << 20, Swap: 780 << 20, FDs: 30, Goroutines: 80},
		"고루틴":   {RSS: 45 << 20, FDs: 30, Goroutines: 5000},
	} {
		sample(a)
		d := cond()
		s.agentAlerts(d)
		if !strings.Contains(d[1].Rules["agent:resources"], "Douve Agent 자원 이상") {
			t.Errorf("%s: 알림 없음 %v", name, d[1].Rules)
		}
	}
	// 입구 서버에 사람이 많이 붙은 것은 누수가 아니다: 연결 수만큼 기준을 늘린다
	sample(&live.AgentStats{RSS: 200 << 20, FDs: 2600, Goroutines: 5800, EdgeConns: 1300})
	d = cond()
	s.agentAlerts(d)
	if len(d[1].Rules) != 0 {
		t.Fatalf("입구 연결 1300개를 누수로 알림: %v", d[1].Rules)
	}
	// 연결 수로 설명되지 않는 만큼 늘면 알림 (문구에 입구 연결 수)
	sample(&live.AgentStats{RSS: 200 << 20, FDs: 20500, Goroutines: 5800, EdgeConns: 1300})
	d = cond()
	s.agentAlerts(d)
	if !strings.Contains(d[1].Rules["agent:resources"], "입구 연결 1300") {
		t.Fatalf("연결 수 밖의 누수를 알리지 않음: %v", d[1].Rules)
	}
	// 메트릭에 agent가 없는 예전 Agent는 건너뛴다
	x, ok := live.ParseSample(map[string]any{"cpu": 1.0, "mem": map[string]any{"used": 1, "total": 2},
		"agent": map[string]any{"rss": 1.0, "swap": -5.0, "fds": 3.0, "goroutines": 4.0, "edge_conns": 7.0}}, s.now())
	if !ok || x.Agent == nil || x.Agent.Swap != 0 || x.Agent.FDs != 3 || x.Agent.EdgeConns != 7 {
		t.Fatalf("파싱: %+v", x.Agent)
	}
}

// 따로 도는 입구: 자원 알림은 Agent와 따로, 입구 문제(Agent 안으로 돌아감·되돌림 등)도 알린다.
func TestEdgeAlerts(t *testing.T) {
	s, _ := testServer(t)
	run := func(e map[string]any) map[string]string {
		x, ok := live.ParseSample(map[string]any{"cpu": 1.0, "mem": map[string]any{"used": 1, "total": 2},
			"agent": map[string]any{"rss": float64(40 << 20), "fds": 20.0, "goroutines": 50.0, "edge": e}}, s.now())
		if !ok {
			t.Fatal("파싱 실패")
		}
		s.live.AddSample(1, x)
		d := map[int64]cluster.Conditions{1: {Rules: map[string]string{}}}
		s.agentAlerts(d)
		return d[1].Rules
	}
	if r := run(map[string]any{"mode": "edge", "rss": float64(30 << 20), "fds": 40.0, "goroutines": 60.0}); len(r) != 0 {
		t.Fatalf("평소 값으로 알림: %v", r)
	}
	// 입구 연결이 많은 것은 누수가 아니다
	if r := run(map[string]any{"mode": "edge", "rss": float64(150 << 20), "fds": 2600.0, "goroutines": 5800.0, "conns": 1300.0}); len(r) != 0 {
		t.Fatalf("입구 연결 1300개를 누수로 알림: %v", r)
	}
	r := run(map[string]any{"mode": "edge", "rss": float64(30 << 20), "fds": 20500.0, "goroutines": 60.0, "conns": 3.0})
	if !strings.Contains(r["edge:resources"], "Douve 입구 자원 이상") || !strings.Contains(r["edge:resources"], "douve-edge") || r["agent:resources"] != "" {
		t.Fatalf("입구 누수 알림: %v", r)
	}
	// Agent 안에서 도는 입구의 자원은 Agent 쪽 알림이 본다
	if r := run(map[string]any{"mode": "agent", "fds": 20500.0}); r["edge:resources"] != "" {
		t.Fatalf("Agent 안 입구를 따로 알림: %v", r)
	}
	long := strings.Repeat("가", 400)
	r = run(map[string]any{"mode": "agent", "error": long})
	if !strings.HasPrefix(r["edge:process"], "Douve 입구: 가") || !utf8.ValidString(r["edge:process"]) {
		t.Fatalf("입구 문제 알림: %q", r["edge:process"])
	}
}
