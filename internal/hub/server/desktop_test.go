package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/store"
)

func deskServer(t *testing.T) (*Server, *httptest.Server, int64, ed25519.PrivateKey, *wsClient, string, int64) {
	t.Helper()
	s, hs := testServer(t)
	f := s.settings.Features()
	f.Desktop = true
	if err := s.settings.SaveFeatures(s.db, f, s.now()); err != nil {
		t.Fatal(err)
	}
	id, key := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, key, "v1")
	waitWelcomed(t, s, id)
	tok := loginAs(t, s, "me@example.com", store.RoleAdmin)
	u, _ := store.FindOrCreateUser(s.db, "me@example.com", s.now())
	return s, hs, id, key, agent, tok, u.ID
}

func deskTicket(t *testing.T, s *Server, nodeID, userID int64, sid string) string {
	t.Helper()
	b, _ := json.Marshal(ticket{NodeID: nodeID, NodeName: "web", User: "ubuntu", UserID: userID, SID: sid, TS: s.now(), Nonce: "n"})
	tk, err := store.PutPending(s.db, "desk", string(b), 60, s.now())
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func dialDesk(t *testing.T, s *Server, hs *httptest.Server, tok, ticket string) *websocket.Conn {
	t.Helper()
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+tok)
	h.Set("Origin", s.cfg.Origin())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs.URL, "http")+"/api/desktop/ws?ticket="+ticket, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

// Agent 쪽 통로 열기 (서명 포함). 실패하면 HTTP 상태를 돌려준다.
func dialStream(t *testing.T, hs *httptest.Server, token string, nodeID int64, key ed25519.PrivateKey) (*websocket.Conn, int) {
	t.Helper()
	h := http.Header{}
	h.Set("X-Douve-Stream-Sig", b64.EncodeToString(ed25519.Sign(key, []byte(AgentStreamMessage(token, nodeID)))))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs.URL, "http")+"/api/agent/stream?token="+token+"&node="+itoa(nodeID),
		&websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		if resp != nil {
			return nil, resp.StatusCode
		}
		t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return c, 101
}

func readBin(t *testing.T, c *websocket.Conn) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDesktopRelay(t *testing.T) {
	s, hs, id, key, agent, tok, userID := deskServer(t)
	br := dialDesk(t, s, hs, tok, deskTicket(t, s, id, userID, "sid-1"))
	m := agent.readType("desk_connect")
	token, _ := m["stream"].(string)
	if m["sid"] != "sid-1" || len(token) < 32 {
		t.Fatal(m)
	}
	// 다른 서버의 키로는 이 통로를 열 수 없고, 그 시도가 통로를 없애지도 않는다
	_, otherKey := enroll(t, s, "other")
	if _, code := dialStream(t, hs, token, id, otherKey); code != http.StatusForbidden {
		t.Fatalf("다른 키로 통로 열기: %d", code)
	}
	up, code := dialStream(t, hs, token, id, key)
	if up == nil {
		t.Fatalf("통로 열기 실패: %d", code)
	}
	ctx := context.Background()
	hello := []byte("RFB 003.008\n")
	if err := up.Write(ctx, websocket.MessageBinary, hello); err != nil {
		t.Fatal(err)
	}
	if got := readBin(t, br); !bytes.Equal(got, hello) {
		t.Fatalf("서버→브라우저: %q", got)
	}
	big := bytes.Repeat([]byte{0xab}, 200_000)
	if err := br.Write(ctx, websocket.MessageBinary, big); err != nil {
		t.Fatal(err)
	}
	if got := readBin(t, up); !bytes.Equal(got, big) {
		t.Fatalf("브라우저→서버: %d바이트", len(got))
	}
	// 같은 token은 다시 쓸 수 없다
	if _, code := dialStream(t, hs, token, id, key); code != http.StatusNotFound {
		t.Fatalf("통로 재사용: %d", code)
	}
	if s.desk.count(id) != 1 {
		t.Fatal("열린 화면 수")
	}
	br.Close(websocket.StatusNormalClosure, "")
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, _, err := up.Read(rctx); err == nil {
		t.Fatal("브라우저가 닫으면 Agent 쪽 통로도 닫혀야 한다")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var n int
		_ = s.db.QueryRow("SELECT count(*) FROM audit_log WHERE event IN ('desktop_opened','desktop_closed')").Scan(&n)
		if n == 2 && s.desk.count(id) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("감사 기록 %d건, 열린 화면 %d", n, s.desk.count(id))
		}
		time.Sleep(20 * time.Millisecond)
	}
	var detail string
	_ = s.db.QueryRow("SELECT detail FROM audit_log WHERE event='desktop_closed'").Scan(&detail)
	if !strings.Contains(detail, "web/ubuntu") || !strings.Contains(detail, "in=200000") || !strings.Contains(detail, "out=12") {
		t.Fatalf("닫힘 기록: %q", detail)
	}
}

func closeCode(t *testing.T, c *websocket.Conn) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	return websocket.CloseStatus(err)
}

func TestDesktopRejects(t *testing.T) {
	s, hs, id, _, agent, tok, userID := deskServer(t)
	// 티켓 없이, 남의 티켓으로, 서명 확인을 거치지 않은(sid 없는) 티켓으로는 열리지 않는다
	if c := dialDesk(t, s, hs, tok, "nope"); closeCode(t, c) != websocket.StatusPolicyViolation {
		t.Error("없는 티켓")
	}
	if c := dialDesk(t, s, hs, tok, deskTicket(t, s, id, userID+99, "sid-x")); closeCode(t, c) != websocket.StatusPolicyViolation {
		t.Error("남의 티켓")
	}
	if c := dialDesk(t, s, hs, tok, deskTicket(t, s, id, userID, "")); closeCode(t, c) != websocket.StatusPolicyViolation {
		t.Error("sid 없는 티켓")
	}
	// 터미널 티켓을 화면에 쓸 수 없다
	b, _ := json.Marshal(ticket{NodeID: id, User: "ubuntu", UserID: userID, SID: "sid-t"})
	termTk, _ := store.PutPending(s.db, "term", string(b), 60, s.now())
	if c := dialDesk(t, s, hs, tok, termTk); closeCode(t, c) != websocket.StatusPolicyViolation {
		t.Error("터미널 티켓")
	}
	// 기능을 끄면 열리지 않는다
	f := s.settings.Features()
	f.Desktop = false
	_ = s.settings.SaveFeatures(s.db, f, s.now())
	if c := dialDesk(t, s, hs, tok, deskTicket(t, s, id, userID, "sid-off")); closeCode(t, c) != websocket.StatusPolicyViolation {
		t.Error("기능 꺼짐")
	}
	agent.send(map[string]string{"type": "marker-not-used"})
	// 꺼진 상태에서는 Agent에 아무것도 보내지 않았다
	s.sendAgent(id, map[string]string{"type": "marker"})
	if m, _ := agent.read(); m["type"] != "marker" {
		t.Fatalf("Agent에 보낸 것이 있다: %v", m)
	}
	// 기본값은 꺼짐
	if DefaultFeatures().Desktop || ParseFeatures([]byte(`{"terminal":true}`)).Desktop {
		t.Error("원격 화면은 기본으로 꺼져 있어야 한다")
	}
}

// Agent가 통로를 열지 않으면 기다리다 브라우저 쪽을 닫고 통로 예약을 치운다.
func TestDesktopAgentNeverConnects(t *testing.T) {
	old := streamWaitTime
	streamWaitTime = 200 * time.Millisecond
	t.Cleanup(func() { streamWaitTime = old })
	s, hs, id, _, agent, tok, userID := deskServer(t)
	br := dialDesk(t, s, hs, tok, deskTicket(t, s, id, userID, "sid-2"))
	agent.readType("desk_connect")
	if closeCode(t, br) != websocket.StatusPolicyViolation {
		t.Error("Agent가 잇지 않으면 닫아야 한다")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.streams.mu.Lock()
		n := len(s.streams.m)
		s.streams.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("쓰지 않은 통로 예약이 남음")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
