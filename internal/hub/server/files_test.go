package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/store"
)

// openFile: 패스키 확인을 마친 것처럼 티켓을 넣고 파일 WebSocket을 연다 (서명 확인은 E2E·Agent 시험에서)
func openFile(t *testing.T, s *Server, hs, tok string, nodeID, userID int64, op string) *wsClient {
	t.Helper()
	b, _ := json.Marshal(ticket{NodeID: nodeID, NodeName: "web", Op: op, User: "ubuntu", Path: "big.bin", UserID: userID, TS: s.now(), Nonce: "n"})
	pending, err := store.PutPending(s.db, "file", string(b), 60, s.now())
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+tok)
	h.Set("Origin", s.cfg.Origin())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs, "http")+"/api/files/ws?ticket="+pending, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return &wsClient{t, c}
}

func TestB64Len(t *testing.T) {
	for n := 0; n < 10; n++ {
		if got := b64Len(base64.StdEncoding.EncodeToString(make([]byte, n))); got != int64(n) {
			t.Errorf("%d → %d", n, got)
		}
	}
}

// 내려받기: 차례대로 전달, 쓴 양을 Agent에 알림(흐름 제어), 느린 브라우저가 같은 서버의 다른 메시지(터미널)를 막지 않음
func TestFileDownloadRelay(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db") // 터미널 녹화가 저장소 안이 아니라 임시 폴더에
	tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "op@example.com")
	nodeID, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })
	piece := make([]byte, 256<<10)
	for i := range piece {
		piece[i] = byte(i)
	}
	b64 := base64.StdEncoding.EncodeToString(piece)

	// 1) 받지 않는 브라우저: 10MB를 보내도 Agent 연결은 계속 읽힌다
	stuck := openFile(t, s, hs.URL, tok, nodeID, u.ID, "get")
	get := agent.readType("file_get")
	if get["window"] != float64(fileWindow) {
		t.Fatalf("흐름 제어 창 %v", get["window"])
	}
	stuckSID := get["sid"].(string)
	for i := 0; i < 40; i++ {
		agent.send(map[string]any{"type": "file_data", "sid": stuckSID, "data": b64})
	}
	br, tsid, _ := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
	start := time.Now()
	out(agent, tsid, "still here")
	if got := readOut(t, br, 10); got != "still here" || time.Since(start) > 2*time.Second {
		t.Fatalf("터미널이 막힘 %q %v", got, time.Since(start))
	}

	// 2) 보통 브라우저: 차례대로, 1MB마다 file_window, 끝 메시지는 데이터 뒤, 감사 기록
	dl := openFile(t, s, hs.URL, tok, nodeID, u.ID, "get")
	var sid string
	for sid == "" || sid == stuckSID {
		sid = agent.readType("file_get")["sid"].(string)
	}
	for i := 0; i < 6; i++ {
		agent.send(map[string]any{"type": "file_data", "sid": sid, "data": b64})
	}
	agent.send(map[string]any{"type": "file_done", "sid": sid, "size": 6 * len(piece), "sha256": strings.Repeat("a", 64)})
	n := 0
	for {
		m, _ := dl.readAny()
		if m == nil {
			t.Fatal("끊김")
		}
		if m["t"] == "data" {
			if m["d"] != b64 {
				t.Fatal("내용")
			}
			n++
			continue
		}
		if m["t"] != "done" || n != 6 {
			t.Fatalf("끝 %v (조각 %d)", m, n)
		}
		break
	}
	var told float64
	for told < 1<<20 {
		m := agent.readType("file_window")
		if m["sid"] == sid {
			told = m["bytes"].(float64)
		}
	}
	waitFor(t, func() bool { return auditCount(s, "file_downloaded") == 1 })

	// 3) 받지 않던 브라우저가 끊기면 Agent에 취소, 실패 기록
	stuck.c.CloseNow()
	for {
		m := agent.readType("file_cancel")
		if m["sid"] == stuckSID {
			break
		}
	}
	waitFor(t, func() bool { return auditCount(s, "file_transfer_failed") == 1 })
}

// 올리기: 새 Agent(file_ready에 ack_every)면 Hub는 받았다는 알림보다 4×ack_every 넘게 앞서 넘기지 않는다
// (Agent 연결에 쌓인 양만큼 느린 링크에서 터미널이 기다리므로). 예전 Agent면 예전처럼 다 넘긴다.
func TestFileUploadWindow(t *testing.T) {
	s, hs := testServer(t)
	tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "op@example.com")
	nodeID, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })
	piece := base64.StdEncoding.EncodeToString(make([]byte, 192<<10))
	// Read에 시간 제한을 걸면 연결이 닫히므로 따로 읽어 줄에 넣는다
	in := make(chan map[string]any, 256)
	agent.c.SetReadLimit(1 << 20)
	go func() {
		for {
			_, b, err := agent.c.Read(context.Background())
			if err != nil {
				close(in)
				return
			}
			var m map[string]any
			json.Unmarshal(b, &m)
			in <- m
		}
	}()
	readType := func(typ string) map[string]any {
		for {
			select {
			case m, ok := <-in:
				if !ok {
					t.Fatal("Agent 연결이 닫힘")
				}
				if m["type"] == typ {
					return m
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s 안 옴", typ)
			}
		}
	}
	// chunks는 짧은 시간 안에 Agent에 온 file_chunk 수
	chunks := func(sid string) int {
		n := 0
		for {
			select {
			case m, ok := <-in:
				if !ok {
					t.Fatal("Agent 연결이 닫힘")
				}
				if m["type"] == "file_chunk" && m["sid"] == sid {
					n++
				}
			case <-time.After(300 * time.Millisecond):
				return n
			}
		}
	}
	for _, newAgent := range []bool{true, false} {
		b, _ := json.Marshal(ticket{NodeID: nodeID, NodeName: "web", Op: "put", User: "ubuntu", Path: "up.bin", Size: 8 * 192 << 10,
			SHA256: strings.Repeat("a", 64), UserID: u.ID, TS: s.now(), Nonce: "n"})
		pending, _ := store.PutPending(s.db, "file", string(b), 60, s.now())
		h := http.Header{}
		h.Set("Cookie", sessionCookie+"="+tok)
		h.Set("Origin", s.cfg.Origin())
		c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(hs.URL, "http")+"/api/files/ws?ticket="+pending, &websocket.DialOptions{HTTPHeader: h})
		if err != nil {
			t.Fatal(err)
		}
		br := &wsClient{t, c}
		put := readType("file_put")
		if put["ack_every"] != float64(fileUpAck) {
			t.Fatalf("ack_every %v", put["ack_every"])
		}
		sid := put["sid"].(string)
		ready := map[string]any{"type": "file_ready", "sid": sid}
		if newAgent {
			ready["ack_every"] = fileUpAck
		}
		agent.send(ready)
		if m, _ := br.readAny(); m["t"] != "ready" {
			t.Fatal(m)
		}
		for i := 0; i < 8; i++ { // 브라우저는 2MB 창이라 1.5MB를 한 번에 보낸다
			br.send(map[string]any{"t": "chunk", "d": piece})
		}
		got := chunks(sid)
		if !newAgent {
			if got != 8 {
				t.Fatalf("예전 Agent: %d조각", got)
			}
			c.CloseNow()
			continue
		}
		if got != 3 { // 192KB×3 = 576KB ≥ 512KB
			t.Fatalf("창 넘어 보냄: %d조각", got)
		}
		agent.send(map[string]any{"type": "file_ack", "sid": sid, "bytes": 2 * 192 << 10})
		if got := chunks(sid); got != 2 { // 넘긴 576KB - 받은 384KB = 192KB → 두 조각 더
			t.Fatalf("알림 뒤 %d조각", got)
		}
		agent.send(map[string]any{"type": "file_ack", "sid": sid, "bytes": 8 * 192 << 10})
		if got := chunks(sid); got != 3 {
			t.Fatalf("나머지 %d조각", got)
		}
		// 끝나면(오류 포함) 기다리던 쪽이 풀린다
		agent.send(map[string]any{"type": "file_error", "sid": sid, "error": "x"})
		c.CloseNow()
	}
}

// 파일·터미널 갈래는 proto struct로 한 번만 읽는다. 안쪽 객체에 "type":"term_…"이 먼저 나와도
// 진짜 type이 다른 메시지는 예전처럼 map으로 읽어 제 처리기로 간다.
func TestAgentDispatchTyped(t *testing.T) {
	s, _ := testServer(t)
	a := &agentConn{nodeID: 1}
	if s.agentDispatchTyped(a, []byte(`{"items":[{"type":"term_out","sid":"z"}],"type":"probe_x"}`)) {
		t.Fatal("안쪽 type으로 터미널 처리기가 가져감")
	}
	if !s.agentDispatchTyped(a, []byte(`{"type":"term_out","sid":"없는세션","data":"QQ=="}`)) {
		t.Fatal("터미널 메시지를 처리기가 받지 않음")
	}
	if !s.agentDispatchTyped(a, []byte(`{"data":"QQ==","sid":"없음","type":"file_data"}`)) { // 예전 Agent(map, 키 정렬)
		t.Fatal("예전 모양 파일 메시지")
	}
	if s.agentDispatchTyped(a, []byte(`{"type":"file_data","size":"문자열"}`)) { // 못 읽으면 예전 길(거기서 걸러짐)
		t.Fatal("못 읽는 메시지를 처리했다고 함")
	}
	for _, c := range []struct{ raw, want string }{
		{`{"type":"term_out"}`, "term_out"}, {`{"a":1}`, ""}, {`{"type":"` + strings.Repeat("x", 70) + `"}`, ""},
	} {
		if g := peekType([]byte(c.raw)); g != c.want {
			t.Errorf("peekType(%s) = %q", c.raw, g)
		}
	}
}
