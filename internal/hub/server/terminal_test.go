package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/store"
)

// 브라우저 쪽 터미널 WebSocket (쿠키·Origin을 붙여서)
func dialTerm(t *testing.T, s *Server, hs string, tok, query string) *wsClient {
	t.Helper()
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+tok)
	h.Set("Origin", s.cfg.Origin())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs, "http")+"/api/terminal/ws?"+query, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return &wsClient{t, c}
}

// openTerm: 패스키 확인을 마친 것처럼 티켓을 넣고 연다 (서명 확인은 E2E·Agent 시험에서)
func openTerm(t *testing.T, s *Server, hs, tok string, nodeID, userID int64, agent *wsClient) (*wsClient, string, string) {
	t.Helper()
	b, _ := json.Marshal(ticket{NodeID: nodeID, NodeName: "web", User: "ubuntu", UserID: userID, TS: s.now(), Nonce: "n"})
	pending, err := store.PutPending(s.db, "term", string(b), 60, s.now())
	if err != nil {
		t.Fatal(err)
	}
	br := dialTerm(t, s, hs, tok, "ticket="+pending)
	open := agent.readType("term_open")
	sid := open["sid"].(string)
	agent.send(map[string]any{"type": "term_opened", "sid": sid})
	m, _ := br.readAny()
	if m["t"] != "opened" || m["sid"] != sid || len(m["resume"].(string)) < 32 {
		t.Fatal(m)
	}
	return br, sid, m["resume"].(string)
}

func out(agent *wsClient, sid, s string) {
	agent.send(map[string]any{"type": "term_out", "sid": sid, "data": base64.StdEncoding.EncodeToString([]byte(s))})
}

// readOut는 out 메시지를 모아 want 길이가 될 때까지 읽는다.
func readOut(t *testing.T, br *wsClient, n int) string {
	t.Helper()
	var got []byte
	for len(got) < n {
		m, _ := br.readAny()
		if m == nil {
			t.Fatalf("끊김 (받은 것 %q)", got)
		}
		if m["t"] == "out" {
			b, _ := base64.StdEncoding.DecodeString(m["d"].(string))
			got = append(got, b...)
		}
	}
	return string(got)
}

func TestTerminalResume(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db") // 녹화가 저장소 안이 아니라 임시 폴더에
	tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "op@example.com")
	nodeID, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })

	br, sid, resume := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
	out(agent, sid, "hello ")
	if readOut(t, br, 6) != "hello " {
		t.Fatal()
	}
	// 그냥 끊김 (절전·와이파이): 셸은 닫지 않는다
	br.c.CloseNow()
	time.Sleep(100 * time.Millisecond)
	out(agent, sid, "while away")
	agent.send(map[string]any{"type": "term_out", "sid": sid, "data": "!!"}) // 잘못된 base64는 버린다
	for _, q := range []string{
		"sid=" + sid + "&resume=wrong&from=6",
		"sid=nosuch&resume=" + resume,
	} {
		bad := dialTerm(t, s, hs.URL, tok, q)
		if m, _ := bad.readAny(); m["t"] != "exit" || !strings.Contains(m["error"].(string), "다시 연결할 수 없습니다") {
			t.Fatal(q, m)
		}
	}
	// 같은 사람이라도 다른 로그인 세션(다른 기기)은 못 붙는다
	other, _ := s.db.CreateSession(u.ID, "passkey", "127.0.0.1", "test", s.now(), "", s.times())
	if m, _ := dialTerm(t, s, hs.URL, other, "sid="+sid+"&resume="+resume).readAny(); m["t"] != "exit" {
		t.Fatal("다른 로그인 세션", m)
	}
	// 다른 사용자
	stranger := loginAs(t, s, "x@example.com", store.RoleAdmin)
	if m, _ := dialTerm(t, s, hs.URL, stranger, "sid="+sid+"&resume="+resume).readAny(); m["t"] != "exit" {
		t.Fatal("다른 사용자", m)
	}
	// 다시 붙기: 받은 위치(6) 뒤부터
	br2 := dialTerm(t, s, hs.URL, tok, "sid="+sid+"&resume="+resume+"&from=6")
	if m, _ := br2.readAny(); m["t"] != "resumed" || m["from"].(float64) != 6 {
		t.Fatal(m)
	}
	if got := readOut(t, br2, 10); got != "while away" {
		t.Fatalf("%q", got)
	}
	br2.send(map[string]any{"t": "in", "d": "bHM="})
	if m := agent.readType("term_in"); m["data"] != "bHM=" || m["sid"] != sid {
		t.Fatal(m)
	}
	// 새로 고침한 탭(from=0): 최근 출력 전부, 앞 연결은 넘겨준다
	br3 := dialTerm(t, s, hs.URL, tok, "sid="+sid+"&resume="+resume+"&from=0")
	br3.readAny()
	if got := readOut(t, br3, 16); got != "hello while away" {
		t.Fatalf("%q", got)
	}
	if m, _ := br2.readAny(); m != nil {
		t.Fatal("앞 연결이 닫히지 않음", m)
	}
	time.Sleep(100 * time.Millisecond)
	if s.termActive() != 1 {
		t.Fatal("이어받을 때 세션이 닫힘")
	}
	if auditCount(s, "terminal_resumed") != 2 {
		t.Fatal("감사", auditCount(s, "terminal_resumed"))
	}
	// 사용자가 닫음 → 끝
	br3.send(map[string]any{"t": "close"})
	if m := agent.readType("term_close"); m["sid"] != sid {
		t.Fatal(m)
	}
	waitFor(t, func() bool { return s.termActive() == 0 })
	if m, _ := dialTerm(t, s, hs.URL, tok, "sid="+sid+"&resume="+resume).readAny(); m["t"] != "exit" {
		t.Fatal("끝난 세션에 붙음", m)
	}

	// 끊긴 채로 기다리는 시간이 지나면 닫는다
	termResumeWindow = 200 * time.Millisecond
	defer func() { termResumeWindow = 10 * time.Minute }()
	br4, sid4, _ := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
	br4.c.CloseNow()
	if m := agent.readType("term_close"); m["sid"] != sid4 {
		t.Fatal(m)
	}
	waitFor(t, func() bool { return strings.Contains(lastAudit(t, s, "terminal_closed"), "10분") })
}

// 최근 출력은 256KB까지만 (오래된 앞부분을 버린다)
func TestTerminalTailLimit(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db") // 녹화가 저장소 안이 아니라 임시 폴더에
	tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "op@example.com")
	nodeID, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })
	br, sid, resume := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
	br.c.CloseNow()
	chunk := strings.Repeat("a", 30<<10)
	for i := 0; i < 10; i++ {
		out(agent, sid, chunk)
	}
	out(agent, sid, "END")
	time.Sleep(200 * time.Millisecond)
	br2 := dialTerm(t, s, hs.URL, tok, "sid="+sid+"&resume="+resume+"&from=0")
	m, _ := br2.readAny()
	total := 10*len(chunk) + 3
	if int(m["from"].(float64)) != total-termTailMax {
		t.Fatal(m["from"], total-termTailMax)
	}
	if got := readOut(t, br2, termTailMax); len(got) != termTailMax || !strings.HasSuffix(got, "END") {
		t.Fatal(len(got))
	}
}

func lastAudit(t *testing.T, s *Server, event string) string {
	t.Helper()
	var d string
	s.db.QueryRow("SELECT detail FROM audit_log WHERE event = ? ORDER BY id DESC LIMIT 1", event).Scan(&d)
	return d
}

// 터미널 화면만 같은 출처 안에 넣을 수 있다 (탭 화면). 다른 화면은 어디에도 넣을 수 없다.
func TestFrameHeaders(t *testing.T) {
	_, hs := testServer(t)
	for path, want := range map[string]string{"/terminal": "'self'", "/terminals": "'none'", "/dashboard": "'none'", "/account": "'none'"} {
		resp, err := http.Get(hs.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		xfo := resp.Header.Get("X-Frame-Options")
		wantXFO := map[string]string{"'self'": "SAMEORIGIN", "'none'": "DENY"}[want]
		if resp.StatusCode != 200 || !strings.Contains(csp, "frame-ancestors "+want) || xfo != wantXFO {
			t.Errorf("%s: %d %q %q", path, resp.StatusCode, csp, xfo)
		}
	}
}

// 녹화: 관리자는 전부, 운영자는 자기가 연 것 중 권한이 있는 서버만 보고, 지우기는 관리자만
func TestRecordingAccess(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db")
	os.MkdirAll(s.recordingsDir(), 0o700)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	au, _ := store.FindUserByEmail(s.db, "admin@example.com")
	nodeID, nodeKey := enroll(t, s, "web_1")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })
	op := loginAs(t, s, "op@example.com", store.RoleOperator)
	ou, _ := store.FindUserByEmail(s.db, "op@example.com")
	grant := func(nodes []int64) {
		if err := s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, ou.ID, store.RoleOperator, nodes, nil) }); err != nil {
			t.Fatal(err)
		}
	}
	grant([]int64{nodeID})

	// 관리자 세션 하나, 운영자 세션 하나 (닫힘), 정보 파일 없는 예전 녹화 하나
	brA, sidA, _ := openTerm(t, s, hs.URL, admin, nodeID, au.ID, agent)
	out(agent, sidA, "admin-secret")
	readOut(t, brA, 12)
	brA.send(map[string]any{"t": "close"})
	agent.readType("term_close")
	brO, sidO, _ := openTerm(t, s, hs.URL, op, nodeID, ou.ID, agent)
	brO.send(map[string]any{"t": "close"})
	agent.readType("term_close")
	waitFor(t, func() bool { return auditCount(s, "terminal_closed") == 2 })
	os.WriteFile(filepath.Join(s.recordingsDir(), "20260101-000000-web-ubuntu-oldsession01.cast"), []byte("{}\n"), 0o600)

	list := func(tok string) []map[string]any {
		_, res := call(t, hs, tok, "GET", "/api/terminal/recordings", "")
		var out []map[string]any
		for _, x := range res["recordings"].([]any) {
			out = append(out, x.(map[string]any))
		}
		return out
	}
	nameOf := func(l []map[string]any, sid string) string {
		for _, r := range l {
			if r["sid"] == sid {
				return r["name"].(string)
			}
		}
		return ""
	}
	all := list(admin)
	nameA, nameO := nameOf(all, sidA), nameOf(all, sidO)
	if len(all) != 3 || nameA == "" || nameO == "" {
		t.Fatalf("관리자 목록 %v", all)
	}
	for _, r := range all {
		if r["sid"] == sidA && (r["email"] != "admin@example.com" || r["ended"].(float64) == 0 || r["bytes"].(float64) != 12 || r["node_name"] != "web") {
			t.Fatalf("정보 %v", r)
		}
	}
	mine := list(op)
	if len(mine) != 1 || mine[0]["sid"] != sidO {
		t.Fatalf("운영자 목록 %v", mine)
	}
	get := func(tok, name string) int {
		code, _ := call(t, hs, tok, "GET", "/api/terminal/recordings/"+name, "")
		return code
	}
	if get(op, nameO) != 200 || get(op, nameA) != 404 || get(op, "20260101-000000-web-ubuntu-oldsession01.cast") != 404 || get(admin, nameA) != 200 {
		t.Fatal("녹화 보기 권한", get(op, nameO), get(op, nameA))
	}
	if code, _ := call(t, hs, op, "POST", "/api/terminal/recordings/delete", jsonBody(map[string]any{"names": []string{nameO}})); code != 403 {
		t.Fatal("운영자가 지움", code)
	}
	// 관련 기록: 그 세션의 열기·닫기 (다른 세션 것은 없음)
	_, ev := call(t, hs, admin, "GET", "/api/terminal/recordings/"+nameA+"/events", "")
	evs := ev["audit"].([]any)
	if len(evs) != 2 {
		t.Fatalf("감사 %v", evs)
	}
	for _, e := range evs {
		if !strings.Contains(e.(map[string]any)["detail"].(string), sidA) {
			t.Fatal("다른 세션의 기록", e)
		}
	}
	if code, _ := call(t, hs, op, "GET", "/api/terminal/recordings/"+nameA+"/events", ""); code != 404 {
		t.Fatal("운영자가 남의 기록", code)
	}
	// 서버 권한을 빼면 자기 녹화도 안 보인다
	grant(nil)
	if len(list(op)) != 0 || get(op, nameO) != 404 {
		t.Fatal("권한 뺀 뒤에도 보임")
	}
	// 지우면 정보 파일도
	if code, _ := call(t, hs, admin, "POST", "/api/terminal/recordings/delete", jsonBody(map[string]any{"names": []string{nameA}})); code != 200 {
		t.Fatal(code)
	}
	if _, err := os.Stat(filepath.Join(s.recordingsDir(), nameA+".json")); err == nil {
		t.Fatal("정보 파일 남음")
	}
}

// 지금 셸 폴더: 브라우저 → Agent → 브라우저
func TestTerminalCwdRelay(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db")
	tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "op@example.com")
	nodeID, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(nodeID, nodeKey, "")
	waitFor(t, func() bool { return s.connected(nodeID) })
	br, sid, _ := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
	br.send(map[string]any{"t": "cwd"})
	if m := agent.readType("term_cwd"); m["sid"] != sid {
		t.Fatal(m)
	}
	agent.send(map[string]any{"type": "term_cwd", "sid": sid, "path": "/home/ubuntu/app"})
	if m, _ := br.readAny(); m["t"] != "cwd" || m["path"] != "/home/ubuntu/app" {
		t.Fatal(m)
	}
}

// 녹화 이름 나누기: 서버·계정·세션 ID 모두에 '-'가 들어갈 수 있다.
func TestRecNameParts(t *testing.T) {
	for _, c := range []struct {
		name    string
		meta    recMeta
		hasMeta bool
		want    string
	}{
		// 녹화 정보가 있으면 그것대로 (서버 이름에도 '-')
		{"20261213-073412-web-1-ubuntu-nm54-NWaLXPtMaD2.cast", recMeta{SID: "nm54-NWaLXPtMaD2", NodeName: "web-1", Account: "ubuntu"}, true,
			"20261213 073412 web-1 ubuntu nm54-NWaLXPtMaD2"},
		{"20261213-073412-web-ubuntu-biyXZ-5X8quPQI0N.cast", recMeta{SID: "biyXZ-5X8quPQI0N", NodeName: "Web", Account: "ubuntu"}, true,
			"20261213 073412 web ubuntu biyXZ-5X8quPQI0N"},
		// 정보가 없으면 세션 ID 16글자
		{"20261213-073412-web-ubuntu-nm54-NWaLXPtMaD2.cast", recMeta{}, false, "20261213 073412 web ubuntu nm54-NWaLXPtMaD2"},
		{"20261213-073412-web-ubuntu-abc_defGHIJ012345.cast", recMeta{}, false, "20261213 073412 web ubuntu abc_defGHIJ012345"},
		// 정보가 이름과 맞지 않으면 이름만으로
		{"20261213-073412-web-ubuntu-nm54-NWaLXPtMaD2.cast", recMeta{SID: "other"}, true, "20261213 073412 web ubuntu nm54-NWaLXPtMaD2"},
		// 예전 이름 (세션 ID 길이가 다름)
		{"20260101-000000-web-ubuntu-oldsession01.cast", recMeta{}, false, "20260101 000000 web ubuntu oldsession01"},
	} {
		got := recNameParts(c.name, c.meta, c.hasMeta)
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, 기대 %s", c.name, got, c.want)
		}
	}
	if recNameParts("../x.cast", recMeta{}, false) != nil || recNameParts("20261213-073412-web.cast", recMeta{}, false) != nil {
		t.Error("이상한 이름을 받음")
	}
}

func TestTermTail(t *testing.T) {
	var tail []byte
	var all []byte
	for i := 0; i < 5000; i++ {
		chunk := []byte(strings.Repeat(string(rune('a'+i%26)), 1+i%300))
		tail = appendTail(tail, chunk)
		all = append(all, chunk...)
		if len(tail) > 2*termTailMax {
			t.Fatalf("끝부분이 너무 큼 %d", len(tail))
		}
		want := all
		if len(want) > termTailMax {
			want = want[len(want)-termTailMax:]
		}
		if string(lastTail(tail)) != string(want) {
			t.Fatalf("%d번째: 끝부분이 다름", i)
		}
	}
}

// 느린 브라우저(읽지 않음)로 가는 터미널 출력이 같은 서버의 다른 터미널을 막지 않고, Agent에 멈춤·재개를 알린다.
func TestTerminalSlowBrowser(t *testing.T) {
	for _, oldAgent := range []bool{false, true} {
		t.Run(map[bool]string{false: "흐름제어", true: "예전Agent"}[oldAgent], func(t *testing.T) {
			s, hs := testServer(t)
			s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db")
			if oldAgent { // 예전 Agent는 term_pause를 모른다: 줄이 넘치면 그 브라우저만 끊는다
				old := termQueueMax
				termQueueMax = 4 << 20
				t.Cleanup(func() { termQueueMax = old })
			}
			tok := loginAs(t, s, "op@example.com", store.RoleAdmin)
			u, _ := store.FindUserByEmail(s.db, "op@example.com")
			nodeID, nodeKey := enroll(t, s, "web")
			agent := dial(t, hs)
			agent.auth(nodeID, nodeKey, "")
			waitFor(t, func() bool { return s.connected(nodeID) })
			slow, sidA, resume := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)
			fast, sidB, _ := openTerm(t, s, hs.URL, tok, nodeID, u.ID, agent)

			ctl := make(chan map[string]any, 100)
			go func() {
				for {
					m, _ := agent.readAny()
					if m == nil {
						return
					}
					if ty, _ := m["type"].(string); strings.HasPrefix(ty, "term_") {
						ctl <- m
					}
				}
			}()
			chunk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 64<<10)))
			sent := 0
			for paused := false; !paused; {
				if sent > 64<<20 {
					t.Fatal("term_pause가 오지 않음")
				}
				agent.send(map[string]any{"type": "term_out", "sid": sidA, "data": chunk})
				sent += 64 << 10
				if oldAgent { // 멈추지 않는 Agent: 소켓 버퍼 + 줄 한도를 넘을 때까지 계속 보낸다
					paused = sent > 24<<20
					continue
				}
				select {
				case m := <-ctl:
					if m["type"] != "term_pause" || m["sid"] != sidA {
						t.Fatal(m)
					}
					paused = true
				default:
				}
			}
			// 같은 서버의 다른 터미널은 바로 받는다
			start := time.Now()
			out(agent, sidB, "ping")
			if readOut(t, fast, 4) != "ping" || time.Since(start) > time.Second {
				t.Fatal("다른 터미널이 기다림", time.Since(start))
			}
			if oldAgent {
				// 넘친 브라우저는 끊기고, 세션은 남아 다시 붙을 수 있다
				waitFor(t, func() bool {
					s.terms.mu.Lock()
					ts := s.terms.sessions[sidA]
					s.terms.mu.Unlock()
					ts.mu.Lock()
					defer ts.mu.Unlock()
					return ts.browser == nil
				})
				re := dialTerm(t, s, hs.URL, tok, "sid="+sidA+"&resume="+resume+"&from=0")
				if m, _ := re.readAny(); m["t"] != "resumed" {
					t.Fatal(m)
				}
				return
			}
			// 느린 브라우저가 다 읽으면 재개
			got := len(readOut(t, slow, sent))
			if got != sent {
				t.Fatal(got, sent)
			}
			select {
			case m := <-ctl:
				if m["type"] != "term_resume" || m["sid"] != sidA {
					t.Fatal(m)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("term_resume가 오지 않음")
			}
			// 다시 멈춘 채 끊기면(다시 붙기를 기다림) 재개한다
			for paused := false; !paused; {
				agent.send(map[string]any{"type": "term_out", "sid": sidA, "data": chunk})
				select {
				case m := <-ctl:
					paused = m["type"] == "term_pause"
				default:
				}
			}
			slow.c.CloseNow()
			select {
			case m := <-ctl:
				if m["type"] != "term_resume" {
					t.Fatal(m)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("끊긴 뒤 term_resume가 오지 않음")
			}
		})
	}
}
