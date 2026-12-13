package edge

import (
	"bufio"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func quietHandler() *Handler { return NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil))) }

func publicRoute(h *Handler, upstream string, nodeID int64, mode string) *httptest.Server {
	tbl := &Table{VerifyURL: "http://x/v", LoginURL: "https://x/l", SelfNode: 1,
		Routes: []Route{{Host: "a.example.com", Upstream: upstream, Auth: "public", NodeID: nodeID}}}
	if nodeID > 1 {
		tbl.Nodes = []NodeInfo{{ID: nodeID, Mode: mode}}
	}
	h.SetTable(tbl)
	return httptest.NewServer(h)
}

// 빈 포트 하나를 잡았다가 놓는다 (곧 앱이 그 포트로 "다시 시작"한다).
func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

func serveAt(t *testing.T, addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })}
	go s.Serve(ln)
	t.Cleanup(func() { s.Close() })
}

// 앱이 다시 시작하는 동안 온 요청(POST 포함)은 502가 아니라 앱이 뜨기를 기다렸다가 간다.
func TestRestartingAppWaitsInsteadOf502(t *testing.T) {
	addr := freeAddr(t)
	h := quietHandler()
	front := publicRoute(h, addr, 1, "")
	defer front.Close()
	time.AfterFunc(700*time.Millisecond, func() { serveAt(t, addr) })
	req, _ := http.NewRequest(http.MethodPost, front.URL+"/save", strings.NewReader("본문"))
	req.Host = "a.example.com"
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("재시작 중 요청 %d %q", resp.StatusCode, b)
	}
	if d := time.Since(start); d < 600*time.Millisecond {
		t.Fatalf("기다리지 않았는데 성공함 %v", d)
	}
}

// 오래 내려가 있는 앱은 기다리지 않고 바로 502 (방문자가 매번 기다리지 않게).
func TestLongDownAppFailsFast(t *testing.T) {
	h := quietHandler()
	h.restartWait, h.restartGrace = 300*time.Millisecond, 200*time.Millisecond
	front := publicRoute(h, freeAddr(t), 1, "")
	defer front.Close()
	if resp, _ := get(t, front, "a.example.com", "/", nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("첫 요청 %d", resp.StatusCode)
	}
	time.Sleep(250 * time.Millisecond) // 이제 grace를 넘김
	start := time.Now()
	if resp, _ := get(t, front, "a.example.com", "/", nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("두 번째 요청 %d", resp.StatusCode)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("오래 내려간 앱인데 %v 기다림", d)
	}
}

// auto 길: 직통 실패를 기억하고 있어도 터널이 없으면 직접 다시 시도한다 (전에는 1분 동안 502).
// 루프백 업스트림은 늘 터널로 가므로 루프백이 아닌 이 기계의 주소로 시험한다.
func TestAutoWithoutTunnelRetriesDirect(t *testing.T) {
	addr := listenOutbound(t)
	h := quietHandler()
	h.SetTable(&Table{SelfNode: 1, Nodes: []NodeInfo{{ID: 2, Mode: "auto"}}})
	h.setDirect(addr, false, time.Minute) // 1분 전 직통 실패를 기억하는 상태
	c, err := h.dialPath(2, "auto")(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("터널이 없는데 직접 다시 시도하지 않음: %v", err)
	}
	c.Close()
	if r := h.direct[addr]; !r.ok {
		t.Fatal("직통 성공이 기억되지 않음")
	}
}

func listenOutbound(t *testing.T) string {
	ip := outboundIP(t)
	if ip == "" {
		t.Skip("루프백이 아닌 주소가 없음")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// 연결 거절(앱 꺼짐)은 직통 실패로 기억하지 않는다 — 앱이 돌아오면 바로 직접 간다.
func TestRefusedIsNotDirectFailure(t *testing.T) {
	ip := outboundIP(t)
	if ip == "" {
		t.Skip("루프백이 아닌 주소가 없음")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skip(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	h := quietHandler()
	h.SetTable(&Table{SelfNode: 1, Nodes: []NodeInfo{{ID: 2, Mode: "auto"}}})
	if _, err := h.dialPath(2, "auto")(context.Background(), "tcp", addr); !isRefused(err) {
		t.Fatalf("거절 오류가 아님: %v", err)
	}
	if r, ok := h.direct[addr]; !ok || !r.ok {
		t.Fatalf("연결 거절이 직통 실패로 기억됨 %+v", r)
	}
}

func outboundIP(t *testing.T) string {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	return ""
}

// 동시 요청이 몰려도 앱 쪽 연결을 다시 쓴다 (전에는 동시 50·요청 2000에 새 연결 903개).
func TestUpstreamConnectionsReused(t *testing.T) {
	var conns atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
	}))
	up.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	h := quietHandler()
	front := publicRoute(h, strings.TrimPrefix(up.URL, "http://"), 1, "")
	front.Close() // ServeHTTP를 직접 부른다
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil))
			}
		}()
	}
	wg.Wait()
	if n := conns.Load(); n > 100 {
		t.Fatalf("요청 2000개에 앱 쪽 새 연결 %d개", n)
	}
}

func echoWS(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(4 << 20)
		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if c.Write(r.Context(), typ, data) != nil {
				return
			}
		}
	}))
}

// 작은 복사 버퍼로도 큰 메시지가 양방향으로 그대로 간다.
func TestWebSocketLargeMessages(t *testing.T) {
	up := echoWS(t)
	defer up.Close()
	h := quietHandler()
	front := publicRoute(h, strings.TrimPrefix(up.URL, "http://"), 1, "")
	defer front.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, strings.Replace(front.URL, "http", "ws", 1)+"/", &websocket.DialOptions{Host: "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	c.SetReadLimit(4 << 20)
	for _, size := range []int{1, 4096, 4097, 100_000, 2 << 20} {
		msg := make([]byte, size)
		rand.Read(msg)
		if err := c.Write(ctx, websocket.MessageBinary, msg); err != nil {
			t.Fatal(err)
		}
		_, got, err := c.Read(ctx)
		if err != nil || string(got) != string(msg) {
			t.Fatalf("%d바이트 메시지가 달라짐 (%d, %v)", size, len(got), err)
		}
	}
	if n := h.upgraded.Load(); n != 1 {
		t.Fatalf("열린 전환 연결 수 %d", n)
	}
	c.Close(websocket.StatusNormalClosure, "")
	for i := 0; i < 100 && h.upgraded.Load() != 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := h.upgraded.Load(); n != 0 {
		t.Fatalf("닫은 뒤에도 전환 연결 수 %d", n)
	}
}

// 클라이언트가 전환 응답을 받기 전에 보낸 바이트도 업스트림에 간다.
func TestUpgradeKeepsEarlyBytes(t *testing.T) {
	got := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, brw, _ := http.NewResponseController(w).Hijack()
		defer c.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		line, _ := brw.ReadString('\n')
		got <- line
	}))
	defer up.Close()
	h := quietHandler()
	front := publicRoute(h, strings.TrimPrefix(up.URL, "http://"), 1, "")
	defer front.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// 요청 머리와 첫 데이터를 한 번에 보낸다
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\nhello\n")
	br := bufio.NewReader(c)
	if l, _ := br.ReadString('\n'); !strings.Contains(l, "101") {
		t.Fatalf("응답 %q", l)
	}
	select {
	case l := <-got:
		if l != "hello\n" {
			t.Fatalf("업스트림이 받은 것 %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("먼저 보낸 바이트가 업스트림에 가지 않음")
	}
}

// 전환 연결이 상한에 닿으면 새 연결만 503, 보통 요청과 열린 연결은 그대로.
func TestUpgradeLimit(t *testing.T) {
	up := echoWS(t)
	defer up.Close()
	h := quietHandler()
	h.maxUpgraded = 1
	front := publicRoute(h, strings.TrimPrefix(up.URL, "http://"), 1, "")
	defer front.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws := strings.Replace(front.URL, "http", "ws", 1) + "/"
	c1, _, err := websocket.Dial(ctx, ws, &websocket.DialOptions{Host: "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseNow()
	_, resp, err := websocket.Dial(ctx, ws, &websocket.DialOptions{Host: "a.example.com"})
	if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("상한을 넘은 연결이 거절되지 않음 %v", err)
	}
	if err := c1.Write(ctx, websocket.MessageText, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, d, err := c1.Read(ctx); err != nil || string(d) != "a" {
		t.Fatal("열린 연결이 끊김", err)
	}
	if r, _ := get(t, front, "a.example.com", "/", nil); r.StatusCode == http.StatusServiceUnavailable {
		t.Fatal("보통 요청까지 거절됨")
	}
}

// 입구 연결 수: 보통 연결은 열린 동안, 웹소켓은 전환된 뒤에도 센다 (Hub 누수 기준이 이만큼 늘어난다).
func TestManagerCountsConnections(t *testing.T) {
	up := echoWS(t)
	defer up.Close()
	m := &Manager{handler: quietHandler()}
	m.handler.SetTable(&Table{Routes: []Route{{Host: "a.example.com", Upstream: strings.TrimPrefix(up.URL, "http://"), Auth: "public"}}})
	srv := httptest.NewUnstartedServer(m.handler)
	srv.Config.ConnState = m.connState
	srv.Start()
	defer srv.Close()
	wait := func(want int) {
		t.Helper()
		for i := 0; i < 200 && m.Conns() != want; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if got := m.Conns(); got != want {
			t.Fatalf("연결 수 %d, 기대 %d", got, want)
		}
	}
	wait(0)
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	wait(1)
	c.Close()
	wait(0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(srv.URL, "http", "ws", 1)+"/", &websocket.DialOptions{Host: "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	wait(1)
	ws.Close(websocket.StatusNormalClosure, "")
	wait(0)
}
