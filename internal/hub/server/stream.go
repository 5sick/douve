package server

// 접속별 통로. 원격 화면(docs/desktop.md)과 douve ssh(docs/douve-ssh.md)가 쓴다.
//
// 화면·파일 같은 큰 데이터를 Agent의 제어 연결(메트릭·터미널)에 섞으면 다른 기능이 막힌다. 그래서 접속 하나마다
// Agent가 Hub로 WebSocket을 새로 열고(/api/agent/stream), Hub는 상대 쪽 WebSocket과 바이트만 잇는다.
//
//  1. Hub가 1회용 값(token)을 만들어 제어 연결로 Agent에 알린다 (그 서버만 안다).
//  2. Agent가 /api/agent/stream?token=…&node=… 을 열면서 서버 키로 서명한다:
//     X-Douve-Stream-Sig = Ed25519(AgentStreamMessage(token, node_id)).
//  3. Hub는 token이 그 서버에 준 것인지와 서명을 확인한 뒤에만 받는다. token은 한 번만 쓸 수 있다.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/hub/store"
)

const streamReadMax = 1 << 20

var streamWaitTime = 15 * time.Second // Agent가 통로를 열 때까지 (시험에서 줄인다)

// AgentStreamMessage는 Agent가 통로를 열 때 서명하는 문구다 (internal/agent/client.StreamMessage와 같아야 한다).
func AgentStreamMessage(token string, nodeID int64) string {
	return "douve-agent-stream:v1:" + token + ":" + strconv.FormatInt(nodeID, 10)
}

type streamWait struct {
	nodeID int64
	conn   chan *websocket.Conn
	done   chan struct{} // 통로를 다 쓴 뒤 닫는다 (Agent 쪽 HTTP 처리기가 그때 끝난다)
}

type streamBook struct {
	mu sync.Mutex
	m  map[string]*streamWait
}

// newStream은 nodeID의 Agent가 열 통로를 예약한다. 쓰지 않게 되면 dropStream.
func (s *Server) newStream(nodeID int64) (string, *streamWait) {
	token := store.RandomToken(32)
	w := &streamWait{nodeID: nodeID, conn: make(chan *websocket.Conn, 1), done: make(chan struct{})}
	s.streams.mu.Lock()
	if s.streams.m == nil {
		s.streams.m = map[string]*streamWait{}
	}
	s.streams.m[token] = w
	s.streams.mu.Unlock()
	return token, w
}

func (s *Server) dropStream(token string) {
	s.streams.mu.Lock()
	delete(s.streams.m, token)
	s.streams.mu.Unlock()
}

func (s *Server) takeStream(token string) *streamWait {
	s.streams.mu.Lock()
	defer s.streams.mu.Unlock()
	w := s.streams.m[token]
	delete(s.streams.m, token)
	return w
}

// await는 Agent가 통로를 열 때까지 기다린다.
func (w *streamWait) await(ctx context.Context) *websocket.Conn {
	t := time.NewTimer(streamWaitTime)
	defer t.Stop()
	select {
	case c := <-w.conn:
		return c
	case <-t.C:
	case <-ctx.Done():
	}
	return nil
}

func (s *Server) agentStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	token := q.Get("token")
	nodeID, _ := strconv.ParseInt(q.Get("node"), 10, 64)
	sig, sigErr := b64.DecodeString(strings.TrimRight(r.Header.Get("X-Douve-Stream-Sig"), "="))
	var n store.Node
	var err error = store.ErrNotFound
	if nodeID > 0 && token != "" {
		n, err = store.FindNode(s.db, nodeID)
	}
	if err != nil || sigErr != nil || len(n.Pubkey) != ed25519.PublicKeySize ||
		!ed25519.Verify(n.Pubkey, []byte(AgentStreamMessage(token, nodeID)), sig) {
		s.audit(nil, "agent_auth_failed", s.clientIP(r), "stream "+itoa(nodeID), s.now())
		http.Error(w, "인증 실패", http.StatusForbidden)
		return
	}
	// 서명을 확인한 뒤에 token을 꺼낸다 (서명 없는 요청이 남의 통로를 없애지 못하게)
	sw := s.takeStream(token)
	if sw == nil || sw.nodeID != nodeID {
		http.Error(w, "없는 통로입니다", http.StatusNotFound)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c.SetReadLimit(streamReadMax)
	sw.conn <- c
	select {
	case <-sw.done:
	case <-time.After(24 * time.Hour): // 받는 쪽이 사라진 경우의 안전장치
	}
	c.CloseNow()
}

// pipeWS는 두 WebSocket을 한쪽이 끝날 때까지 잇고, 방향별 전송량을 돌려준다. 끝나면 둘 다 닫는다.
func pipeWS(ctx context.Context, a, b *websocket.Conn) (aToB, bToA int64) {
	ctx, cancel := context.WithCancel(ctx)
	var ab, ba atomic.Int64
	copyTo := func(dst, src *websocket.Conn, n *atomic.Int64) {
		defer cancel()
		for {
			typ, data, err := src.Read(ctx)
			if err != nil {
				return
			}
			wctx, wcancel := context.WithTimeout(ctx, 30*time.Second)
			err = dst.Write(wctx, typ, data)
			wcancel()
			if err != nil {
				return
			}
			n.Add(int64(len(data)))
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyTo(b, a, &ab) }()
	go func() { defer wg.Done(); copyTo(a, b, &ba) }()
	<-ctx.Done()
	a.CloseNow()
	b.CloseNow()
	wg.Wait()
	return ab.Load(), ba.Load()
}
