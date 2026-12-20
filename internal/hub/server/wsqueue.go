package server

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// wsQueue는 브라우저 WebSocket 하나로 가는 메시지 줄이다. 쓰기는 따로 도는 writer가 하므로, 넣는 쪽(Agent 메시지를
// 읽는 고루틴)은 느린 브라우저를 기다리지 않는다 — 기다리면 그 서버의 다른 터미널·전송까지 멈춘다.
// 줄에 쌓인 양이 바뀔 때마다 level을 부른다 (흐름 제어). limit를 넘으면 그 브라우저 연결을 끊는다
// (흐름 제어를 모르는 예전 Agent 대비: 터미널은 다시 붙어 최근 출력을 받는다).
type wsQueue struct {
	c     *websocket.Conn
	limit int
	level func(queued int) // q.mu 밖에서, 한 번에 하나씩 불린다
	flow  sync.Mutex       // level 호출을 줄 세운다 (늦게 온 옛 값이 마지막에 이기지 않게)
	done  chan struct{}    // run이 끝나면 닫힌다

	mu      sync.Mutex
	cond    *sync.Cond
	msgs    [][]byte
	queued  int
	closing bool // 남은 것을 다 쓰고 닫기
	dead    bool
}

const wsWriteTimeout = 30 * time.Second

func newWSQueue(c *websocket.Conn, limit int, level func(int)) *wsQueue {
	q := &wsQueue{c: c, limit: limit, level: level, done: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

// push는 메시지를 줄에 넣는다. 줄이 limit를 넘으면 연결을 끊고 false.
func (q *wsQueue) push(v any) bool {
	if q == nil {
		return false
	}
	b, _ := json.Marshal(v)
	q.mu.Lock()
	if q.dead || q.closing {
		q.mu.Unlock()
		return false
	}
	if q.queued+len(b) > q.limit {
		q.dropLocked()
		q.mu.Unlock()
		q.c.CloseNow()
		q.report()
		return false
	}
	q.msgs = append(q.msgs, b)
	q.queued += len(b)
	q.cond.Signal()
	q.mu.Unlock()
	q.report()
	return true
}

// report는 지금 쌓인 양을 level에 알린다. 값은 flow를 잡은 뒤에 읽으므로 마지막 호출이 늘 최신 값을 본다.
func (q *wsQueue) report() {
	if q.level == nil {
		return
	}
	q.flow.Lock()
	defer q.flow.Unlock()
	q.mu.Lock()
	n := q.queued
	q.mu.Unlock()
	q.level(n)
}

func (q *wsQueue) dropLocked() {
	q.dead = true
	q.msgs, q.queued = nil, 0
	q.cond.Broadcast()
}

// finish: 남은 메시지를 다 쓴 뒤 정상 종료로 닫는다.
func (q *wsQueue) finish() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.closing = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

// release: 연결을 쓰던 쪽이 끝날 때 부른다. finish 중이면 남은 것을 다 쓸 때까지 wait만큼 기다리고, 아니면 버린다.
func (q *wsQueue) release(wait time.Duration) {
	if q == nil {
		return
	}
	q.mu.Lock()
	closing := q.closing
	q.mu.Unlock()
	if closing {
		select {
		case <-q.done:
		case <-time.After(wait):
		}
	}
	q.stop()
}

// stop: 남은 것을 버린다 (연결은 호출자가 닫는다).
func (q *wsQueue) stop() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.dropLocked()
	q.mu.Unlock()
}

func (q *wsQueue) run() {
	defer close(q.done)
	for {
		q.mu.Lock()
		for len(q.msgs) == 0 && !q.closing && !q.dead {
			q.cond.Wait()
		}
		if q.dead {
			q.mu.Unlock()
			return
		}
		if len(q.msgs) == 0 { // closing, 다 씀
			q.mu.Unlock()
			q.c.Close(websocket.StatusNormalClosure, "closed")
			return
		}
		b := q.msgs[0]
		q.msgs[0] = nil
		q.msgs = q.msgs[1:]
		q.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), wsWriteTimeout)
		err := q.c.Write(ctx, websocket.MessageText, b)
		cancel()
		q.mu.Lock()
		if err != nil {
			q.dropLocked()
			q.mu.Unlock()
			q.c.CloseNow()
			q.report()
			return
		}
		if !q.dead {
			q.queued -= len(b)
		}
		q.mu.Unlock()
		q.report()
	}
}
