package edge

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"
)

// 웹소켓 등 프로토콜을 바꾼 연결은 쉬는 동안에도 양방향 복사가 Read에서 버퍼를 붙잡고 있다.
// 표준 리버스 프록시는 io.Copy의 32KB 버퍼를 방향마다 하나씩 잡는다. 전환된 연결을 감싸 이 작은 버퍼로 복사하게 한다.
// 12-11 측정(데이터가 한 번 오간 웹소켓 1000개, 입구만 도는 프로세스): RSS 143MB → 108MB, 힙 110MB → 53MB.
// 남은 연결당 약 100KB는 TLS·고루틴 스택(연결마다 고루틴 4개)이다.
const upgradeBuf = 4 << 10

// defaultMaxUpgraded: 입구 하나에 동시에 열어 두는 전환 연결 수. 넘으면 새 연결만 503으로 거절하고
// 이미 열린 연결과 보통 요청은 그대로 둔다. 1500개 × 약 100KB ≈ 150MB에 평소 Agent 40~75MB를 더해도
// 유닛의 MemoryMax(256M, service.go) 안이다. 넘으면 Agent가 스왑으로 밀려 입구 전체가 느려진다.
// 보통 HTTP 연결 수는 따로 막지 않는다 (쉬는 연결은 120초 뒤 닫힘).
const defaultMaxUpgraded = 1500

func (h *Handler) warnFull() {
	now := time.Now().Unix()
	if last := h.fullWarn.Load(); now-last >= 60 && h.fullWarn.CompareAndSwap(last, now) {
		h.log.Warn("입구 실시간 연결이 상한에 닿아 새 연결을 거절함", "limit", h.maxUpgraded)
	}
}

// upgradeWriter는 Hijack한 연결을 smallConn으로 감싼다.
type upgradeWriter struct{ http.ResponseWriter }

func (u *upgradeWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

func (u *upgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(u.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	sc := &smallConn{Conn: c}
	if brw != nil && brw.Reader.Buffered() > 0 {
		// 요청 머리 뒤에 이미 읽혀 있던 바이트(클라이언트가 응답 전에 보낸 첫 데이터)도 잃지 않게
		sc.pre, _ = brw.Reader.Peek(brw.Reader.Buffered())
	}
	return sc, brw, nil
}

// smallConn은 io.Copy가 어느 쪽으로든 작은 버퍼로 복사하게 한다 (ReaderFrom·WriterTo).
type smallConn struct {
	net.Conn
	pre []byte
}

func (c *smallConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// ReadFrom: 업스트림 → 사용자.
func (c *smallConn) ReadFrom(r io.Reader) (int64, error) {
	return io.CopyBuffer(writerOnly{c.Conn}, r, make([]byte, upgradeBuf))
}

// WriteTo: 사용자 → 업스트림.
func (c *smallConn) WriteTo(w io.Writer) (int64, error) {
	return io.CopyBuffer(w, readerOnly{c}, make([]byte, upgradeBuf))
}

func (c *smallConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// io.CopyBuffer가 다시 ReadFrom·WriteTo를 고르지 않게 (무한 재귀·큰 버퍼 방지).
type writerOnly struct{ io.Writer }
type readerOnly struct{ io.Reader }
