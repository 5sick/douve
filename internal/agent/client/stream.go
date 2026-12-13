package client

// 접속별 통로 (원격 화면 등). Hub가 제어 연결로 알려 준 1회용 값으로 WebSocket을 새로 열고 서버 키로 서명한다.
// 큰 데이터를 제어 연결에 섞지 않기 위한 것이다 (internal/hub/server/stream.go).

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/5sick/douve/internal/agent/config"
	"github.com/5sick/douve/internal/version"
)

// StreamMessage는 통로를 열 때 서명하는 문구다 (Hub의 AgentStreamMessage와 같아야 한다).
func StreamMessage(token string, nodeID int64) string {
	return "douve-agent-stream:v1:" + token + ":" + strconv.FormatInt(nodeID, 10)
}

// DialStream은 token의 통로를 열어 바이트 스트림으로 돌려준다. ctx가 끝나면 통로도 닫힌다.
func DialStream(ctx context.Context, cfg *config.Config, key ed25519.PrivateKey, token string) (net.Conn, error) {
	u := strings.TrimSuffix(wsURL(cfg.HubURL), "/connect") + "/stream?token=" + url.QueryEscape(token) +
		"&node=" + strconv.FormatInt(cfg.NodeID, 10)
	sig := ed25519.Sign(key, []byte(StreamMessage(token, cfg.NodeID)))
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(dialCtx, u, &websocket.DialOptions{
		HTTPHeader: http.Header{"User-Agent": {version.String()}, "X-Douve-Stream-Sig": {b64.EncodeToString(sig)}},
	})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(1 << 20)
	return websocket.NetConn(ctx, c, websocket.MessageBinary), nil
}
