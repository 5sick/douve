package edgeproc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Client는 Agent가 입구 프로세스의 제어 소켓에 붙는 쪽이다.
type Client struct {
	hc *http.Client
}

func NewClient(socket string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second,
	}
	return &Client{hc: &http.Client{Transport: tr, Timeout: 15 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://douve-edge"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("입구 %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	if err := c.do(ctx, http.MethodGet, "/status", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (c *Client) PutConfig(ctx context.Context, m *ConfigMsg) (ConfigReply, error) {
	var r ConfigReply
	err := c.do(ctx, http.MethodPut, "/config", m, &r)
	return r, err
}

func (c *Client) Seed(ctx context.Context, m *SeedMsg) error {
	return c.do(ctx, http.MethodPut, "/seed", m, nil)
}

// PutTable은 Hub의 경로표(JSON 그대로)를 넘긴다.
func (c *Client) PutTable(ctx context.Context, raw json.RawMessage) error {
	return c.do(ctx, http.MethodPut, "/table", raw, nil)
}
