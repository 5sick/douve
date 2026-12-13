package edge

import (
	"fmt"
	"log"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// 입구 웹 서버 오류 기록. 인터넷 스캐너가 공인 IP로 와서 남기는 TLS 연결 실패("TLS handshake error")는
// 몇 초에 수십 줄씩 쌓이므로, 이유·IP별로 세어 두었다가 10분마다 한 줄로 요약한다. 다른 오류는 바로 남긴다.
// 하나하나 보려면 DOUVE_EDGE_TLS_LOG=all.

const (
	tlsSummaryEvery = 10 * time.Minute
	tlsMaxIPs       = 1000 // 세는 IP 수 한도 (메모리)
)

type tlsLog struct {
	log     *slog.Logger
	verbose bool
	mu      sync.Mutex
	total   int
	reasons map[string]int
	ips     map[string]int
}

func newTLSLog(l *slog.Logger) *tlsLog {
	return &tlsLog{log: l, verbose: os.Getenv("DOUVE_EDGE_TLS_LOG") == "all",
		reasons: map[string]int{}, ips: map[string]int{}}
}

// stdLogger는 http.Server.ErrorLog에 넣을 *log.Logger다.
func (t *tlsLog) stdLogger() *log.Logger { return log.New(t, "", 0) }

// tlsReason은 실패 이유를 짧게 묶는다.
func tlsReason(msg string) string {
	switch {
	case strings.Contains(msg, "등록되지 않은 도메인"), strings.Contains(msg, "no certificate"):
		return "등록 안 된 도메인·IP로 접속"
	case strings.Contains(msg, "unsupported versions"), strings.Contains(msg, "protocol version"):
		return "옛 TLS 버전"
	case strings.Contains(msg, "application protocols"):
		return "지원하지 않는 프로토콜"
	case strings.Contains(msg, "does not look like a TLS handshake"):
		return "TLS가 아닌 요청"
	case strings.Contains(msg, "EOF"), strings.Contains(msg, "connection reset"), strings.Contains(msg, "timeout"):
		return "중간에 끊김"
	}
	return "기타"
}

// Write는 http.Server가 남기는 한 줄을 받는다.
func (t *tlsLog) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	rest, ok := strings.CutPrefix(line, "http: TLS handshake error from ")
	if !ok || t.verbose {
		t.log.Warn("입구 웹 서버", "msg", line)
		return len(p), nil
	}
	addr, msg, _ := strings.Cut(rest, ": ")
	ip := addr
	if i := strings.LastIndexByte(addr, ':'); i > 0 {
		ip = strings.Trim(addr[:i], "[]")
	}
	t.mu.Lock()
	t.total++
	t.reasons[tlsReason(msg)]++
	if _, seen := t.ips[ip]; seen || len(t.ips) < tlsMaxIPs {
		t.ips[ip]++
	}
	t.mu.Unlock()
	return len(p), nil
}

type count struct {
	key string
	n   int
}

func top(m map[string]int, n int) []count {
	var out []count
	for k, v := range m {
		out = append(out, count{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].n > out[j].n || out[i].n == out[j].n && out[i].key < out[j].key })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func join(cs []count) string {
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = fmt.Sprintf("%s %d", c.key, c.n)
	}
	return strings.Join(parts, ", ")
}

// flush는 지난 요약 뒤로 센 것을 한 줄로 남기고 비운다. 없으면 아무것도 남기지 않는다.
func (t *tlsLog) flush() {
	t.mu.Lock()
	total, reasons, ips := t.total, t.reasons, t.ips
	t.total, t.reasons, t.ips = 0, map[string]int{}, map[string]int{}
	t.mu.Unlock()
	if total == 0 {
		return
	}
	t.log.Info("입구 TLS 연결 실패 요약 (인터넷 스캐너 등, 앱까지 닿지 않음)", "count", total,
		"reasons", join(top(reasons, 6)), "ips", len(ips), "top", join(top(ips, 3)), "every", tlsSummaryEvery.String())
}

func (t *tlsLog) loop(stop chan struct{}) {
	tk := time.NewTicker(tlsSummaryEvery)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			t.flush()
			return
		case <-tk.C:
			t.flush()
		}
	}
}
