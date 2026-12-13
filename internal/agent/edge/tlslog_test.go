package edge

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestTLSLogSummarizes(t *testing.T) {
	var buf bytes.Buffer
	tl := newTLSLog(slog.New(slog.NewTextHandler(&buf, nil)))
	l := tl.stdLogger()
	for i := 0; i < 5; i++ {
		l.Printf("http: TLS handshake error from 212.102.40.218:%d: 등록되지 않은 도메인: 152.69.199.159", 5000+i)
	}
	l.Print("http: TLS handshake error from 212.102.40.218:1: tls: client offered only unsupported versions: [302 301]")
	l.Print("http: TLS handshake error from [2001:db8::1]:443: tls: client requested unsupported application protocols ([\"spdy/1\"])")
	l.Print("http: TLS handshake error from 45.148.10.59:9: EOF")
	if buf.Len() != 0 {
		t.Fatalf("TLS 실패를 바로 남김: %s", buf.String())
	}
	l.Print("http: panic serving 1.2.3.4:5: boom") // 다른 오류는 바로
	if !strings.Contains(buf.String(), "panic serving") {
		t.Fatal("다른 오류가 남지 않음")
	}
	buf.Reset()
	tl.flush()
	out := buf.String()
	for _, want := range []string{"count=8", "등록 안 된 도메인·IP로 접속 5", "옛 TLS 버전 1", "지원하지 않는 프로토콜 1", "중간에 끊김 1",
		"ips=3", "212.102.40.218 6"} {
		if !strings.Contains(out, want) {
			t.Errorf("요약에 %q 없음: %s", want, out)
		}
	}
	buf.Reset()
	tl.flush()
	if buf.Len() != 0 {
		t.Fatal("센 것이 없으면 남기지 않는다")
	}
}

func TestTLSLogVerbose(t *testing.T) {
	t.Setenv("DOUVE_EDGE_TLS_LOG", "all")
	var buf bytes.Buffer
	tl := newTLSLog(slog.New(slog.NewTextHandler(&buf, nil)))
	tl.stdLogger().Print("http: TLS handshake error from 1.2.3.4:5: EOF")
	if !strings.Contains(buf.String(), "TLS handshake error") {
		t.Fatal("자세히 보기")
	}
}

func TestTLSLogIPLimit(t *testing.T) {
	tl := newTLSLog(slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	l := tl.stdLogger()
	for i := 0; i < tlsMaxIPs+50; i++ {
		l.Printf("http: TLS handshake error from 10.%d.%d.1:1: EOF", i/256, i%256)
	}
	if len(tl.ips) != tlsMaxIPs || tl.total != tlsMaxIPs+50 {
		t.Fatal(len(tl.ips), tl.total)
	}
}
