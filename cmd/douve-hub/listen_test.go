package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var fastRetry = bindRetry{wait: time.Second, interval: time.Millisecond, logEvery: time.Millisecond}

func listenErr(errno syscall.Errno) error {
	return &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", errno)}
}

// 호출마다 errs를 차례로 돌려주고, 다 쓰면 마지막 값을 반복한다 (nil이면 실제 소켓).
type fakeListen struct {
	t     *testing.T
	mu    sync.Mutex
	errs  []error
	calls int
}

func (f *fakeListen) listen() (net.Listener, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := min(f.calls, len(f.errs)-1)
	f.calls++
	if err := f.errs[i]; err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { ln.Close() })
	return ln, nil
}

func (f *fakeListen) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func testLog() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

func TestListenFirstTry(t *testing.T) {
	f := &fakeListen{t: t, errs: []error{nil}}
	log, out := testLog()
	ln, err := listenWhenReady(context.Background(), "10.0.0.1:8700", fastRetry, f.listen, log)
	if err != nil || ln == nil || f.count() != 1 {
		t.Fatal(ln, err, f.count())
	}
	if out.Len() != 0 {
		t.Error("기다리지 않았는데 로그를 남김: ", out.String())
	}
}

func TestListenWaitsForAddress(t *testing.T) {
	missing := listenErr(syscall.EADDRNOTAVAIL)
	f := &fakeListen{t: t, errs: []error{missing, missing, missing, nil}}
	log, out := testLog()
	ln, err := listenWhenReady(context.Background(), "10.0.0.1:8700", fastRetry, f.listen, log)
	if err != nil || ln == nil || f.count() != 4 {
		t.Fatal(ln, err, f.count())
	}
	for _, want := range []string{"기다립니다", "10.0.0.1:8700", "준비되었습니다"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("로그에 %q 없음: %s", want, out.String())
		}
	}
}

func TestListenOtherErrorsStopAtOnce(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EADDRINUSE, syscall.EACCES} {
		f := &fakeListen{t: t, errs: []error{listenErr(errno)}}
		log, _ := testLog()
		_, err := listenWhenReady(context.Background(), "x", fastRetry, f.listen, log)
		if !errors.Is(err, errno) || f.count() != 1 {
			t.Errorf("%v: %v, 시도 %d번", errno, err, f.count())
		}
	}
}

// 기다리는 중에 다른 오류로 바뀌면 그때 바로 끝낸다.
func TestListenOtherErrorWhileWaiting(t *testing.T) {
	f := &fakeListen{t: t, errs: []error{listenErr(syscall.EADDRNOTAVAIL), listenErr(syscall.EADDRINUSE), nil}}
	log, _ := testLog()
	_, err := listenWhenReady(context.Background(), "x", fastRetry, f.listen, log)
	if !errors.Is(err, syscall.EADDRINUSE) || f.count() != 2 {
		t.Fatal(err, f.count())
	}
}

func TestListenGivesUp(t *testing.T) {
	f := &fakeListen{t: t, errs: []error{listenErr(syscall.EADDRNOTAVAIL)}}
	log, _ := testLog()
	r := bindRetry{wait: 30 * time.Millisecond, interval: time.Millisecond, logEvery: time.Hour}
	start := time.Now()
	ln, err := listenWhenReady(context.Background(), "10.0.0.1:8700", r, f.listen, log)
	if ln != nil || !errors.Is(err, syscall.EADDRNOTAVAIL) || !strings.Contains(err.Error(), "10.0.0.1:8700") {
		t.Fatal(ln, err)
	}
	if d := time.Since(start); d < r.wait || d > 5*time.Second {
		t.Errorf("대기 시간 %s", d)
	}
	if f.count() < 2 {
		t.Errorf("다시 시도하지 않음: %d", f.count())
	}
}

func TestListenCancelStopsWaiting(t *testing.T) {
	f := &fakeListen{t: t, errs: []error{listenErr(syscall.EADDRNOTAVAIL)}}
	log, _ := testLog()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := bindRetry{wait: time.Hour, interval: time.Hour, logEvery: time.Hour}
	type result struct {
		ln  net.Listener
		err error
	}
	done := make(chan result, 1)
	go func() {
		ln, err := listenWhenReady(ctx, "x", r, f.listen, log)
		done <- result{ln, err}
	}()
	for f.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case got := <-done:
		if got.ln != nil || !errors.Is(got.err, context.Canceled) {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("종료 신호를 받고도 계속 기다림")
	}
}

func TestDefaultBindRetryRange(t *testing.T) {
	if w := defaultBindRetry.wait; w < 30*time.Second || w > 60*time.Second {
		t.Errorf("총 대기 %s", w)
	}
	if defaultBindRetry.interval <= 0 || defaultBindRetry.interval > defaultBindRetry.logEvery {
		t.Errorf("%+v", defaultBindRetry)
	}
}

// 실제 net.Listen 오류가 errno로 구분되는지 확인한다.
func TestListenRealErrors(t *testing.T) {
	used, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer used.Close()
	calls := 0
	log, _ := testLog()
	_, err = listenWhenReady(context.Background(), used.Addr().String(), fastRetry, func() (net.Listener, error) {
		calls++
		return net.Listen("tcp", used.Addr().String())
	}, log)
	if !errors.Is(err, syscall.EADDRINUSE) || calls != 1 {
		t.Errorf("사용 중인 포트: %v, 시도 %d번", err, calls)
	}

	// 192.0.2.1은 문서용 주소라 이 서버에 없다 (ip_nonlocal_bind가 켜진 환경이면 건너뛴다)
	const absent = "192.0.2.1:18700"
	ln, err := net.Listen("tcp", absent)
	if err == nil {
		ln.Close()
		t.Skip("이 환경은 없는 주소에도 바인딩된다")
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Errorf("없는 주소: %v", err)
	}
}
