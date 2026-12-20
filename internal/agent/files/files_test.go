package files

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu   sync.Mutex
	msgs []map[string]any
}

func (r *recorder) send(v any) error {
	r.mu.Lock()
	// Hub가 받는 것과 같게: JSON으로 바꿨다가 읽는다 (숫자는 float64)
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	return nil
}

func (r *recorder) last(sid string) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.msgs) - 1; i >= 0; i-- {
		if r.msgs[i]["sid"] == sid {
			return r.msgs[i]
		}
	}
	return nil
}

func (r *recorder) wait(t *testing.T, sid, typ string) map[string]any {
	t.Helper()
	for i := 0; i < 200; i++ {
		if m := r.last(sid); m != nil && (m["type"] == typ || m["type"] == "file_error") {
			return m
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: %s 안 옴", sid, typ)
	return nil
}

func setup(t *testing.T) (*Manager, *recorder, string) {
	if os.Geteuid() == 0 {
		t.Skip("root가 아닌 계정에서 시험 (root면 systemd-run 경로)")
	}
	me, _ := user.Current()
	r := &recorder{}
	m := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)), func() Sender { return r.send },
		func(n string) bool { return n == me.Username })
	return m, r, me.Username
}

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func upload(m *Manager, sid, me, path string, data []byte, sha string) {
	m.Put(sid, me, path, int64(len(data)), sha, 0)
	for i := 0; i < len(data); i += 16 << 10 { // 브라우저처럼 큰 조각 (줄 크기 안에서)
		j := min(i+16<<10, len(data))
		m.Chunk(sid, base64.StdEncoding.EncodeToString(data[i:j]))
	}
	m.End(sid)
}

func TestPutGet(t *testing.T) {
	m, r, me := setup(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a b:c.txt") // 공백·콜론
	data := []byte(strings.Repeat("douve 파일 ", 5000))
	upload(m, "sid-put-0001", me, path, data, shaHex(data))
	if got := r.wait(t, "sid-put-0001", "file_done"); got["type"] != "file_done" || got["sha256"] != shaHex(data) {
		t.Fatalf("올리기: %v", got)
	}
	if b, _ := os.ReadFile(path); string(b) != string(data) {
		t.Fatal("내용")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.douve-*")); len(left) != 0 {
		t.Fatalf("임시 파일 남음: %v", left)
	}
	// 내려받기
	m.Get("sid-get-0001", me, path, 0)
	var got []byte
	r.mu.Lock()
	for _, msg := range r.msgs {
		if msg["sid"] == "sid-get-0001" && msg["type"] == "file_data" {
			b, _ := base64.StdEncoding.DecodeString(msg["data"].(string))
			got = append(got, b...)
		}
	}
	r.mu.Unlock()
	done := r.last("sid-get-0001")
	if string(got) != string(data) || done["type"] != "file_done" || done["sha256"] != shaHex(data) {
		t.Fatalf("내려받기: %d %v", len(got), done)
	}
}

func TestPutRejectsMismatch(t *testing.T) {
	m, r, me := setup(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(path, []byte("원래 내용"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := []byte("바꿔치기한 내용")
	upload(m, "sid-bad-0001", me, path, data, shaHex([]byte("서명한 내용")))
	if got := r.wait(t, "sid-bad-0001", "file_done"); got["type"] != "file_error" {
		t.Fatalf("다른 내용이 통과: %v", got)
	}
	time.Sleep(100 * time.Millisecond)
	if b, _ := os.ReadFile(path); string(b) != "원래 내용" {
		t.Fatal("원래 파일이 바뀜")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.douve-*")); len(left) != 0 {
		t.Fatalf("임시 파일 남음: %v", left)
	}
	// 서명한 크기보다 많이 보내면 바로 중단
	m.Put("sid-big-0001", me, path, 3, shaHex([]byte("abc")), 0)
	m.Chunk("sid-big-0001", base64.StdEncoding.EncodeToString([]byte("abcdef")))
	if got := r.last("sid-big-0001"); got["type"] != "file_error" {
		t.Fatalf("크기 초과: %v", got)
	}
}

func TestRejects(t *testing.T) {
	m, r, me := setup(t)
	dir := t.TempDir()
	m.Get("sid-dir-0001", me, dir+"/sub", 0)
	if got := r.last("sid-dir-0001"); got["type"] != "file_error" {
		t.Fatalf("없는 파일: %v", got)
	}
	m.Get("sid-dir-0002", me, dir, 0)
	if got := r.last("sid-dir-0002"); got["type"] != "file_error" {
		t.Fatalf("디렉터리: %v", got)
	}
	m.Get("sid-root-001", "root", "/etc/shadow", 0)
	if got := r.last("sid-root-001"); got["type"] != "file_error" || !strings.Contains(got["error"].(string), "허용되지 않은") {
		t.Fatalf("다른 계정: %v", got)
	}
	m.Put("sid-big-0002", me, dir+"/f", MaxSize+1, shaHex(nil), 0)
	if got := r.last("sid-big-0002"); got["type"] != "file_error" {
		t.Fatal("100MB 초과")
	}
	for _, p := range []string{"", "a\nb", "dir/", ".", "..", "a/..", "~/x", strings.Repeat("a", 5000)} {
		if ValidPath(p) == nil {
			t.Errorf("잘못된 경로 허용: %q", p)
		}
	}
	for _, p := range []string{"a.txt", "/tmp/x y", "../up.txt", "a~b"} {
		if err := ValidPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
}

func TestActions(t *testing.T) {
	if got := PutAction("ubuntu", 3, "ab", "/tmp/a:b"); got != "file-put:ubuntu:3:ab:/tmp/a:b" {
		t.Fatal(got)
	}
	if got := GetAction("ubuntu", "x"); got != "file-get:ubuntu:x" {
		t.Fatal(got)
	}
}

// 디스크가 멈춰(쓰기가 끝나지 않아) 줄이 차도 Chunk는 기다리지 않고 그 전송만 멈춘다.
// Chunk는 Hub 메시지를 읽는 쪽에서 불리므로, 여기서 막히면 Agent 연결 전체(터미널·메트릭)가 끊긴다.
func TestChunkDoesNotBlockOnStuckWriter(t *testing.T) {
	m, r, me := setup(t)
	pr, pw := io.Pipe() // 아무도 읽지 않는 쓰기 = 멈춘 디스크
	defer pr.Close()
	sid := "sid-stuck-0001"
	tr := &transfer{sid: sid, user: me, path: filepath.Join(t.TempDir(), "x"), tmp: filepath.Join(t.TempDir(), "x.tmp"),
		size: 10 << 20, stdin: pw, hash: sha256.New(), lastSeen: time.Now(), done: make(chan struct{}),
		in: make(chan []byte, queueChunks), written: make(chan struct{})}
	close(tr.done)
	m.active[sid] = tr
	go m.write(tr)
	piece := base64.StdEncoding.EncodeToString(make([]byte, 64<<10))
	start := time.Now()
	for i := 0; i < queueChunks+5; i++ {
		m.Chunk(sid, piece)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Chunk가 %v 동안 막힘", d)
	}
	msg := r.wait(t, sid, "file_error")
	if msg["type"] != "file_error" || !strings.Contains(msg["error"].(string), "따라오지 못합니다") {
		t.Fatalf("%v", msg)
	}
	if m.get(sid) != nil {
		t.Fatal("멈춘 전송이 남음")
	}
	select {
	case <-tr.written:
	case <-time.After(3 * time.Second):
		t.Fatal("writer가 끝나지 않음 (쓰기 통로를 닫아야 풀린다)")
	}
	// 멈춘 뒤에 오는 조각은 무시한다 (닫힌 줄에 보내다 죽지 않는다)
	m.active[sid] = tr
	m.Chunk(sid, piece)
	m.End(sid)
}

// 흐름 제어: Hub가 확인(Window)하기 전에는 window를 넘게 보내지 않고, 확인하면 이어 보낸다. 취소면 조용히 멈춘다.
func TestGetWindow(t *testing.T) {
	m, r, me := setup(t)
	path := filepath.Join(t.TempDir(), "big.bin")
	data := make([]byte, 3*chunk+100)
	for i := range data {
		data[i] = byte(i * 7)
	}
	os.WriteFile(path, data, 0o600)
	sent := func(sid string) (n int) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, msg := range r.msgs {
			if msg["sid"] == sid && msg["type"] == "file_data" {
				b, _ := base64.StdEncoding.DecodeString(msg["data"].(string))
				n += len(b)
			}
		}
		return n
	}
	done := make(chan struct{})
	go func() { m.Get("sid-win-0001", me, path, chunk); close(done) }()
	time.Sleep(300 * time.Millisecond)
	if n := sent("sid-win-0001"); n != 2*chunk { // 확인 0 + window 192KB → 조각 둘까지
		t.Fatalf("확인 전에 보낸 양 %d", n)
	}
	m.Window("sid-win-0001", 2*chunk)
	time.Sleep(300 * time.Millisecond)
	m.Window("sid-win-0001", int64(len(data)))
	<-done
	if got := r.last("sid-win-0001"); got["type"] != "file_done" || got["sha256"] != shaHex(data) || sent("sid-win-0001") != len(data) {
		t.Fatalf("끝 %v %d", got, sent("sid-win-0001"))
	}
	// 취소: 기다리던 내려받기가 멈추고 아무것도 보내지 않는다 (Hub가 이미 끝냄)
	done2 := make(chan struct{})
	go func() { m.Get("sid-win-0002", me, path, chunk); close(done2) }()
	time.Sleep(300 * time.Millisecond)
	m.Cancel("sid-win-0002")
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("취소해도 멈추지 않음")
	}
	if got := r.last("sid-win-0002"); got["type"] != "file_data" {
		t.Fatalf("취소 뒤 메시지 %v", got)
	}
	m.mu.Lock()
	left := len(m.gets)
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("내려받기 정리 안 됨 %d", left)
	}
}

// Hub가 ack_every를 주면 그 간격으로 받았다고 알린다 (16KB~1MB로 자름). file_ready에 실제 간격을 알린다.
func TestPutAckEvery(t *testing.T) {
	m, r, me := setup(t)
	dir := t.TempDir()
	data := []byte(strings.Repeat("x", 300<<10))
	for _, c := range []struct {
		sid       string
		ask, want int64
	}{{"sid-ack-0001", 64 << 10, 64 << 10}, {"sid-ack-0002", 1, 16 << 10}, {"sid-ack-0003", 0, 1 << 20}, {"sid-ack-0004", 8 << 20, 1 << 20}} {
		m.Put(c.sid, me, filepath.Join(dir, c.sid), int64(len(data)), shaHex(data), c.ask)
		for i := 0; i < len(data); i += 16 << 10 {
			m.Chunk(c.sid, base64.StdEncoding.EncodeToString(data[i:min(i+16<<10, len(data))]))
		}
		m.End(c.sid)
		if got := r.wait(t, c.sid, "file_done"); got["type"] != "file_done" {
			t.Fatal(got)
		}
		var acks []int64
		r.mu.Lock()
		for _, msg := range r.msgs {
			if msg["sid"] != c.sid {
				continue
			}
			switch msg["type"] {
			case "file_ready":
				if msg["ack_every"] != float64(c.want) {
					t.Errorf("%s: ack_every %v, want %d", c.sid, msg["ack_every"], c.want)
				}
			case "file_ack":
				acks = append(acks, int64(msg["bytes"].(float64)))
			}
		}
		r.mu.Unlock()
		wantN := int(int64(len(data)) / c.want)
		if int64(len(data))%c.want != 0 {
			wantN++
		}
		if len(acks) != wantN || acks[len(acks)-1] != int64(len(data)) {
			t.Errorf("%s: acks %v (want %d개)", c.sid, acks, wantN)
		}
	}
}
