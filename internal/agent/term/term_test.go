package term

import (
	"encoding/base64"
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
	defer r.mu.Unlock()
	// Hub가 받는 것과 같게: JSON으로 바꿨다가 읽는다 (숫자는 float64)
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	r.msgs = append(r.msgs, m)
	return nil
}

func (r *recorder) wait(t *testing.T, pred func([]map[string]any) bool) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		cp := append([]map[string]any{}, r.msgs...)
		r.mu.Unlock()
		if pred(cp) {
			return cp
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("시간 초과: %v", r.msgs)
	return nil
}

func output(msgs []map[string]any) string {
	var b strings.Builder
	for _, m := range msgs {
		if m["type"] == "term_out" {
			d, _ := base64.StdEncoding.DecodeString(m["data"].(string))
			b.Write(d)
		}
	}
	return b.String()
}

func newMgr() (*Manager, *recorder) {
	m := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := &recorder{}
	m.SetSender(r.send)
	return m, r
}

func TestShellRoundTripAsSelf(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root에서는 systemd-run 경로라 단위 테스트에서 제외")
	}
	m, r := newMgr()
	me, _ := user.Current()
	m.Open("sess-0001", me.Username, false, 100, 30)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	m.Input("sess-0001", base64.StdEncoding.EncodeToString([]byte("echo douve-$((40+2)); stty size\n")))
	r.wait(t, func(ms []map[string]any) bool {
		o := output(ms)
		return strings.Contains(o, "douve-42") && strings.Contains(o, "30 100")
	})
	m.Resize("sess-0001", 120, 40)
	m.Input("sess-0001", base64.StdEncoding.EncodeToString([]byte("stty size; exit 3\n")))
	ms := r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
	if !strings.Contains(output(ms), "40 120") {
		t.Errorf("크기 조절 안 됨: %q", output(ms))
	}
	if code := ms[len(ms)-1]["code"]; code != float64(3) {
		t.Errorf("종료 코드 %v", code)
	}
	if m.Count() != 0 {
		t.Error("세션이 남음")
	}
}

func TestCloseKillsShell(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip()
	}
	m, r := newMgr()
	me, _ := user.Current()
	m.Open("sess-0002", me.Username, false, 80, 24)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 })
	m.Close("sess-0002")
	r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
}

func TestRejectsOtherUsersAndLimits(t *testing.T) {
	m, r := newMgr()
	m.Open("sess-0003", "root", false, 80, 24)
	ms := r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 })
	if ms[0]["type"] != "term_exit" || !strings.Contains(ms[0]["error"].(string), "허용되지 않은") {
		t.Fatalf("다른 계정 허용됨: %v", ms[0])
	}
	m.Open("bad id!", "x", false, 80, 24)
	ms = r.wait(t, func(ms []map[string]any) bool { return len(ms) > 1 })
	if !strings.Contains(ms[1]["error"].(string), "세션 ID") {
		t.Fatalf("%v", ms[1])
	}
}

func TestMaxSessions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip()
	}
	m, r := newMgr()
	me, _ := user.Current()
	for i := 0; i < MaxSessions+1; i++ {
		m.Open("sess-max-"+string(rune('a'+i)), me.Username, false, 80, 24)
	}
	ms := r.wait(t, func(ms []map[string]any) bool { return len(ms) >= MaxSessions+1 })
	rejected := 0
	for _, x := range ms {
		if x["type"] == "term_exit" && strings.Contains(x["error"].(string), "동시") {
			rejected++
		}
	}
	if rejected != 1 {
		t.Fatalf("제한 초과 거부 %d개: %v", rejected, ms)
	}
	m.CloseAll()
	r.wait(t, func([]map[string]any) bool { return m.Count() == 0 })
}

func TestAllowedUsersRootMode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "passwd"), []byte(`root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1000::/home/ubuntu:/bin/bash
monitor:x:1001:1001::/home/monitor:/bin/bash
svc:x:998:998::/:/usr/sbin/nologin
rocky:x:1002:10::/home/rocky:/bin/bash
locked:x:1003:1003::/home/locked:/usr/sbin/nologin
`), 0o644)
	os.WriteFile(filepath.Join(dir, "group"), []byte(`wheel:x:10:
sudo:x:27:ubuntu,locked
monitor:x:1001:
`), 0o644)
	m := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.passwd, m.group, m.euid = filepath.Join(dir, "passwd"), filepath.Join(dir, "group"), 0
	m.sudoers = nil
	got := strings.Join(m.AllowedUsers(), ",")
	// ubuntu(sudo 구성원), rocky(주 그룹 wheel). monitor(관리 그룹 아님)·locked(nologin)·root 제외
	if got != "ubuntu,rocky" {
		t.Fatalf("%s", got)
	}
	// 일반 사용자에게는 sudo 없는 로그인 계정만: monitor. sudo 계정·시스템 계정·nologin·없는 계정은 안 된다
	for name, want := range map[string]bool{"monitor": true, "ubuntu": false, "rocky": false, "root": false, "svc": false, "locked": false, "nobody": false} {
		if m.MemberAllowed(name) != want {
			t.Errorf("MemberAllowed(%s) = %v", name, !want)
		}
	}
}

// Rocky 클라우드 이미지: wheel이 아니라 sudoers.d(cloud-init)로 권한. 특정 명령만 허용된 계정은 제외.
func TestAllowedUsersFromSudoers(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "passwd"), []byte(`rocky:x:1000:1000::/home/rocky:/bin/bash
monitor:x:1001:1001::/home/monitor:/bin/bash
ops:x:1002:1002::/home/ops:/bin/bash
`), 0o644)
	os.WriteFile(filepath.Join(dir, "group"), []byte("wheel:x:10:\nadm:x:4:rocky\ndevops:x:2000:ops\n"), 0o644)
	sd := filepath.Join(dir, "sudoers.d")
	os.Mkdir(sd, 0o755)
	os.WriteFile(filepath.Join(sd, "90-cloud-init-users"), []byte("# User rules for rocky\nrocky ALL=(ALL) NOPASSWD:ALL\n"), 0o440)
	os.WriteFile(filepath.Join(sd, "health-check"), []byte("monitor ALL=(root) NOPASSWD: /usr/local/bin/health-check\n"), 0o440)
	os.WriteFile(filepath.Join(sd, "devops"), []byte("%devops ALL=(ALL:ALL) ALL\n"), 0o440)
	os.WriteFile(filepath.Join(sd, "ignored.bak"), []byte("monitor ALL=(ALL) ALL\n"), 0o440) // '.' 포함 → sudo도 무시
	m := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.passwd, m.group, m.sudoers, m.euid = filepath.Join(dir, "passwd"), filepath.Join(dir, "group"), []string{sd}, 0
	if got := strings.Join(m.AllowedUsers(), ","); got != "rocky,ops" {
		t.Fatalf("%s", got)
	}
}

// root 경로(systemd-run) 시험. 운영 노드에서 직접: sudo DOUVE_ROOT_TEST_USER=<계정> ./term.test -test.run Root
func TestRootSystemdRun(t *testing.T) {
	name := os.Getenv("DOUVE_ROOT_TEST_USER")
	if os.Geteuid() != 0 || name == "" {
		t.Skip("root + DOUVE_ROOT_TEST_USER 필요")
	}
	m, r := newMgr()
	m.Open("root-test-01", name, false, 90, 33)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	r.wait(t, func(ms []map[string]any) bool { return strings.Contains(output(ms), "$") }) // 프롬프트
	m.Input("root-test-01", base64.StdEncoding.EncodeToString([]byte("id -un; sudo -n true && echo SUDO-$((1+1)); stty size; exit 4\n")))
	ms := r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
	out := output(ms)
	for _, want := range []string{name, "SUDO-2", "33 90"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q 없음: %q", want, out)
		}
	}
	if code := ms[len(ms)-1]["code"]; code != float64(4) {
		t.Errorf("종료 코드 %v (출력 %q)", code, out)
	}
}

// 일반 사용자(서버 계정) root 경로: sudo 없는 계정은 열리고 sudo가 안 되며, sudo 계정은 일반 사용자로 열 수 없다.
// 운영 노드에서: sudo DOUVE_ROOT_TEST_MEMBER=<sudo 없는 계정> DOUVE_ROOT_TEST_USER=<sudo 계정> ./term.test -test.run RootMember
func TestRootMember(t *testing.T) {
	member, admin := os.Getenv("DOUVE_ROOT_TEST_MEMBER"), os.Getenv("DOUVE_ROOT_TEST_USER")
	if os.Geteuid() != 0 || member == "" || admin == "" {
		t.Skip("root + DOUVE_ROOT_TEST_MEMBER·DOUVE_ROOT_TEST_USER 필요")
	}
	m, r := newMgr()
	if !m.MemberAllowed(member) || m.MemberAllowed(admin) || m.MemberAllowed("root") {
		t.Fatalf("계정 판정: %s=%v %s=%v", member, m.MemberAllowed(member), admin, m.MemberAllowed(admin))
	}
	m.Open("member-test-1", member, true, 80, 24)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	r.wait(t, func(ms []map[string]any) bool { return strings.Contains(output(ms), "$") })
	m.Input("member-test-1", base64.StdEncoding.EncodeToString([]byte("id -un; sudo -n true 2>/dev/null && echo SUDO-$((40+2)) || echo NOSUDO-$((2+2)); touch ~/.douve-member-test && echo HOME-$((1+2)); exit 3\n")))
	ms := r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
	out := output(ms)
	// 입력한 명령 줄도 화면에 되울리므로, 실행해야만 나오는 계산 결과로 확인한다
	for _, want := range []string{member, "NOSUDO-4", "HOME-3"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q 없음: %q", want, out)
		}
	}
	if strings.Contains(out, "SUDO-42") {
		t.Error("일반 사용자 계정에서 sudo가 됨")
	}
	// sudo 계정은 일반 사용자 키로 열 수 없다
	m.Open("member-test-2", admin, true, 80, 24)
	ms = r.wait(t, func(ms []map[string]any) bool {
		for _, x := range ms {
			if x["sid"] == "member-test-2" && x["type"] == "term_exit" {
				return true
			}
		}
		return false
	})
	for _, x := range ms {
		if x["sid"] == "member-test-2" && x["type"] == "term_opened" {
			t.Error("sudo 계정이 일반 사용자로 열림")
		}
	}
	t.Logf("%s: 열림·sudo 안 됨·홈 쓰기 됨, %s(sudo 계정)은 일반 사용자로 거부", member, admin)
}

// 지금 셸이 있는 폴더 (cd를 따라간다), 없는 세션은 ""
func TestCwd(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root에서는 systemd-run 경로라 단위 테스트에서 제외")
	}
	m, r := newMgr()
	me, _ := user.Current()
	m.Open("sess-cwd1", me.Username, false, 80, 24)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	dir := t.TempDir()
	m.Input("sess-cwd1", base64.StdEncoding.EncodeToString([]byte("cd "+dir+" && echo moved-$((1+1))\n")))
	r.wait(t, func(ms []map[string]any) bool { return strings.Contains(output(ms), "moved-2") })
	if got := m.Cwd("sess-cwd1"); got != dir {
		t.Fatalf("%q != %q", got, dir)
	}
	if m.Cwd("nosuch-sid") != "" {
		t.Fatal("없는 세션")
	}
	m.Close("sess-cwd1")
	r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
}

// 프로그램이 입력을 읽지 않아 PTY 입력 버퍼가 차도 Input은 막히지 않는다 (막히면 Agent가 Hub의 ping에 답하지 못해
// 접속이 끊기고 그 서버의 모든 터미널이 닫힌다 — 2026-11-14 node2).
func TestInputDoesNotBlockWhenProgramDoesNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root에서는 systemd-run 경로라 단위 테스트에서 제외")
	}
	m, r := newMgr()
	me, _ := user.Current()
	m.Open("sess-0001", me.Username, false, 100, 30)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	m.Input("sess-0001", base64.StdEncoding.EncodeToString([]byte("stty raw -echo; echo quiet-now; sleep 30\n")))
	r.wait(t, func(ms []map[string]any) bool { return strings.Contains(output(ms), "quiet-now") })
	chunk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32*1024)))
	done := make(chan struct{})
	go func() {
		for i := 0; i < inputQueue*3; i++ { // PTY 버퍼와 대기열을 모두 넘긴다
			m.Input("sess-0001", chunk)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("입력을 읽지 않는 프로그램 때문에 Input이 막힘")
	}
	m.Close("sess-0001")
	r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
	if m.Count() != 0 {
		t.Error("세션이 남음")
	}
}

// Pause 동안은 출력을 보내지 않고, Resume(또는 pauseMax)이면 다시 보낸다. 입력·Close는 멈춘 동안에도 된다.
func TestPauseResume(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root에서는 systemd-run 경로라 단위 테스트에서 제외")
	}
	m, r := newMgr()
	me, _ := user.Current()
	m.Open("sess-0003", me.Username, false, 100, 30)
	r.wait(t, func(ms []map[string]any) bool { return len(ms) > 0 && ms[0]["type"] == "term_opened" })
	m.Input("sess-0003", base64.StdEncoding.EncodeToString([]byte("while :; do echo tick; sleep 0.02; done\n")))
	ticks := func() int { r.mu.Lock(); defer r.mu.Unlock(); return strings.Count(output(r.msgs), "tick\r\n") }
	r.wait(t, func([]map[string]any) bool { return ticks() > 3 })
	m.Pause("sess-0003")
	time.Sleep(100 * time.Millisecond) // 이미 읽은 것은 나간다
	before := ticks()
	time.Sleep(400 * time.Millisecond)
	if n := ticks(); n > before+1 {
		t.Fatalf("멈춘 동안 출력이 나감 %d → %d", before, n)
	}
	m.Resume("sess-0003")
	r.wait(t, func([]map[string]any) bool { return ticks() > before+5 })

	old := pauseMax
	pauseMax = 300 * time.Millisecond
	defer func() { pauseMax = old }()
	m.Pause("sess-0003")
	time.Sleep(100 * time.Millisecond)
	before = ticks()
	r.wait(t, func([]map[string]any) bool { return ticks() > before+5 }) // Hub가 재개를 잊어도 다시 읽는다

	m.Pause("sess-0003")
	m.Input("sess-0003", base64.StdEncoding.EncodeToString([]byte{3})) // Ctrl+C는 멈춘 동안에도 들어간다
	m.Close("sess-0003")
	r.wait(t, func(ms []map[string]any) bool { return ms[len(ms)-1]["type"] == "term_exit" })
}
