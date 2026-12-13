package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type guardEnv struct {
	bin, state string
	script     string
}

func newGuard(t *testing.T, pending, prev bool) *guardEnv {
	t.Helper()
	dir := t.TempDir()
	g := &guardEnv{bin: filepath.Join(dir, "douve-agent"), state: filepath.Join(dir, "state")}
	g.script = guardScript(g.bin, g.state)
	if err := os.Mkdir(g.state, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, g.bin, "new")
	if prev {
		write(t, g.bin+".prev", "old")
	}
	if pending {
		write(t, g.path("update-pending.json"), `{"sha256":"x"}`)
	}
	return g
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (g *guardEnv) path(name string) string { return filepath.Join(g.state, name) }

func (g *guardEnv) start(t *testing.T) {
	t.Helper()
	if out, err := exec.Command("/bin/sh", "-c", g.script).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func (g *guardEnv) binary(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(g.bin)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestGuardRollsBackAfterRepeatedStarts(t *testing.T) {
	g := newGuard(t, true, true)
	for i := 1; i <= 3; i++ {
		g.start(t)
		if g.binary(t) != "new" {
			t.Fatalf("%d번째 시작에 벌써 되돌림", i)
		}
	}
	g.start(t)
	if g.binary(t) != "old" {
		t.Fatal("되돌리지 않음")
	}
	if !exists(g.path("update-bad.json")) || exists(g.path("update-pending.json")) || exists(g.path("update-pending.json.starts")) {
		t.Fatal("기록 상태가 맞지 않음")
	}
	g.start(t) // 되돌린 뒤의 시작은 아무 일도 없다
	if g.binary(t) != "old" {
		t.Fatal("되돌린 판을 건드림")
	}
}

func TestGuardNoPendingDoesNothing(t *testing.T) {
	g := newGuard(t, false, true)
	for range 6 {
		g.start(t)
	}
	if g.binary(t) != "new" || exists(g.path("update-pending.json.starts")) {
		t.Fatal("확정된 판을 건드림")
	}
}

func TestGuardWithoutPrevKeepsBinary(t *testing.T) {
	g := newGuard(t, true, false)
	for range 6 {
		g.start(t)
	}
	if g.binary(t) != "new" || exists(g.path("update-bad.json")) {
		t.Fatal("이전 판이 없는데 기록을 바꿈")
	}
}

func TestUnitEscapesGuard(t *testing.T) {
	u := Unit("/usr/local/bin/douve-agent")
	var line string
	for _, l := range strings.Split(u, "\n") {
		if strings.HasPrefix(l, "ExecStartPre=") {
			line = l
		}
	}
	if !strings.HasPrefix(line, "ExecStartPre=-/bin/sh -c '") || !strings.HasSuffix(line, "'") {
		t.Fatal(line)
	}
	body := strings.TrimSuffix(strings.TrimPrefix(line, "ExecStartPre=-/bin/sh -c '"), "'")
	if strings.Contains(body, "'") {
		t.Error("스크립트에 작은따옴표")
	}
	if regexp.MustCompile(`(^|[^$])\$([^$]|$)`).MatchString(strings.ReplaceAll(body, "$$", "")) {
		t.Error("systemd가 펼칠 $가 남음: ", body)
	}
	if strings.Contains(body, "%") {
		t.Error("systemd 지정자로 읽힐 %가 있음")
	}
	if strings.ReplaceAll(body, "$$", "$") != guardScript("/usr/local/bin/douve-agent", StateDir) {
		t.Error("스크립트가 바뀜")
	}
	if !strings.Contains(u, "\nExecStart=/usr/local/bin/douve-agent run\n") || !strings.Contains(u, "StateDirectory=douve-agent\n") {
		t.Error(u)
	}
}
