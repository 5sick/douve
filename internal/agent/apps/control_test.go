package apps

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

type recRun struct {
	calls []string
	out   string
	err   error
}

func (r *recRun) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return []byte(r.out), r.err
}

func TestRestartCommands(t *testing.T) {
	ctx := context.Background()
	compose := Project{Name: "notes", Dir: "/srv/notes", Files: []string{"/srv/notes/compose.yml"}}
	r := &recRun{}
	if _, err := Restart(ctx, r.run, compose); err != nil {
		t.Fatal(err)
	}
	if r.calls[0] != "docker compose -p notes --project-directory /srv/notes -f /srv/notes/compose.yml restart" {
		t.Fatal(r.calls)
	}
	r = &recRun{}
	if _, err := Restart(ctx, r.run, Project{Name: "blog", Kind: "quadlet", Unit: "blog.service"}); err != nil || r.calls[0] != "systemctl restart blog.service" {
		t.Fatal(r.calls, err)
	}
	// 계정 앱은 그 계정으로 (root가 아닌 시험에서는 자기 계정만 — 다른 계정은 거부)
	r = &recRun{}
	if _, err := Restart(ctx, r.run, Project{Name: "blog", Kind: "quadlet", Unit: "blog.service", Owner: "nobody-else-xyz"}); err == nil && os.Geteuid() != 0 {
		t.Fatal("남의 계정 앱을 root 아닌 Agent가 다시 시작함")
	}
	// 이상한 유닛·계정 이름은 명령을 부르지 않는다
	for _, p := range []Project{{Kind: "quadlet", Unit: "-x"}, {Kind: "quadlet", Unit: "a b"}, {Name: "x", Owner: "../root"}} {
		r = &recRun{}
		if _, err := Restart(ctx, r.run, p); err == nil || len(r.calls) != 0 {
			t.Fatalf("%+v: %v %v", p, err, r.calls)
		}
	}
	r = &recRun{out: "a\nb\nError: no such service", err: errors.New("exit status 1")}
	if _, err := Restart(ctx, r.run, compose); err == nil || !strings.Contains(err.Error(), "no such service") {
		t.Fatal(err)
	}
}

func TestLogsCommands(t *testing.T) {
	ctx := context.Background()
	r := &recRun{out: "line\n"}
	res, err := Logs(ctx, r.run, Project{Name: "notes", Dir: "/srv/notes", Files: []string{"/srv/notes/compose.yml"}, Engine: "podman"})
	if err != nil || res.Output != "line\n" || r.calls[0] != "podman compose -p notes --project-directory /srv/notes -f /srv/notes/compose.yml logs --no-color --timestamps --tail 200" {
		t.Fatal(r.calls, err)
	}
	r = &recRun{}
	if _, err := Logs(ctx, r.run, Project{Kind: "quadlet", Unit: "blog.service"}); err != nil || r.calls[0] != "journalctl --no-pager -o short-iso -n 200 -u blog.service" {
		t.Fatal(r.calls, err)
	}
	old := lookupUID
	defer func() { lookupUID = old }()
	lookupUID = func(owner string) (string, error) {
		if owner != "alice" {
			return "", errors.New("없음")
		}
		return "1001", nil
	}
	r = &recRun{}
	if _, err := Logs(ctx, r.run, Project{Kind: "quadlet", Unit: "blog.service", Owner: "alice"}); err != nil ||
		r.calls[0] != "journalctl --no-pager -o short-iso -n 200 _UID=1001 _SYSTEMD_USER_UNIT=blog.service + _UID=1001 USER_UNIT=blog.service" {
		t.Fatal(r.calls, err)
	}
	if _, err := Logs(ctx, r.run, Project{Kind: "quadlet", Unit: "blog.service", Owner: "bob"}); err == nil {
		t.Fatal("없는 계정")
	}
}

func TestTailLog(t *testing.T) {
	if r := tailLog("짧음"); r.Truncated || r.Output != "짧음" {
		t.Fatal(r)
	}
	long := "가" + strings.Repeat("나다", LogMax)
	r := tailLog(long)
	if !r.Truncated || len(r.Output) > LogMax || !utf8.ValidString(r.Output) || !strings.HasSuffix(long, r.Output) {
		t.Fatal(len(r.Output), r.Truncated)
	}
}
