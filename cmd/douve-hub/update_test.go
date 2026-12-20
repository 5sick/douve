package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/sign"
)

// 갱신 시험: 가짜 Hub(셸 스크립트)와 시험 키로 서명한 가짜 릴리스 폴더.
// 가짜 Hub는 --version·backup·restore·install-service를 흉내 내고 부른 내용을 calls에 적는다.

type updEnv struct {
	dir, calls, hub, agentDir, unit, cfg, db, rel string
	sk                                            sign.SecretKey
	pk                                            sign.PublicKey
	sys                                           []string
	running                                       string // health가 돌려줄 판 ("" = 응답 없음)
	failRestart                                   bool
}

func fakeHub(calls, ver string) string {
	return `#!/bin/sh
echo "` + ver + ` $*" >> ` + calls + `
case "$1" in
--version) echo "douve-hub ` + ver + `" ;;
backup) while [ $# -gt 0 ]; do [ "$1" = --output ] && { shift; echo "db-backup ` + ver + `" > "$1"; }; shift; done ;;
restore) : ;;
install-service) while [ $# -gt 0 ]; do [ "$1" = --output ] && { shift; echo "unit ` + ver + `" > "$1"; }; shift; done ;;
*) exit 3 ;;
esac
`
}

func newUpdEnv(t *testing.T, cur string) *updEnv {
	t.Setenv("DOUVE_LANG", "ko")
	d := t.TempDir()
	e := &updEnv{dir: d, calls: filepath.Join(d, "calls"), hub: filepath.Join(d, "bin", "douve-hub"),
		agentDir: filepath.Join(d, "share", "agent"), unit: filepath.Join(d, "douve-hub.service"),
		cfg: filepath.Join(d, "hub.json"), db: filepath.Join(d, "state", "hub.db"), rel: filepath.Join(d, "rel")}
	for _, p := range []string{filepath.Dir(e.hub), e.agentDir, filepath.Dir(e.db), e.rel} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, e.hub, fakeHub(e.calls, cur), 0o755)
	for _, f := range agentFiles {
		write(t, filepath.Join(e.agentDir, f), "old "+f, 0o644)
	}
	write(t, e.unit, "unit "+cur+"\n", 0o644)
	write(t, e.db, "db", 0o600)
	write(t, e.cfg, `{"public_url":"https://douve.example.com","cookie_domain":"example.com","database_path":"`+e.db+`"}`, 0o600)
	var err error
	if e.sk, e.pk, err = sign.Generate(); err != nil {
		t.Fatal(err)
	}
	e.running = cur
	return e
}

func write(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// release는 ver 판 릴리스 폴더를 만들어 key로 서명한다. hubVer가 다르면 Hub가 다른 판을 말한다.
func (e *updEnv) release(t *testing.T, ver, hubVer string, key sign.SecretKey) {
	files := map[string]string{
		"douve-hub-linux-" + runtime.GOARCH: fakeHub(e.calls, hubVer),
		"douve-agent-linux-amd64":           "agent amd64 " + ver,
		"douve-agent-linux-arm64":           "agent arm64 " + ver,
		"douve-linux-amd64":                 "cli " + ver,
	}
	var sums strings.Builder
	for n, body := range files {
		write(t, filepath.Join(e.rel, n), body, 0o644)
		h := sha256.Sum256([]byte(body))
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + n + "\n")
	}
	write(t, filepath.Join(e.rel, "VERSION"), ver+"\n", 0o644)
	write(t, filepath.Join(e.rel, "SHA256SUMS"), sums.String(), 0o644)
	sig, err := sign.Sign(key, []byte(sums.String()), sign.TrustedComment(ver, "SHA256SUMS", time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(e.rel, "SHA256SUMS.minisig"), sig, 0o644)
}

func (e *updEnv) updater(t *testing.T) *updater {
	keyFile := filepath.Join(e.dir, "trusted.pub")
	write(t, keyFile, "untrusted comment: test\n"+e.pk.String()+"\n", 0o600)
	var out strings.Builder
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(out.String())
		}
	})
	return &updater{
		out: &out, in: bufio.NewReader(strings.NewReader("")), cfgPath: e.cfg, hubPath: e.hub, agentDir: e.agentDir,
		unitPath: e.unit, arch: runtime.GOARCH, from: e.rel, trustedKey: keyFile, yes: true, wait: 50 * time.Millisecond,
		systemctl: func(a ...string) error {
			e.sys = append(e.sys, strings.Join(a, " "))
			if a[0] == "restart" {
				if e.failRestart {
					return errors.New("시작 실패")
				}
				v, _ := hubVersion(e.hub)
				e.running = v
			}
			return nil
		},
		health: func(ctx context.Context, cfg *config.Config) (string, error) {
			if e.running == "" {
				return "", errors.New("연결 거부")
			}
			return e.running, nil
		},
	}
}

func (e *updEnv) backups(t *testing.T) []string {
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(e.db), "backups", "pre-update-*.backup"))
	return m
}

func TestUpdateInstallsSignedRelease(t *testing.T) {
	e := newUpdEnv(t, "v0.4.0")
	e.release(t, "v0.4.1", "v0.4.1", e.sk)
	os.MkdirAll(filepath.Join(e.agentDir, "cli"), 0o755) // 명령줄 도구를 내려 주는 Hub면 그것도 갱신
	if err := e.updater(t).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v, _ := hubVersion(e.hub); v != "v0.4.1" {
		t.Fatal("Hub", v)
	}
	if v, _ := hubVersion(e.hub + ".prev"); v != "v0.4.0" {
		t.Fatal(".prev", v)
	}
	if got := read(t, filepath.Join(e.agentDir, "douve-agent-linux-arm64")); got != "agent arm64 v0.4.1" {
		t.Fatal(got)
	}
	if got := read(t, filepath.Join(e.agentDir, "VERSION")); got != "v0.4.1\n" {
		t.Fatal(got)
	}
	if got := read(t, filepath.Join(e.agentDir+".prev", "VERSION")); got != "old VERSION" {
		t.Fatal(".prev agent", got)
	}
	if got := read(t, filepath.Join(e.agentDir, "cli", "douve-linux-amd64")); got != "cli v0.4.1" {
		t.Fatal(got)
	}
	if got := read(t, e.unit); got != "unit v0.4.1\n" {
		t.Fatal("유닛", got)
	}
	if b := e.backups(t); len(b) != 1 || !strings.Contains(b[0], "pre-update-v0.4.0-") || read(t, b[0]) != "db-backup v0.4.0\n" {
		t.Fatal("백업", b)
	}
	if strings.Join(e.sys, ",") != "daemon-reload,restart douve-hub" {
		t.Fatal(e.sys)
	}
	if strings.Contains(read(t, e.calls), "restore") {
		t.Fatal("성공했는데 복원함")
	}
	if _, err := os.Stat(e.hub + ".new"); err == nil {
		t.Fatal(".new 남음")
	}
}

// 서명·체크섬·판이 맞지 않으면 아무것도 바꾸지 않는다
func TestUpdateRefusesBadRelease(t *testing.T) {
	other, _, _ := sign.Generate()
	cases := map[string]func(e *updEnv){
		"다른 키로 서명": func(e *updEnv) { e.release(t, "v0.4.1", "v0.4.1", other) },
		"체크섬 불일치": func(e *updEnv) {
			e.release(t, "v0.4.1", "v0.4.1", e.sk)
			write(t, filepath.Join(e.rel, "douve-agent-linux-amd64"), "바꿔치기", 0o644)
		},
		"VERSION이 서명과 다름": func(e *updEnv) {
			e.release(t, "v0.4.1", "v0.4.1", e.sk)
			write(t, filepath.Join(e.rel, "VERSION"), "v9.9.9\n", 0o644)
		},
		"Hub가 말하는 판이 서명과 다름": func(e *updEnv) { e.release(t, "v0.4.1", "v0.5.0", e.sk) },
		"낮은 판": func(e *updEnv) { e.release(t, "v0.3.9", "v0.3.9", e.sk) },
		"서명 없음": func(e *updEnv) {
			e.release(t, "v0.4.1", "v0.4.1", e.sk)
			os.Remove(filepath.Join(e.rel, "SHA256SUMS.minisig"))
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			e := newUpdEnv(t, "v0.4.0")
			mk(e)
			err := e.updater(t).run(context.Background())
			if err == nil {
				t.Fatal("받아들임")
			}
			t.Log(err)
			if v, _ := hubVersion(e.hub); v != "v0.4.0" {
				t.Fatal("Hub가 바뀜", v)
			}
			if read(t, filepath.Join(e.agentDir, "VERSION")) != "old VERSION" || read(t, e.unit) != "unit v0.4.0\n" {
				t.Fatal("Agent 파일·유닛이 바뀜")
			}
			if len(e.sys) != 0 || len(e.backups(t)) != 0 {
				t.Fatal(e.sys, e.backups(t))
			}
			for _, p := range []string{e.hub + ".new", e.hub + ".prev", e.agentDir + ".prev"} {
				if _, err := os.Stat(p); err == nil {
					t.Fatal("남음:", p)
				}
			}
		})
	}
}

func TestUpdateSameVersionAndCheck(t *testing.T) {
	e := newUpdEnv(t, "v0.4.1")
	e.release(t, "v0.4.1", "v0.4.1", e.sk)
	if err := e.updater(t).run(context.Background()); err != nil || len(e.sys) != 0 || len(e.backups(t)) != 0 {
		t.Fatal("같은 판인데 바꿈", err, e.sys)
	}
	e2 := newUpdEnv(t, "v0.4.0")
	e2.release(t, "v0.4.1", "v0.4.1", e2.sk)
	u := e2.updater(t)
	u.check = true
	if err := u.run(context.Background()); err != nil || len(e2.sys) != 0 || len(e2.backups(t)) != 0 {
		t.Fatal("--check가 바꿈", err)
	}
	if out := u.out.(*strings.Builder).String(); !strings.Contains(out, "새 판이 있습니다") {
		t.Fatal(out)
	}
	// 묻는 말에 아니라고 하면 그대로
	u = e2.updater(t)
	u.yes, u.in = false, bufio.NewReader(strings.NewReader("n\n"))
	if err := u.run(context.Background()); err == nil || len(e2.sys) != 0 {
		t.Fatal("취소 안 됨", err)
	}
	// 같은 판이어도 --force면 다시 설치 (.prev는 건드리지 않는다)
	u = e.updater(t)
	u.force = true
	if err := u.run(context.Background()); err != nil || len(e.backups(t)) != 1 {
		t.Fatal("--force", err)
	}
	if _, err := os.Stat(e.hub + ".prev"); err == nil {
		t.Fatal("같은 판인데 .prev를 만듦")
	}
}

// 새 Hub가 뜨지 않거나 새 판으로 응답하지 않으면 이전 Hub·Agent 파일·유닛·DB로 되돌린다
func TestUpdateRollsBack(t *testing.T) {
	for name, mk := range map[string]func(e *updEnv){
		"다시 시작 실패":  func(e *updEnv) { e.failRestart = true },
		"응답 없음":     func(e *updEnv) {},
		"옛 판으로 응답함": func(e *updEnv) {},
	} {
		t.Run(name, func(t *testing.T) {
			e := newUpdEnv(t, "v0.4.0")
			e.release(t, "v0.4.1", "v0.4.1", e.sk)
			mk(e)
			u := e.updater(t)
			restarts := 0
			sys := u.systemctl
			u.systemctl = func(a ...string) error {
				if a[0] == "restart" {
					restarts++
					if restarts == 2 { // 되돌린 옛 Hub는 뜬다
						e.failRestart = false
					}
				}
				err := sys(a...)
				if a[0] == "restart" && restarts == 1 {
					switch name {
					case "응답 없음":
						e.running = ""
					case "옛 판으로 응답함":
						e.running = "v0.4.0"
					}
				}
				return err
			}
			err := u.run(context.Background())
			if err == nil || !strings.Contains(err.Error(), "이전 판(v0.4.0)으로 되돌렸습니다") {
				t.Fatal(err)
			}
			if v, _ := hubVersion(e.hub); v != "v0.4.0" {
				t.Fatal("Hub", v)
			}
			if read(t, filepath.Join(e.agentDir, "VERSION")) != "old VERSION" || read(t, e.unit) != "unit v0.4.0\n" {
				t.Fatal("Agent 파일·유닛")
			}
			b := e.backups(t)
			if len(b) != 1 {
				t.Fatal(b)
			}
			// DB 복원은 되돌린 (옛) Hub로, 설정은 그대로
			if calls := read(t, e.calls); !strings.Contains(calls, "v0.4.0 restore "+b[0]+" --config "+e.cfg+" --keep-config --force") {
				t.Fatal(calls)
			}
			if got := strings.Join(e.sys, ","); got != "daemon-reload,restart douve-hub,stop douve-hub,daemon-reload,restart douve-hub" {
				t.Fatal(got)
			}
			if e.running != "v0.4.0" {
				t.Fatal("옛 판이 다시 뜨지 않음")
			}
		})
	}
}

func TestUpdateUnknownCurrentVersion(t *testing.T) {
	e := newUpdEnv(t, "v0.4.0-12-gabcdef0-dirty") // 직접 빌드한 판: 비교되면 비교
	e.release(t, "v0.4.1", "v0.4.1", e.sk)
	if err := e.updater(t).run(context.Background()); err != nil {
		t.Fatal(err)
	}
	e = newUpdEnv(t, "dev") // 비교할 수 없으면 알리고 바꾼다
	e.release(t, "v0.4.1", "v0.4.1", e.sk)
	u := e.updater(t)
	if err := u.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out := u.out.(*strings.Builder).String(); !strings.Contains(out, "비교할 수 없습니다") {
		t.Fatal(out)
	}
}
