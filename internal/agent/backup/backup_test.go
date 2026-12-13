package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/5sick/douve/internal/vault"
)

var salpimLabels = map[string]string{"com.docker.compose.project": "salpim", "com.docker.compose.service": "app",
	"douve.backup.every": "30m", "douve.backup.exec": "/salpim backup /data/.douve/backup.db", "douve.backup.paths": "/data/.douve/backup.db"}

func testContainers() []Container {
	return []Container{
		{Name: "salpim-app-1", State: "running", Labels: salpimLabels,
			Mounts: []Mount{{Type: "volume", Name: "salpim_data", Source: "/v/salpim", Destination: "/data"}, {Type: "tmpfs", Destination: "/tmp"}}},
		{Name: "nc-db-1", State: "running", Labels: map[string]string{"com.docker.compose.project": "nextcloud", "com.docker.compose.service": "db"},
			Mounts: []Mount{{Type: "volume", Source: "/v/db", Destination: "/var/lib/mysql"}}},
		{Name: "nc-app-old", State: "exited", Labels: map[string]string{"com.docker.compose.project": "nextcloud", "com.docker.compose.service": "app"}},
		{Name: "nc-app-1", State: "running", Labels: map[string]string{"com.docker.compose.project": "nextcloud", "com.docker.compose.service": "app",
			"douve.backup.paths": "/var/www/html/config", "douve.backup.pre": "php occ maintenance:mode --on",
			"douve.backup.post": "php occ maintenance:mode --off", "douve.backup.every": "1m"}},
		{Name: "bad-1", Labels: map[string]string{"com.docker.compose.project": "bad", "douve.backup.paths": "../etc/shadow"}},
		{Name: "plain", State: "running"},
	}
}

func TestApps(t *testing.T) {
	as := Apps(testContainers())
	by := map[string]App{}
	for _, a := range as {
		by[a.Project] = a
	}
	if len(as) != 3 {
		t.Fatalf("%+v", as)
	}
	s := by["salpim"].Services[0]
	if s.Label == nil || s.Label.Every != 1800 || len(s.Mounts) != 1 || s.Mounts[0].Destination != "/data" {
		t.Fatalf("%+v", s)
	}
	nc := by["nextcloud"]
	if len(nc.Services) != 2 || nc.Services[1].Service != "db" || nc.Services[1].Label != nil || !strings.Contains(nc.Services[0].Label.Error, "15m") {
		t.Fatalf("%+v", nc)
	}
	if !strings.Contains(by["bad"].Services[0].Label.Error, "..") {
		t.Fatalf("%+v", by["bad"])
	}
}

func TestResolve(t *testing.T) {
	cs := testContainers()
	p, err := Resolve(Job{Name: "nc", Project: "nextcloud", Services: []Service{
		{Service: "app", Label: true, Paths: []string{"/var/www/html/data/", "/var/www/html/config"}},
		{Service: "db", Paths: []string{"/var/lib/mysql"}}}, Paths: []string{"/etc/nginx", "/srv//x/"}}, cs)
	if err != nil {
		t.Fatal(err)
	}
	app, db := p.Specs[0], p.Specs[1]
	// 실행 중인 컨테이너, 라벨 명령, 라벨 경로 + 고른 경로 (겹치면 한 번)
	if app.Container != "nc-app-1" || len(app.Pre) != 4 || len(app.Exec) != 0 || len(app.Outputs) != 0 ||
		strings.Join(app.Paths, "|") != "/var/www/html/config|/var/www/html/data" {
		t.Fatalf("%+v", app)
	}
	if len(db.Pre)+len(db.Exec)+len(db.Post) != 0 || db.Paths[0] != "/var/lib/mysql" {
		t.Fatalf("%+v", db)
	}
	if strings.Join(p.Host, "|") != "/etc/nginx|/srv/x" {
		t.Fatal(p.Host)
	}
	s, err := Resolve(Job{Name: "salpim", Project: "salpim", Services: []Service{{Service: "app", Label: true}}}, cs)
	if err != nil || strings.Join(s.Specs[0].Outputs, "") != "/data/.douve/backup.db" {
		t.Fatal(s, err)
	}
	for name, j := range map[string]Job{
		"이름":       {Name: "../x", Paths: []string{"/etc"}},
		"빈 백업":     {Name: "x"},
		"없는 서비스":   {Name: "x", Project: "salpim", Services: []Service{{Service: "worker", Paths: []string{"/a"}}}},
		"라벨 없음":    {Name: "x", Project: "nextcloud", Services: []Service{{Service: "db", Label: true}}},
		"경로 없음":    {Name: "x", Project: "nextcloud", Services: []Service{{Service: "db"}}},
		"상대 경로":    {Name: "x", Project: "nextcloud", Services: []Service{{Service: "db", Paths: []string{"var/lib"}}}},
		"..":       {Name: "x", Paths: []string{"/srv/../etc/shadow"}},
		"proc":     {Name: "x", Paths: []string{"/proc/1"}},
		"agent 상태": {Name: "x", Paths: []string{"/var/lib/douve-agent"}},
		"라벨 오류":    {Name: "x", Project: "bad", Services: []Service{{Service: "bad-1", Label: true}}},
	} {
		if _, err := Resolve(j, cs); err == nil {
			t.Errorf("%s: 오류 없음", name)
		}
	}
}

func TestHostPath(t *testing.T) {
	ms := []Mount{{Source: "/var/lib/docker/volumes/salpim_data/_data", Destination: "/data"}, {Source: "/srv/conf", Destination: "/data/conf"}, {Source: "/r", Destination: "/"}}
	for in, want := range map[string]string{
		"/data/.douve/backup.db": "/var/lib/docker/volumes/salpim_data/_data/.douve/backup.db",
		"/data/conf/a":           "/srv/conf/a",
		"/data":                  "/var/lib/docker/volumes/salpim_data/_data",
		"/datax/y":               "/r/datax/y",
	} {
		if got, ok := HostPath(ms, in); !ok || got != want {
			t.Errorf("%s → %s", in, got)
		}
	}
	if _, ok := HostPath(ms[:2], "/etc/x"); ok {
		t.Error("볼륨 밖")
	}
}

// fakeDocker: 컨테이너 /data 는 root/vol 에 있다. exec는 사본 파일을 만든다 (있으면 실패 — salpim backup처럼).
type fakeDocker struct {
	vol   string
	src   string // Mounts가 알려 줄 호스트 경로 (비우면 vol — 시험 root 아래에 둘 때)
	calls []string
	fail  string // 이 명령이면 실패
}

func (f *fakeDocker) Exec(_ context.Context, c string, cmd []string) (string, error) {
	line := strings.Join(cmd, " ")
	f.calls = append(f.calls, "exec "+line)
	if line == f.fail {
		return "boom", errors.New("exit 1")
	}
	if cmd[0] == "/salpim" && len(cmd) == 3 && cmd[1] == "restore" { // 사본 파일을 살아 있는 DB로
		b, err := os.ReadFile(filepath.Join(f.vol, strings.TrimPrefix(cmd[2], "/data")))
		if err != nil {
			return "사본 없음", err
		}
		return "", os.WriteFile(filepath.Join(f.vol, "live.db"), b, 0o600)
	}
	if cmd[0] == "/salpim" {
		p := filepath.Join(f.vol, strings.TrimPrefix(cmd[2], "/data"))
		if _, err := os.Stat(p); err == nil {
			return "이미 있음", errors.New("exit 1")
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		return "", os.WriteFile(p, []byte("SQLite 사본"), 0o600)
	}
	return "", nil
}

func (f *fakeDocker) Copy(_ context.Context, c, p string, fn func(io.Reader) error) error {
	f.calls = append(f.calls, "cp "+p)
	b, err := os.ReadFile(filepath.Join(f.vol, strings.TrimPrefix(p, "/data")))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: filepath.Base(p), Mode: 0o600, Size: int64(len(b)), Uid: 65532, Gid: 65532, Typeflag: tar.TypeReg})
	tw.Write(b)
	tw.Close()
	return fn(&buf)
}

func (f *fakeDocker) Mounts(context.Context, string) ([]Mount, error) {
	src := f.src
	if src == "" {
		src = f.vol
	}
	return []Mount{{Source: src, Destination: "/data"}}, nil
}

// CopyIn: tar(컨테이너 / 기준 상대 경로)를 받아 /data 아래 것은 vol에 푼다.
func (f *fakeDocker) CopyIn(_ context.Context, c string, r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		f.calls = append(f.calls, "cpin "+h.Name)
		rel, ok := strings.CutPrefix("/"+strings.TrimPrefix(h.Name, "/"), "/data/")
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		dst := filepath.Join(f.vol, rel)
		os.MkdirAll(filepath.Dir(dst), 0o755)
		b, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, b, os.FileMode(h.Mode)&0o777); err != nil {
			return err
		}
	}
}

func (f *fakeDocker) Stop(_ context.Context, c string) error {
	f.calls = append(f.calls, "stop "+c)
	return nil
}

func (f *fakeDocker) Start(_ context.Context, c string) error {
	f.calls = append(f.calls, "start "+c)
	return nil
}

func (f *fakeDocker) Restart(_ context.Context, c string) error {
	f.calls = append(f.calls, "restart "+c)
	return nil
}

func key(t *testing.T) *ecdh.PrivateKey {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return k
}

func unpack(t *testing.T, box []byte, k *ecdh.PrivateKey, nodeID int64, project string) map[string]*tar.Header {
	r, err := vault.NewStreamReader(bytes.NewReader(box), k, Context(nodeID, project))
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == "douve-backup.json" {
			var m Manifest
			b, _ := io.ReadAll(tr)
			if json.Unmarshal(b, &m) != nil || m.Plan.Name != project || m.NodeID != nodeID {
				t.Fatalf("안내 파일 %s", b)
			}
		}
		out[h.Name] = h
	}
}

func TestMakeSalpim(t *testing.T) {
	d := &fakeDocker{vol: t.TempDir()}
	// 지난번 사본이 남아 있어도 (salpim backup은 덮어쓰지 않는다) 먼저 지우고 만든다
	os.MkdirAll(filepath.Join(d.vol, ".douve"), 0o755)
	os.WriteFile(filepath.Join(d.vol, ".douve/backup.db"), []byte("old"), 0o600)
	plan, err := Resolve(Job{Name: "salpim", Project: "salpim", Services: []Service{{Service: "app", Label: true}}}, testContainers())
	if err != nil {
		t.Fatal(err)
	}
	node, recovery := key(t), key(t)
	var buf bytes.Buffer
	var info Info
	info, err = Make(context.Background(), d, "", 2, plan, []*ecdh.PublicKey{node.PublicKey(), recovery.PublicKey()}, &buf, time.Unix(1800000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if info.Files != 1 || info.Bytes != int64(len("SQLite 사본")) {
		t.Fatalf("%+v", info)
	}
	for _, k := range []*ecdh.PrivateKey{node, recovery} {
		hs := unpack(t, buf.Bytes(), k, 2, "salpim")
		h := hs["app/app/data/.douve/backup.db"]
		if h == nil || h.Uid != 65532 || hs["douve-backup.json"] == nil {
			t.Fatalf("%v", hs)
		}
	}
	if _, err := os.Stat(filepath.Join(d.vol, ".douve/backup.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("사본이 볼륨에 남음")
	}
	// 다른 앱 이름으로는 풀리지 않는다
	if _, err := vault.NewStreamReader(bytes.NewReader(buf.Bytes()), node, Context(2, "other")); err == nil {
		r, _ := vault.NewStreamReader(bytes.NewReader(buf.Bytes()), node, Context(2, "other"))
		if _, err := io.ReadAll(r); err == nil {
			t.Fatal("다른 앱 용도로 풀림")
		}
	}
}

func TestMakePostAlwaysRuns(t *testing.T) {
	d := &fakeDocker{vol: t.TempDir(), fail: "/salpim backup /data/x.db"}
	plan, err := Resolve(Job{Name: "p", Project: "p", Services: []Service{{Service: "c", Label: true}}}, []Container{{Name: "c",
		Labels: map[string]string{"com.docker.compose.project": "p", "douve.backup.pre": "occ on", "douve.backup.post": "occ off",
			"douve.backup.exec": "/salpim backup /data/x.db", "douve.backup.paths": "/data/x.db"}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Make(context.Background(), d, "", 1, plan, []*ecdh.PublicKey{key(t).PublicKey()}, io.Discard, time.Now())
	if err == nil || !strings.Contains(err.Error(), "exec 실패") {
		t.Fatal(err)
	}
	if last := d.calls[len(d.calls)-1]; last != "exec occ off" {
		t.Fatalf("post가 마지막에 실행되지 않음: %v", d.calls)
	}
}

func TestMakeHost(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc/nginx/conf.d"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/nginx/nginx.conf"), []byte("events {}"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/nginx/conf.d/a.conf"), []byte("server {}"), 0o600)
	os.Symlink("/etc/shadow", filepath.Join(root, "etc/nginx/evil"))
	syscall.Mkfifo(filepath.Join(root, "etc/nginx/fifo"), 0o600)
	os.MkdirAll(filepath.Join(root, "proc/1"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/1/environ"), []byte("SECRET"), 0o600)
	plan, err := Resolve(Job{Name: "web", Paths: []string{"/etc/nginx", "/"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan.Host = plan.Host[:1]
	k := key(t)
	var buf bytes.Buffer
	info, err := Make(context.Background(), &fakeDocker{}, root, 1, plan, []*ecdh.PublicKey{k.PublicKey()}, &buf, time.Now())
	if err != nil || info.Files != 2 {
		t.Fatal(info, err)
	}
	hs := unpack(t, buf.Bytes(), k, 1, "web")
	if hs["host/etc/nginx/conf.d/a.conf"] == nil || hs["host/etc/nginx/conf.d/a.conf"].Mode&0o777 != 0o600 {
		t.Fatalf("%v", hs)
	}
	if l := hs["host/etc/nginx/evil"]; l == nil || l.Typeflag != tar.TypeSymlink || l.Linkname != "/etc/shadow" {
		t.Fatalf("링크는 따라가지 않고 링크로: %v", l)
	}
	if hs["host/etc/nginx/fifo"] != nil {
		t.Fatal("fifo")
	}
	// "/"를 골라도 /proc 같은 곳은 담지 않는다
	plan.Host = []string{"/"}
	buf.Reset()
	if _, err := Make(context.Background(), &fakeDocker{}, root, 1, plan, []*ecdh.PublicKey{k.PublicKey()}, &buf, time.Now()); err != nil {
		t.Fatal(err)
	}
	hs = unpack(t, buf.Bytes(), k, 1, "web")
	if hs["host/proc/1/environ"] != nil || hs["host/etc/nginx/nginx.conf"] == nil {
		t.Fatalf("%v", hs)
	}
}

func TestRemoveOutputRefusesLinks(t *testing.T) {
	vol := t.TempDir()
	os.WriteFile(filepath.Join(vol, "target"), []byte("x"), 0o600)
	os.Symlink(filepath.Join(vol, "target"), filepath.Join(vol, "link"))
	ms := []Mount{{Source: vol, Destination: "/data"}}
	if err := removeOutput("", ms, "/data/link"); err == nil {
		t.Fatal("링크를 지움")
	}
	if _, err := os.Stat(filepath.Join(vol, "target")); err != nil {
		t.Fatal("링크 대상이 지워짐")
	}
	if err := removeOutput("", ms, "/etc/passwd"); err == nil {
		t.Fatal("볼륨 밖")
	}
}

func TestKeep(t *testing.T) {
	base := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	var ts []time.Time
	for i := 0; i < 24*40; i++ { // 40일 동안 한 시간마다
		ts = append(ts, base.Add(-time.Duration(i)*time.Hour))
	}
	k := Keep(ts)
	if !k[0] || len(k) > KeepHourly+KeepDaily+KeepWeekly || len(k) < KeepHourly+3 {
		t.Fatalf("남긴 수 %d", len(k))
	}
	oldest := base
	for i := range k {
		if ts[i].Before(oldest) {
			oldest = ts[i]
		}
	}
	// 이번 주 + 지난 3주의 마지막 사본 → 2주 넘게 거슬러 간다
	if base.Sub(oldest) < 14*24*time.Hour {
		t.Fatalf("주별 보존이 짧음: %v", base.Sub(oldest))
	}
	if k := Keep([]time.Time{base}); !k[0] {
		t.Fatal("하나면 남긴다")
	}
	// 같은 시간대 여러 개 → 가장 최근 하나만
	if k := Keep([]time.Time{base.Add(30 * time.Minute), base.Add(20 * time.Minute), base.Add(10 * time.Minute)}); len(k) != 1 || !k[0] {
		t.Fatal(k)
	}
}

func TestCLIPicksEngine(t *testing.T) {
	c := NewCLI([]Container{{Name: "a", Engine: "podman"}, {Name: "b", Engine: "docker"}, {Name: "c"}})
	if c.bin("a") != "podman" || c.bin("b") != "docker" || c.bin("c") != "docker" || c.bin("모름") != "docker" {
		t.Fatal(c.Engines)
	}
}

// 계정(rootless Podman) 앱 백업: 계정까지 맞는 컨테이너만, 서버 경로는 거부, 컨테이너는 "계정/이름"으로 가리킨다.
func TestOwnerAppBackupResolve(t *testing.T) {
	ct := func(owner string) Container {
		return Container{Name: "blog-db-1", State: "running", Owner: owner, Engine: "podman",
			Labels: map[string]string{"com.docker.compose.project": "blog", "com.docker.compose.service": "db"}}
	}
	cs := []Container{ct(""), ct("alice"), ct("bob")}
	apps := Apps(cs)
	got := []string{}
	for _, a := range apps {
		got = append(got, a.Owner+"/"+a.Project)
	}
	if strings.Join(got, ",") != "/blog,alice/blog,bob/blog" {
		t.Fatal(got)
	}
	plan, err := Resolve(Job{Name: "b1", Project: "blog", Owner: "alice", Services: []Service{{Service: "db", Paths: []string{"/var/lib/mysql"}}}}, cs)
	if err != nil || plan.Owner != "alice" || plan.Specs[0].Container != "alice/blog-db-1" {
		t.Fatalf("%+v %v", plan, err)
	}
	if plan, err := Resolve(Job{Name: "b2", Project: "blog", Services: []Service{{Service: "db", Paths: []string{"/x"}}}}, cs); err != nil || plan.Specs[0].Container != "blog-db-1" {
		t.Fatalf("root 앱: %+v %v", plan, err)
	}
	if _, err := Resolve(Job{Name: "b3", Project: "blog", Owner: "alice", Paths: []string{"/home/alice/data"},
		Services: []Service{{Service: "db", Paths: []string{"/x"}}}}, cs); err == nil || !strings.Contains(err.Error(), "서버 경로") {
		t.Fatalf("계정 앱 서버 경로: %v", err)
	}
	if _, err := Resolve(Job{Name: "b4", Project: "blog", Owner: "carol", Services: []Service{{Service: "db", Paths: []string{"/x"}}}}, cs); err == nil {
		t.Fatal("없는 계정의 컨테이너")
	}
	if _, err := Resolve(Job{Name: "b5", Project: "blog", Owner: "../x", Services: []Service{{Service: "db", Paths: []string{"/x"}}}}, cs); err == nil {
		t.Fatal("잘못된 계정 이름")
	}
}

func TestCLIOwnerCommand(t *testing.T) {
	c := NewCLI([]Container{{Name: "web", Engine: "podman"}, {Name: "blog-db-1", Owner: "alice"}})
	if c.bin("web") != "podman" || c.bin("alice/blog-db-1") != "podman" || c.bin("plain") != "docker" {
		t.Fatal(c.Engines)
	}
	if a := strings.Join(userArgs("alice", []string{"exec", "blog-db-1", "true"}), " "); a != "--machine=alice@ --user --pipe --wait --quiet --collect -- podman exec blog-db-1 true" {
		t.Fatal(a)
	}
	if os.Geteuid() != 0 {
		if _, err := c.command(context.Background(), "someone-else/x", func(n string) []string { return []string{"stop", n} }); err == nil {
			t.Fatal("root가 아닌데 다른 계정 컨테이너")
		}
		if _, err := c.command(context.Background(), "Bad Name/x", func(n string) []string { return nil }); err == nil {
			t.Fatal("잘못된 계정 이름")
		}
	}
	if o, n := splitRef("alice/blog-db-1"); o != "alice" || n != "blog-db-1" {
		t.Fatal(o, n)
	}
}
