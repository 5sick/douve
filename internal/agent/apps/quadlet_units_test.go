package apps

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
)

func TestMain(m *testing.M) {
	GeneratorRoot = func() string { return "" } // 시험하는 서버의 진짜 유닛은 보지 않는다
	os.Exit(m.Run())
}

// 멈춘 Quadlet 앱(컨테이너 없음)도 제너레이터 폴더의 유닛으로 목록에 남는다. 계정 폴더의 유닛은 그 계정 앱이다.
func TestQuadletStoppedAppsFromGenerator(t *testing.T) {
	root := t.TempDir()
	GeneratorRoot = func() string { return root }
	defer func() { GeneratorRoot = func() string { return "" } }()
	gen := filepath.Join(root, "systemd", "generator")
	os.MkdirAll(gen, 0o755)
	os.WriteFile(filepath.Join(gen, "blog.service"), []byte("[Unit]\nSourcePath=/etc/containers/systemd/blog.container\n"), 0o644)
	os.WriteFile(filepath.Join(gen, "net.service"), []byte("[Unit]\nSourcePath=/etc/containers/systemd/x.network\n"), 0o644)
	os.WriteFile(filepath.Join(gen, "plain.service"), []byte("[Service]\nExecStart=/bin/true\n"), 0o644)
	os.WriteFile(filepath.Join(gen, "rel.service"), []byte("SourcePath=relative.container\n"), 0o644)
	me, _ := user.Current()
	uid := os.Getuid()
	if uid > 0 && ValidOwner(me.Username) {
		ug := filepath.Join(root, "user", strconv.Itoa(uid), "systemd", "generator")
		os.MkdirAll(ug, 0o755)
		os.WriteFile(filepath.Join(ug, "meet.service"), []byte("[Unit]\nSourcePath=/home/x/.config/containers/systemd/meet.container\n"), 0o644)
	}
	run := func(context.Context, []byte, string, ...string) ([]byte, error) {
		t.Fatal("제너레이터에서 찾은 유닛은 systemctl을 부르지 않는다")
		return nil, nil
	}
	ps := QuadletProjects(context.Background(), run, nil, nil)
	got := map[string]Project{}
	for _, p := range ps {
		got[p.Owner+"/"+p.Name] = p
	}
	b, ok := got["/blog"]
	if !ok || b.Kind != "quadlet" || b.Unit != "blog.service" || b.Total != 0 || b.Files[0] != "/etc/containers/systemd/blog.container" {
		t.Fatalf("%+v", ps)
	}
	if _, bad := got["/net"]; bad {
		t.Fatal(".network 유닛은 앱이 아니다")
	}
	if _, bad := got["/rel"]; bad {
		t.Fatal("상대 경로")
	}
	if uid > 0 && ValidOwner(me.Username) {
		if m, ok := got[me.Username+"/meet"]; !ok || m.Owner != me.Username {
			t.Fatalf("계정 앱 %+v", ps)
		}
	}
	// 같은 이름의 compose 앱이 있으면 뺀다
	for _, p := range QuadletProjects(context.Background(), run, nil, []Project{{Name: "blog"}}) {
		if p.Name == "blog" && p.Owner == "" {
			t.Fatal("이름이 겹치는 앱")
		}
	}
}
