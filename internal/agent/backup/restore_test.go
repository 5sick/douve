package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/vault"
)

// salpim(라벨 exec + restore) + 설정 파일(그대로 복사) + 서버 경로로 사본을 만들고 되돌린다.
func restoreFixture(t *testing.T) (d *fakeDocker, root string, k *ecdh.PrivateKey, box []byte, cs []Container) {
	t.Helper()
	root = t.TempDir()
	d = &fakeDocker{vol: filepath.Join(root, "vol"), src: "/vol"}
	os.MkdirAll(d.vol, 0o755)
	os.WriteFile(filepath.Join(d.vol, "conf.txt"), []byte("설정 v1"), 0o640)
	os.MkdirAll(filepath.Join(root, "etc/app/sub"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/app/app.conf"), []byte("호스트 v1"), 0o600)
	os.WriteFile(filepath.Join(root, "etc/app/sub/x"), []byte("x v1"), 0o644)
	os.Symlink("app.conf", filepath.Join(root, "etc/app/link"))
	labels := map[string]string{"com.docker.compose.project": "salpim", "com.docker.compose.service": "app",
		"douve.backup.exec": "/salpim backup /data/.douve/backup.db", "douve.backup.paths": "/data/.douve/backup.db",
		"douve.backup.restore": "/salpim restore /data/.douve/backup.db"}
	cs = []Container{
		{Name: "salpim-app-1", State: "running", Labels: labels},
		{Name: "salpim-web-1", State: "running", Labels: map[string]string{"com.docker.compose.project": "salpim", "com.docker.compose.service": "web"}},
	}
	plan, err := Resolve(Job{Name: "salpim", Project: "salpim", Services: []Service{{Service: "app", Label: true},
		{Service: "web", Paths: []string{"/data/conf.txt"}}}, Paths: []string{"/etc/app"}}, cs)
	if err != nil {
		t.Fatal(err)
	}
	k = key(t)
	var buf bytes.Buffer
	if _, err := Make(context.Background(), d, root, 2, plan, []*ecdh.PublicKey{k.PublicKey()}, &buf, time.Unix(1800000000, 0)); err != nil {
		t.Fatal(err)
	}
	d.calls = nil
	return d, root, k, buf.Bytes(), cs
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRestoreAll(t *testing.T) {
	d, root, k, box, cs := restoreFixture(t)
	// 그사이 바뀐 것들
	os.WriteFile(filepath.Join(d.vol, "conf.txt"), []byte("설정 v2"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/app/app.conf"), []byte("호스트 v2"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/app/new"), []byte("나중에 생긴 파일"), 0o644)
	os.Remove(filepath.Join(root, "etc/app/link"))
	res, err := Restore(context.Background(), d, root, 2, "salpim", k, bytes.NewReader(box),
		RestoreSel{Services: []string{"app", "web"}, Host: true}, cs)
	if err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(d.vol, "conf.txt")) != "설정 v1" || read(t, filepath.Join(d.vol, "live.db")) != "SQLite 사본" {
		t.Fatal("앱 데이터가 돌아오지 않음")
	}
	if read(t, filepath.Join(root, "etc/app/app.conf")) != "호스트 v1" || read(t, filepath.Join(root, "etc/app/sub/x")) != "x v1" {
		t.Fatal("서버 경로가 돌아오지 않음")
	}
	if st, _ := os.Stat(filepath.Join(root, "etc/app/app.conf")); st.Mode().Perm() != 0o600 {
		t.Fatal("권한", st.Mode())
	}
	if l, err := os.Readlink(filepath.Join(root, "etc/app/link")); err != nil || l != "app.conf" {
		t.Fatal("링크", l, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/app/new")); err != nil {
		t.Fatal("사본에 없는 지금 파일은 지우지 않는다")
	}
	if _, err := os.Stat(filepath.Join(d.vol, ".douve/backup.db")); err == nil {
		t.Fatal("restore 뒤 사본 파일이 볼륨에 남음")
	}
	// web(그대로 복사)은 멈췄다가 다시 시작, app(라벨 사본)은 멈추지 않고 restore 명령
	want := []string{"stop salpim-web-1", "start salpim-web-1", "exec /salpim restore /data/.douve/backup.db"}
	var got []string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "start") || strings.HasPrefix(c, "exec") {
			got = append(got, c)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", d.calls)
	}
	if !slices.Equal(res.Services, []string{"app", "web"}) || res.Files < 4 {
		t.Fatalf("%+v", res)
	}
}

func TestRestoreOnlySelected(t *testing.T) {
	d, root, k, box, cs := restoreFixture(t)
	os.WriteFile(filepath.Join(d.vol, "conf.txt"), []byte("설정 v2"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/app/app.conf"), []byte("호스트 v2"), 0o644)
	if _, err := Restore(context.Background(), d, root, 2, "salpim", k, bytes.NewReader(box), RestoreSel{Services: []string{"web"}}, cs); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(d.vol, "conf.txt")) != "설정 v1" || read(t, filepath.Join(root, "etc/app/app.conf")) != "호스트 v2" {
		t.Fatal("고른 것만 되돌려야 함")
	}
	if _, err := os.Stat(filepath.Join(d.vol, "live.db")); err == nil {
		t.Fatal("고르지 않은 app의 restore가 실행됨")
	}
}

func TestRestoreRefuses(t *testing.T) {
	d, root, k, box, cs := restoreFixture(t)
	ctx := context.Background()
	cases := map[string]func() error{
		"다른 서버": func() error {
			_, err := Restore(ctx, d, root, 3, "salpim", k, bytes.NewReader(box), RestoreSel{Host: true}, cs)
			return err
		},
		"다른 이름": func() error {
			_, err := Restore(ctx, d, root, 2, "other", k, bytes.NewReader(box), RestoreSel{Host: true}, cs)
			return err
		},
		"다른 키": func() error {
			_, err := Restore(ctx, d, root, 2, "salpim", key(t), bytes.NewReader(box), RestoreSel{Host: true}, cs)
			return err
		},
		"없는 서비스": func() error {
			_, err := Restore(ctx, d, root, 2, "salpim", k, bytes.NewReader(box), RestoreSel{Services: []string{"db"}}, cs)
			return err
		},
		"컨테이너 없음": func() error {
			_, err := Restore(ctx, d, root, 2, "salpim", k, bytes.NewReader(box), RestoreSel{Services: []string{"web"}}, cs[:1])
			return err
		},
		"고른 것 없음": func() error {
			_, err := Restore(ctx, d, root, 2, "salpim", k, bytes.NewReader(box), RestoreSel{}, cs)
			return err
		},
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s: 거부해야 함", name)
		}
	}
	if slices.ContainsFunc(d.calls, func(c string) bool { return strings.HasPrefix(c, "stop") }) {
		t.Fatalf("거부할 때는 아무것도 멈추지 않는다: %v", d.calls)
	}
}

// 사본 안 링크를 거쳐 백업 경로 밖에 쓰지 않는다 (지금 서버에서 폴더가 링크로 바뀐 경우)
func TestRestoreHostNoFollowLink(t *testing.T) {
	d, root, k, box, cs := restoreFixture(t)
	outside := t.TempDir()
	os.RemoveAll(filepath.Join(root, "etc/app/sub"))
	os.Symlink(outside, filepath.Join(root, "etc/app/sub"))
	_, err := Restore(context.Background(), d, root, 2, "salpim", k, bytes.NewReader(box), RestoreSel{Host: true}, cs)
	if err == nil {
		t.Fatal("링크로 바뀐 폴더에 되돌림")
	}
	if _, err := os.Stat(filepath.Join(outside, "x")); err == nil {
		t.Fatal("링크 너머에 씀")
	}
}

// 사본 안 경로가 백업한 경로 밖이면 (안내 파일과 내용이 어긋남) 거부하고, 멈춘 컨테이너는 다시 시작한다
func TestRestoreRejectsOutsidePathsAndRestarts(t *testing.T) {
	d := &fakeDocker{vol: t.TempDir()}
	k := key(t)
	cs := []Container{{Name: "c1", State: "running", Labels: map[string]string{"com.docker.compose.project": "p", "com.docker.compose.service": "web"}}}
	man, _ := json.Marshal(Manifest{Version: 1, NodeID: 1, Plan: Plan{Name: "p", Project: "p",
		Specs: []Spec{{Service: "web", Container: "c1", Paths: []string{"/data/conf.txt"}}}, Host: []string{"/etc/app"}}})
	mk := func(entries map[string]string) []byte {
		var buf bytes.Buffer
		enc, _ := vault.NewStreamWriter(&buf, []*ecdh.PublicKey{k.PublicKey()}, Context(1, "p"))
		gz := gzip.NewWriter(enc)
		tw := tar.NewWriter(gz)
		tw.WriteHeader(&tar.Header{Name: "douve-backup.json", Mode: 0o600, Size: int64(len(man))})
		tw.Write(man)
		for _, n := range []string{"app/web/data/conf.txt", "app/web/etc/shadow", "host/etc/other/x", "host/proc/x"} {
			if v, ok := entries[n]; ok {
				tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(v)), Typeflag: tar.TypeReg})
				tw.Write([]byte(v))
			}
		}
		tw.Close()
		gz.Close()
		enc.Close()
		return buf.Bytes()
	}
	root := t.TempDir()
	_, err := Restore(context.Background(), d, root, 1, "p", k, bytes.NewReader(mk(map[string]string{"app/web/data/conf.txt": "a", "app/web/etc/shadow": "x"})),
		RestoreSel{Services: []string{"web"}}, cs)
	if err == nil || !strings.Contains(err.Error(), "백업한 경로 밖") {
		t.Fatal(err)
	}
	if last := d.calls[len(d.calls)-1]; last != "start c1" {
		t.Fatalf("실패해도 다시 시작해야 함: %v", d.calls)
	}
	_, err = Restore(context.Background(), d, root, 1, "p", k, bytes.NewReader(mk(map[string]string{"host/etc/other/x": "x"})), RestoreSel{Host: true}, cs)
	if err == nil || !strings.Contains(err.Error(), "백업한 경로 밖") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/other/x")); err == nil {
		t.Fatal("경로 밖에 씀")
	}
}

// 계정 앱 사본: 사본에 기록된 계정의 컨테이너에만 넣는다 (다른 계정에 같은 이름이 있어도). 서버 경로는 되돌리지 않는다.
func TestRestoreOwnerApp(t *testing.T) {
	root := t.TempDir()
	d := &fakeDocker{vol: filepath.Join(root, "vol"), src: "/vol"}
	os.MkdirAll(d.vol, 0o755)
	os.WriteFile(filepath.Join(d.vol, "conf.txt"), []byte("설정 v1"), 0o640)
	web := func(owner string) Container {
		return Container{Name: "blog-web-1", State: "running", Owner: owner, Engine: "podman",
			Labels: map[string]string{"com.docker.compose.project": "blog", "com.docker.compose.service": "web"}}
	}
	cs := []Container{web("bob"), web("alice"), web("")}
	plan, err := Resolve(Job{Name: "blog", Project: "blog", Owner: "alice", Services: []Service{{Service: "web", Paths: []string{"/data/conf.txt"}}}}, cs)
	if err != nil {
		t.Fatal(err)
	}
	k := key(t)
	var buf bytes.Buffer
	if _, err := Make(context.Background(), d, root, 2, plan, []*ecdh.PublicKey{k.PublicKey()}, &buf, time.Unix(1800000000, 0)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(d.vol, "conf.txt"), []byte("설정 v2"), 0o640)
	d.calls = nil
	if _, err := Restore(context.Background(), d, root, 2, "blog", k, bytes.NewReader(buf.Bytes()), RestoreSel{Services: []string{"web"}}, cs); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(d.vol, "conf.txt")) != "설정 v1" {
		t.Fatal("되돌리지 않음")
	}
	var got []string
	for _, c := range d.calls {
		if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "start") {
			got = append(got, c)
		}
	}
	if !slices.Equal(got, []string{"stop alice/blog-web-1", "start alice/blog-web-1"}) {
		t.Fatalf("%v", d.calls)
	}
	// 그 계정의 컨테이너가 없으면 다른 계정·root의 같은 이름 컨테이너에 넣지 않는다
	if _, err := Restore(context.Background(), d, root, 2, "blog", k, bytes.NewReader(buf.Bytes()), RestoreSel{Services: []string{"web"}},
		[]Container{web("bob"), web("")}); err == nil || !strings.Contains(err.Error(), "컨테이너가 없습니다") {
		t.Fatalf("다른 계정에 넣음: %v", err)
	}
	if _, err := Restore(context.Background(), d, root, 2, "blog", k, bytes.NewReader(buf.Bytes()), RestoreSel{Host: true}, cs); err == nil {
		t.Fatal("계정 앱 사본의 서버 경로 되돌리기")
	}
}
