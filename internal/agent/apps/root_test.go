package apps

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// TestRootOwnerFileOps는 운영 경로(root 도우미 → systemd-run --machine=<계정>@ --user)로 계정 앱 파일을 다룬다.
// 평소에는 건너뛴다: sudo DOUVE_APPS_ROOT_TEST=<계정> go test -run TestRootOwnerFileOps ./internal/agent/apps/
// (그 계정은 linger가 켜져 있어야 한다). 확인: 읽기, 같은 주인·권한으로 쓰기, 심볼릭 링크 거부, 덮어쓰기 파일 위치·주인, 지우기.
func TestRootOwnerFileOps(t *testing.T) {
	owner := os.Getenv("DOUVE_APPS_ROOT_TEST")
	if os.Geteuid() != 0 || owner == "" {
		t.Skip("root + DOUVE_APPS_ROOT_TEST=<계정>일 때만")
	}
	u, err := user.Lookup(owner)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(u.HomeDir, ".douve-root-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	uid, gid := atoi(u.Uid), atoi(u.Gid)
	os.Chown(dir, uid, gid)
	f := filepath.Join(dir, "compose.yml")
	os.WriteFile(f, []byte("A: 1\n"), 0o640)
	os.Chown(f, uid, gid)
	p := Project{Name: "t", Dir: dir, Owner: owner}

	b, perm, err := p.read(f)
	if err != nil || string(b) != "A: 1\n" || perm != 0o640 {
		t.Fatalf("읽기: %q %o %v", b, perm, err)
	}
	if err := p.write(f, []byte("A: douve:x\n"), perm); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(f)
	got, _ := os.ReadFile(f)
	if string(got) != "A: douve:x\n" || st.Mode().Perm() != 0o640 || owned(st) != uid {
		t.Fatalf("쓰기: %q %v uid=%d", got, st.Mode(), owned(st))
	}
	// 계정이 시스템 파일로 심볼릭 링크를 걸어 둬도 root 권한으로 읽거나 쓰지 않는다
	link := filepath.Join(dir, "evil.env")
	os.Symlink("/etc/shadow", link)
	os.Lchown(link, uid, gid)
	if _, _, err := p.read(link); err == nil {
		t.Fatal("심볼릭 링크를 읽음")
	}
	if err := p.write(filepath.Join(dir, "sub", "x"), []byte("y"), 0o600); err == nil {
		t.Fatal("없는 폴더에 씀")
	}
	file, remove, err := p.writeOverrideFile(RuntimeDir, []byte(`{"services":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	ost, err := os.Stat(file)
	if err != nil || !strings.HasPrefix(file, "/run/user/"+u.Uid+"/douve/override-") || ost.Mode().Perm() != 0o600 || owned(ost) != uid {
		t.Fatalf("덮어쓰기: %s %v %v", file, ost, err)
	}
	remove()
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("덮어쓰기 파일이 남음")
	}
	t.Logf("계정 %s: 읽기·쓰기(주인 %d, 권한 640)·링크 거부·덮어쓰기(%s)·지우기 확인", owner, uid, file)
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// TestRootQuadlet은 운영 경로로 계정 Quadlet 앱을 다룬다: 원본 찾기, 옮기기(Podman secret·Secret= 줄), 배포(다시 시작).
// 평소에는 건너뛴다: 계정에 Quadlet 유닛(평문 Environment= 포함)을 띄운 뒤
//
//	sudo DOUVE_QUADLET_ROOT_TEST=<계정>:<유닛> go test -run TestRootQuadlet ./internal/agent/apps/
func TestRootQuadlet(t *testing.T) {
	v := os.Getenv("DOUVE_QUADLET_ROOT_TEST")
	owner, unit, ok := strings.Cut(v, ":")
	if os.Geteuid() != 0 || !ok {
		t.Skip("root + DOUVE_QUADLET_ROOT_TEST=<계정>:<유닛>일 때만")
	}
	run := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}
	ctx := context.Background()
	ps := QuadletProjects(ctx, run, []ContainerLabels{{Name: "x", State: "running", Engine: "podman", Owner: owner,
		Labels: map[string]string{"PODMAN_SYSTEMD_UNIT": unit}}}, nil)
	if len(ps) != 1 {
		t.Fatalf("원본 찾기 실패: %+v", ps)
	}
	p := ps[0]
	t.Logf("원본: %s", p.Files[0])
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	res, err := Import(ctx, run, p, 7, priv.PublicKey(), nil)
	if err != nil {
		t.Fatal("옮기기:", err)
	}
	boxes := map[string]string{}
	for _, s := range res.Secrets {
		boxes[s.Name] = s.Box
	}
	if _, err := Deploy(ctx, run, p, 7, priv, boxes, RuntimeDir); err != nil {
		t.Fatal("배포:", err)
	}
	t.Logf("옮긴 값 %d개, 바꾼 파일 %v, 배포(다시 시작) 됨", len(res.Secrets), res.Files)
}

// TestRootOwnerConfig: 운영 경로로 계정 compose 앱의 설정을 읽는다 (podman compose 안내문이 섞여도).
//
//	sudo DOUVE_CONFIG_ROOT_TEST=<계정>:<폴더> go test -run TestRootOwnerConfig ./internal/agent/apps/
func TestRootOwnerConfig(t *testing.T) {
	owner, dir, ok := strings.Cut(os.Getenv("DOUVE_CONFIG_ROOT_TEST"), ":")
	if os.Geteuid() != 0 || !ok {
		t.Skip("root + DOUVE_CONFIG_ROOT_TEST=<계정>:<폴더>일 때만")
	}
	run := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
	p := Project{Name: filepath.Base(dir), Dir: dir, Files: []string{filepath.Join(dir, "compose.yml")}, Engine: "podman", Owner: owner}
	env, err := Config(context.Background(), run, p)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := Scan(p, env)
	for _, f := range fs {
		t.Logf("%s → %s (보관함 값: %v)", f.Key, f.Name, f.Managed)
	}
}
