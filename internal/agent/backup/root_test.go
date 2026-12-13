package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

// TestRootOwnerCLI는 운영 경로(root 도우미 → systemd-run --machine=<계정>@ --user → podman)로 계정 컨테이너를 다룬다.
// 평소에는 건너뛴다: 계정으로 컨테이너를 하나 띄운 뒤
//
//	sudo DOUVE_BACKUP_ROOT_TEST=<계정>/<컨테이너> go test -run TestRootOwnerCLI ./internal/agent/backup/
//
// 확인: exec, cp(가져오기), cp -a(넣기), inspect(Mounts), stop·start.
func TestRootOwnerCLI(t *testing.T) {
	ref := os.Getenv("DOUVE_BACKUP_ROOT_TEST")
	if os.Geteuid() != 0 || ref == "" {
		t.Skip("root + DOUVE_BACKUP_ROOT_TEST=<계정>/<컨테이너>일 때만")
	}
	owner, _ := splitRef(ref)
	c := NewCLI([]Container{{Name: strings.SplitN(ref, "/", 2)[1], Owner: owner}})
	ctx := context.Background()
	if out, err := c.Exec(ctx, ref, []string{"sh", "-c", "mkdir -p /data && echo v1 > /data/x.txt && id -u"}); err != nil {
		t.Fatalf("exec: %v %s", err, out)
	}
	var got string
	if err := c.Copy(ctx, ref, "/data/x.txt", func(r io.Reader) error {
		tr := tar.NewReader(r)
		if _, err := tr.Next(); err != nil {
			return err
		}
		b, err := io.ReadAll(tr)
		got = string(b)
		return err
	}); err != nil || got != "v1\n" {
		t.Fatalf("cp: %q %v", got, err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "data/x.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	tw.Write([]byte("v0\n"))
	tw.Close()
	if err := c.CopyIn(ctx, ref, &buf); err != nil {
		t.Fatalf("cp -a: %v", err)
	}
	if out, err := c.Exec(ctx, ref, []string{"cat", "/data/x.txt"}); err != nil || out != "v0\n" {
		t.Fatalf("되돌린 내용: %q %v", out, err)
	}
	if _, err := c.Mounts(ctx, ref); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if err := c.Stop(ctx, ref); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := c.Start(ctx, ref); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Logf("%s: exec·cp·cp -a·inspect·stop·start 모두 그 계정 권한으로 됨", ref)
}
