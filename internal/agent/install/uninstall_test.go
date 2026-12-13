package install

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeServer(t *testing.T, hub bool) string {
	t.Helper()
	r := t.TempDir()
	files := []string{
		"/usr/local/bin/douve-agent", "/usr/local/bin/douve-agent.old",
		"/etc/systemd/system/douve-agent.service", "/etc/douve-agent/agent.json",
		"/var/lib/douve-agent/vault.key", "/etc/ssh/sshd_config.d/00-douve.conf",
		"/usr/local/bin/douve-agent-helper-unrelated-but-prefixed", "/usr/local/bin/douvetool",
	}
	if hub {
		files = append(files, "/usr/local/bin/douve-hub", "/usr/local/bin/douve-hub.5703d81",
			"/etc/systemd/system/douve-hub.service", "/etc/douve/hub.json", "/var/lib/douve/hub.db",
			"/usr/local/share/douve/agent/VERSION")
	}
	for _, f := range files {
		p := filepath.Join(r, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o600)
	}
	if hub {
		os.WriteFile(filepath.Join(r, "/etc/douve/hub.json"), []byte(`{"tailscale_auth":true}`), 0o600)
	}
	return r
}

func TestUninstallAgentOnly(t *testing.T) {
	r := fakeServer(t, false)
	var cmds []string
	var out bytes.Buffer
	err := Uninstall(UninstallOptions{Yes: true, Root: r, Run: func(n string, a ...string) (string, error) {
		cmds = append(cmds, n+" "+strings.Join(a, " "))
		return "", nil
	}}, strings.NewReader(""), &out)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"/usr/local/bin/douve-agent", "/usr/local/bin/douve-agent.old", "/etc/douve-agent", "/var/lib/douve-agent", "/etc/systemd/system/douve-agent.service"} {
		if _, err := os.Stat(filepath.Join(r, gone)); err == nil {
			t.Errorf("남음: %s", gone)
		}
	}
	// 보안 설정·관계없는 파일은 남긴다
	for _, kept := range []string{"/etc/ssh/sshd_config.d/00-douve.conf", "/usr/local/bin/douvetool", "/usr/local/bin/douve-agent-helper-unrelated-but-prefixed"} {
		if _, err := os.Stat(filepath.Join(r, kept)); err != nil {
			t.Errorf("지우면 안 됨: %s", kept)
		}
	}
	if !strings.Contains(strings.Join(cmds, ";"), "systemctl disable --now douve-agent") {
		t.Fatal(cmds)
	}
	if !strings.Contains(out.String(), "00-douve.conf") {
		t.Fatal("남긴 보안 설정 안내")
	}
}

func TestUninstallHubBacksUpFirst(t *testing.T) {
	r := fakeServer(t, true)
	var cmds []string
	var out bytes.Buffer
	run := func(n string, a ...string) (string, error) {
		cmds = append(cmds, filepath.Base(n)+" "+strings.Join(a, " "))
		if strings.HasSuffix(n, "douve-hub") && a[0] == "backup" {
			os.WriteFile(a[2], []byte("backup"), 0o600) // 진짜처럼 파일을 만든다
		}
		return "", nil
	}
	now := func() time.Time { return time.Date(2026, 10, 24, 3, 0, 0, 0, time.UTC) }
	if err := Uninstall(UninstallOptions{Hub: true, Yes: true, Root: r, Run: run, Now: now}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(cmds, ";")
	if !strings.HasPrefix(all, "douve-hub backup --output") || !strings.Contains(all, "tailscale serve --https=443 off") {
		t.Fatalf("백업이 먼저, tailscale serve 해제: %s", all)
	}
	if b, err := os.ReadFile(filepath.Join(r, "/root/douve-hub-final-20261024-030000.db")); err != nil || string(b) != "backup" {
		t.Fatal("마지막 백업")
	}
	for _, gone := range []string{"/usr/local/bin/douve-hub", "/usr/local/bin/douve-hub.5703d81", "/var/lib/douve", "/etc/douve", "/usr/local/share/douve"} {
		if _, err := os.Stat(filepath.Join(r, gone)); err == nil {
			t.Errorf("남음: %s", gone)
		}
	}
}

func TestUninstallHubStaysWithoutFlagAndAsks(t *testing.T) {
	r := fakeServer(t, true)
	var out bytes.Buffer
	run := func(n string, a ...string) (string, error) { return "", nil }
	// 묻고 n → 아무것도 지우지 않음
	if err := Uninstall(UninstallOptions{Root: r, Run: run}, strings.NewReader("n\n"), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r, "/usr/local/bin/douve-agent")); err != nil {
		t.Fatal("취소했는데 지움")
	}
	// y → Agent만, Hub는 남김
	if err := Uninstall(UninstallOptions{Root: r, Run: run}, strings.NewReader("y\n"), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r, "/usr/local/bin/douve-hub")); err != nil {
		t.Fatal("--hub 없이 Hub를 지움")
	}
	if _, err := os.Stat(filepath.Join(r, "/usr/local/bin/douve-agent")); err == nil {
		t.Fatal("Agent가 남음")
	}
}

func TestUninstallKeepData(t *testing.T) {
	r := fakeServer(t, false)
	var out bytes.Buffer
	if err := Uninstall(UninstallOptions{Yes: true, KeepData: true, Root: r, Run: func(string, ...string) (string, error) { return "", nil }}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r, "/var/lib/douve-agent/vault.key")); err != nil {
		t.Fatal("--keep-data인데 보관함 키를 지움")
	}
}
