package actions

import (
	"strings"
	"testing"
)

// 고정 값 — 이미 서명된 문장과 맞아야 한다 (C++ Hub 시절부터 같은 값)
func TestNamesMatchHub(t *testing.T) {
	cases := map[string]string{
		Import("nextcloud"):    "app-import:nextcloud",
		Deploy("nextcloud"):    "app-deploy:nextcloud",
		Uninstall:              "agent-uninstall",
		Restart("alice/notes"): "app-restart:alice/notes",
		Logs("nextcloud"):      "app-logs:nextcloud",
		Fix("ssh_password"):    "fix:ssh_password",
		Reveal("nextcloud.mysql_password", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"): "secret-reveal:nextcloud.mysql_password:6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("%q != %q", got, want)
		}
	}
}

// 파일 전송 서명 규칙·문자열 (C++ Hub 시절부터 같은 값)
func TestFileActions(t *testing.T) {
	for _, bad := range []string{"", "a\nb", "dir/", ".", "..", "a/..", "a/.", "~/x", "\x7f", strings.Repeat("a", 5000)} {
		if ValidFilePath(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"a.txt", "/tmp/x y", "../up.txt", "a~b", "한글.txt"} {
		if !ValidFilePath(good) {
			t.Errorf("rejected %q", good)
		}
	}
	if FilePut("ubuntu", 3, "ab", "/tmp/a:b") != "file-put:ubuntu:3:ab:/tmp/a:b" || FileGet("ubuntu", "x") != "file-get:ubuntu:x" {
		t.Fatal()
	}
}

func TestBackupRestore(t *testing.T) {
	sel := RestoreSelection([]string{"web", "app", "web"}, true)
	if sel != "services=app,web;host=1" || RestoreSelection(nil, false) != "services=;host=0" {
		t.Fatal(sel)
	}
	a := BackupRestore("salpim", 1700000000, "ab", sel)
	if !strings.HasPrefix(a, "backup-restore:salpim:1700000000:ab:") || a == BackupRestore("salpim", 1700000000, "ab", RestoreSelection([]string{"app"}, true)) {
		t.Fatal(a)
	}
}
