package main

import (
	"testing"

	"github.com/5sick/douve/internal/actions"
)

// Hub(internal/actions)와 같은 값이어야 한다
func TestAppActionNamesMatchHub(t *testing.T) {
	if got := importAction("nextcloud"); got != "app-import:nextcloud" {
		t.Fatal(got)
	}
	if uninstallAction != "agent-uninstall" {
		t.Fatal(uninstallAction)
	}
	if got := deployAction("nextcloud"); got != "app-deploy:nextcloud" {
		t.Fatal(got)
	}
	if got := actions.Restart(actions.AppTarget("alice", "blog")); got != "app-restart:alice/blog" {
		t.Fatal(got)
	}
	if got := actions.Logs(actions.AppTarget("", "blog")); got != "app-logs:blog" {
		t.Fatal(got)
	}
	got := revealAction("nextcloud.mysql_password", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
	if got != "secret-reveal:nextcloud.mysql_password:6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A" {
		t.Fatal(got)
	}
}
