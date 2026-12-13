package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// C++ hub/tests/vault_test.cc를 옮긴 것

var (
	tBox = strings.Repeat("A", 100)
	tPub = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
)

func TestVaultValidation(t *testing.T) {
	for _, n := range []string{"nextcloud.mysql_password", "a"} {
		if !ValidSecretName(n) {
			t.Error(n)
		}
	}
	for _, n := range []string{"", "Upper", ".hidden", "a/b", strings.Repeat("a", 65)} {
		if ValidSecretName(n) {
			t.Error(n)
		}
	}
	if !ValidSecretBox(tBox) || ValidSecretBox(strings.Repeat("A", 81)) || ValidSecretBox(strings.Repeat("+", 90)) ||
		ValidSecretBox(strings.Repeat("A", 24001)) {
		t.Fatal("box")
	}
	if !ValidVaultPubkey(tPub) || ValidVaultPubkey(tPub[1:]) || ValidVaultPubkey(strings.Repeat("+", 43)) {
		t.Fatal("pub")
	}
}

func TestVaultPutUpdatesSameName(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (2, 'n2', x'01', 0), (3, 'n3', x'02', 0)")
	id, err := PutSecret(db, 2, "app.token", tBox, tPub, "메모", "manual", nil, 10)
	if err != nil || id <= 0 {
		t.Fatal(err)
	}
	box2 := strings.Repeat("B", 100)
	if id2, _ := PutSecret(db, 2, "app.token", box2, tPub, "", "import:app", nil, 20); id2 != id {
		t.Fatal("같은 이름은 같은 행")
	}
	s, _ := FindSecret(db, id)
	if s.Box != box2 || s.Note != "메모" || s.CreatedAt != 10 || s.UpdatedAt != 20 || s.Source != "import:app" {
		t.Fatal(s)
	}
	if id3, _ := PutSecret(db, 3, "app.token", tBox, tPub, "", "manual", nil, 30); id3 == id {
		t.Fatal("다른 서버는 따로")
	}
	if l, _ := ListSecretsOf(db, 2); len(l) != 1 {
		t.Fatal(l)
	}
	if _, err := FindSecretByName(db, 3, "app.token"); err != nil {
		t.Fatal(err)
	}
	DeleteSecret(db, id)
	if _, err := FindSecret(db, id); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	db.Exec("DELETE FROM nodes WHERE id = 3")
	if l, _ := ListSecrets(db); len(l) != 0 {
		t.Fatal("서버를 지우면 그 서버의 값도")
	}
}

func TestVaultAppReportIsCleaned(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (2, 'n2', x'01', 0)")
	var msg map[string]any
	json.Unmarshal([]byte(`{"vault_pubkey":"`+tPub+`","apps":[{"name":"nextcloud","dir":"/home/ubuntu/infra/nextcloud",
	  "files":["/home/ubuntu/infra/nextcloud/compose.yml"],"services":["nextcloud_db"],"running":2,"total":2,
	  "secret_value":"새면 안 되는 값",
	  "findings":[{"key":"MYSQL_PASSWORD","name":"nextcloud.mysql_password","why":"key","preview":"•••• (12자)","value":"hunter2","services":["nextcloud_db"]},
	              {"key":"DATABASE_URL","managed":true,"refs":["nextcloud.mysql_password"],"template":"mysql://nc:{{douve:nextcloud.mysql_password}}@db/nc"}]}]}`), &msg)
	SaveAppReport(db, 2, msg, 100)
	r, err := FindAppReport(db, 2)
	if err != nil || r.VaultPubkey != tPub || len(r.Apps) != 1 {
		t.Fatal(r, err)
	}
	a := r.Apps[0].(map[string]any)
	fs := a["findings"].([]any)
	f0, f1 := fs[0].(map[string]any), fs[1].(map[string]any)
	if _, leak := a["secret_value"]; leak || f0["value"] != nil || f0["key"] != "MYSQL_PASSWORD" || a["running"] != 2.0 ||
		f1["refs"].([]any)[0] != "nextcloud.mysql_password" || f1["template"] != "mysql://nc:{{douve:nextcloud.mysql_password}}@db/nc" {
		t.Fatal(a)
	}
	SaveAppReport(db, 2, map[string]any{"error": "docker 없음"}, 200)
	if r, _ = FindAppReport(db, 2); len(r.Apps) != 1 || r.VaultPubkey != tPub || r.Error != "docker 없음" {
		t.Fatal("오류 보고는 앱 목록·공개키를 지우지 않는다", r)
	}
	SaveAppReport(db, 2, map[string]any{"vault_pubkey": "x"}, 300)
	if r, _ = FindAppReport(db, 2); r.VaultPubkey != tPub {
		t.Fatal("잘못된 공개키")
	}
}
