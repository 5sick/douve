package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

// 일반 사용자: 관리자가 정해 준 서버 계정으로만 들어가고, 서버 관리 기능은 쓸 수 없다.
func TestMemberEntersOnlyOwnAccount(t *testing.T) {
	s, hs := testServer(t)
	f := s.settings.Features()
	f.Desktop = true
	if err := s.settings.SaveFeatures(s.db, f, s.now()); err != nil {
		t.Fatal(err)
	}
	lab, labKey := enroll(t, s, "lab")
	other, _ := enroll(t, s, "other")
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	au, _ := store.FindOrCreateUser(s.db, "admin@example.com", s.now())
	newSoftKey(t, s, au.ID)
	student := loginAs(t, s, "student@example.com", store.RoleApp)
	su, _ := store.FindOrCreateUser(s.db, "student@example.com", s.now())
	sk := newSoftKey(t, s, su.ID)

	// 서버 계정이 없는 앱 사용자는 들어갈 수 없다
	if code, _ := call(t, hs, student, "POST", "/api/terminal/options", jsonBody(map[string]any{"node_id": lab, "user": "alice"})); code != 403 {
		t.Fatalf("서버 계정 없는 사용자: %d", code)
	}
	update := func(role string, logins []map[string]any) (int, map[string]any) {
		return call(t, hs, admin, "POST", "/api/users/update", jsonBody(map[string]any{"id": su.ID, "role": role, "logins": logins}))
	}
	if code, m := update("app", []map[string]any{{"node": lab, "account": "root"}}); code != 400 {
		t.Fatalf("root 계정을 받음: %d %v", code, m)
	}
	if code, m := update("app", []map[string]any{{"node": lab, "account": "alice"}, {"node": 9999, "account": "x"}}); code != 200 || len(m["logins"].([]any)) != 1 {
		t.Fatalf("서버 계정 저장: %d %v", code, m)
	}

	// 신뢰 목록: 일반 사용자 키에는 서버 계정만 들어간다 (관리자·서버 전체 권한 없음)
	var mine *termauth.Key
	tr := parseTrust(s.buildTrustSnapshot(1))
	for i, k := range tr.Keys {
		if k.User == "student@example.com" {
			mine = &tr.Keys[i]
		}
	}
	if mine == nil || mine.Admin || len(mine.Nodes) != 0 || len(mine.Logins) != 1 || mine.Logins[0] != (termauth.Login{Node: lab, Account: "alice"}) {
		t.Fatalf("신뢰 목록의 일반 사용자 키: %+v", mine)
	}

	agent := dial(t, hs)
	agent.auth(lab, labKey, "v1")
	waitWelcomed(t, s, lab)
	// Agent 쪽 검증기: Hub가 보내는 신뢰 목록을 그대로 받는다
	verifier, err := termauth.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.trustState() // 첫 판 준비
	if _, err := verifier.Apply(s.trustMessage()["records"].([]termauth.Record)); err != nil {
		t.Fatal(err)
	}

	code, m := call(t, hs, student, "GET", "/api/logins", "")
	if l, _ := m["logins"].([]any); code != 200 || len(l) != 1 || l[0].(map[string]any)["account"] != "alice" || l[0].(map[string]any)["name"] != "lab" {
		t.Fatalf("내 서버 계정: %d %v", code, m)
	}

	sign := func(optionsPath, ticketPath string, req map[string]any) (int, map[string]any) {
		code, m := call(t, hs, student, "POST", optionsPath, jsonBody(req))
		if code != 200 {
			return code, m
		}
		pk := m["publicKey"].(map[string]any)
		return call(t, hs, student, "POST", ticketPath, jsonBody(map[string]any{"pending": m["pending"], "credential": sk.sign(s, pk["challenge"].(string))}))
	}
	// 자기 계정 터미널: 티켓을 받고, 그 서명을 Agent가 일반 사용자 키로 인정한다
	code, m = sign("/api/terminal/options", "/api/terminal/ticket", map[string]any{"node_id": lab, "user": "alice"})
	if code != 200 {
		t.Fatalf("자기 계정 터미널: %d %v", code, m)
	}
	raw, err := s.db.TakePending(m["ticket"].(string), "term", s.now())
	var tk ticket
	if err != nil || json.Unmarshal([]byte(raw), &tk) != nil {
		t.Fatal("티켓", err)
	}
	who, member, err := verifier.CheckOpen(lab, "alice", tk.Auth)
	if err != nil || !member || who != "student@example.com" {
		t.Fatalf("Agent 검증: %v member=%v who=%q", err, member, who)
	}

	for name, c := range map[string]struct {
		path string
		body map[string]any
		want int
	}{
		"다른 계정 터미널":   {"/api/terminal/options", map[string]any{"node_id": lab, "user": "ubuntu"}, 403},
		"다른 서버 터미널":   {"/api/terminal/options", map[string]any{"node_id": other, "user": "alice"}, 404},
		"다른 계정 원격 화면": {"/api/desktop/options", map[string]any{"node_id": lab, "user": "ubuntu"}, 403},
		"파일 전송":       {"/api/files/options", map[string]any{"node_id": lab, "user": "alice", "op": "get", "path": "/etc/passwd"}, 403},
		"고치기":         {"/api/checkup/fix/options", map[string]any{"node_id": lab, "check": "ssh_password"}, 403},
	} {
		if code, m := call(t, hs, student, "POST", c.path, jsonBody(c.body)); code != c.want {
			t.Errorf("%s: %d %v (기대 %d)", name, code, m, c.want)
		}
	}
	for _, path := range []string{"/api/nodes", "/api/security", "/api/users"} {
		if code, _ := call(t, hs, student, "GET", path, ""); code != 403 {
			t.Errorf("GET %s: %d", path, code)
		}
	}
	// 자기 계정 원격 화면은 서명 요청까지 된다 (작업 이름에 계정이 묶인다)
	if code, m := call(t, hs, student, "POST", "/api/desktop/options", jsonBody(map[string]any{"node_id": lab, "user": "alice"})); code != 200 {
		t.Fatalf("자기 계정 원격 화면: %d %v", code, m)
	}

	// 역할을 운영자로 바꾸면 서버 계정은 지워진다
	if code, m := update("operator", []map[string]any{{"node": lab, "account": "alice"}}); code != 200 || len(m["logins"].([]any)) != 0 {
		t.Fatalf("역할 변경: %d %v", code, m)
	}
	if a, _ := store.LoadAccess(s.db, su.ID); len(a.Logins) != 0 {
		t.Fatal("서버 계정이 남음")
	}
	if !strings.Contains(s.buildTrustSnapshot(2), "admin@example.com") || strings.Contains(s.buildTrustSnapshot(2), "student@example.com") {
		t.Fatal("권한 없는 운영자(서버 0개)는 신뢰 목록에 없어야 한다")
	}
}
