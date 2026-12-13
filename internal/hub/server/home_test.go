package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/store"
)

// loginAs는 역할을 가진 사용자의 세션 쿠키다 (패스키 재확인을 막 한 상태).
func loginAs(t *testing.T, s *Server, email string, role store.Role) string {
	t.Helper()
	u, err := store.FindOrCreateUser(s.db, email, s.now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, u.ID, role, nil, nil) }); err != nil {
		t.Fatal(err)
	}
	tok, err := s.db.CreateSession(u.ID, "passkey", "127.0.0.1", "test", s.now(), "", s.times())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func call(t *testing.T, hs *httptest.Server, tok, method, path, body string) (int, map[string]any) {
	t.Helper()
	rq, _ := http.NewRequest(method, hs.URL+path, strings.NewReader(body))
	rq.Header.Set("Cookie", sessionCookie+"="+tok)
	rq.Header.Set("Origin", "http://localhost:1")
	rq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(b, &m)
	return resp.StatusCode, m
}

// 홈의 "확인할 것": 볼 수 있는 서버의 알림, 관리자에게는 보안 이슈. 링크 모음은 12-12에 뺐다.
func TestHomeTodo(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "a@example.com", store.RoleAdmin)
	op := loginAs(t, s, "o@example.com", store.RoleOperator)
	app := loginAs(t, s, "b@example.com", store.RoleApp)
	for _, q := range []string{
		"INSERT INTO nodes (id, name, pubkey, created_at) VALUES (3, 'n3', x'03', 0), (7, 'n7', x'07', 0)",
		"INSERT INTO alerts (node_id, rule, message, started_at) VALUES (3, 'offline', 'n3 응답 없음', 10), (7, 'disk:/', 'n7 디스크 95%', 20)",
		"INSERT INTO security_issues (fingerprint, node_id, kind, severity, summary, first_seen, last_seen, status) VALUES ('f', 3, 'ssh_login', 'warn', 'x', 1, 1, 'open')",
		"INSERT INTO user_grants (user_id, kind, target_id) SELECT id, 'node', 7 FROM users WHERE email = 'o@example.com'",
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	kinds := func(tok string) []string {
		_, h := call(t, hs, tok, "GET", "/api/home", "")
		var out []string
		for _, x := range h["todo"].([]any) {
			m := x.(map[string]any)
			out = append(out, m["kind"].(string)+":"+fmt.Sprint(m["where"]))
		}
		return out
	}
	if got := fmt.Sprint(kinds(admin)); got != "[alert:n3 alert:n7 security:<nil>]" {
		t.Fatal("관리자", got)
	}
	if got := fmt.Sprint(kinds(op)); got != "[alert:n7]" {
		t.Fatal("운영자는 허락된 서버의 알림만", got)
	}
	if got := kinds(app); len(got) != 0 {
		t.Fatal("일반 사용자", got)
	}
	if code, _ := call(t, hs, admin, "POST", "/api/links/create", `{"name":"x","url":"https://x.example.com"}`); code == 200 {
		t.Fatal("링크 API가 남아 있음")
	}
}

func TestIconSources(t *testing.T) {
	got := iconSources("", "kuma", "http://10.0.0.1:3001/favicon.ico")
	if len(got) != 5 || !strings.HasSuffix(got[0], "/svg/uptime-kuma.svg") || !strings.HasSuffix(got[3], "/png/kuma.png") ||
		got[4] != "http://10.0.0.1:3001/favicon.ico" {
		t.Fatal(got)
	}
	// 아이콘을 정하면 그 이름만 (favicon 추정 없음)
	if got := iconSources("grafana", "x", "http://y/favicon.ico"); len(got) != 2 {
		t.Fatal(got)
	}
}
