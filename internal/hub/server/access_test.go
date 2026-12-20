package server

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/5sick/douve/internal/hub/store"
)

func TestAccessLog(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db") // 녹화가 저장소 안이 아니라 임시 폴더에
	web, _ := enroll(t, s, "web")
	web2, _ := enroll(t, s, "web-2") // 이름이 다른 서버 이름으로 시작해도 맞는 쪽으로
	admin := loginAs(t, s, "a@example.com", store.RoleAdmin)
	op := loginAs(t, s, "o@example.com", store.RoleOperator)
	u, _ := store.FindOrCreateUser(s.db, "a@example.com", s.now())
	now := s.now()
	sid := "nm54-NWaLXPtMaD2"
	rec := "20261213-073412-web-ubuntu-" + sid + ".cast"
	if err := os.MkdirAll(s.recordingsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.recordingsDir(), rec), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.audit(uid(u.ID), "terminal_opened", "1.1.1.1", "web ubuntu "+sid, now-300)
	s.audit(uid(u.ID), "file_downloaded", "1.1.1.1", "web-2 ubuntu /etc/hosts 12B sha256:ab", now-200)
	s.audit(uid(u.ID), "settings_changed", "1.1.1.1", "x", now-150) // 출입 기록에 넣지 않는 것
	s.audit(nil, "app_deploy_cli", "web", "blog (서버에서 douve-agent deploy)", now-120)
	s.audit(uid(u.ID), "login", "1.1.1.1", "passkey", now-100)
	s.audit(uid(u.ID), "terminal_opened", "1.1.1.1", "web ubuntu old", now-40*86400) // 기간 밖
	if _, err := s.db.Exec("INSERT INTO security_events (node_id, ts, kind, severity, fingerprint, summary, fields, via, status) "+
		"VALUES (?, ?, 'ssh_login', 'warn', 'f', 'SSH 로그인: root (203.0.113.1)', '{}', '', 'open')", web2, now-50); err != nil {
		t.Fatal(err)
	}
	get := func(tok, q string) (int, []map[string]any, map[string]any) {
		code, m := call(t, hs, tok, "GET", "/api/access"+q, "")
		var items []map[string]any
		if l, ok := m["items"].([]any); ok {
			for _, x := range l {
				items = append(items, x.(map[string]any))
			}
		}
		return code, items, m
	}
	if code, _, _ := get(op, ""); code != 403 {
		t.Fatalf("운영자 %d", code)
	}
	code, items, _ := get(admin, "")
	if code != 200 || len(items) != 5 {
		t.Fatalf("전체 %d %v", code, items)
	}
	if items[0]["kind"] != "server" || items[0]["node"] != "web-2" || items[len(items)-1]["event"] != "terminal_opened" {
		t.Fatalf("순서·종류 %v", items)
	}
	term := items[len(items)-1]
	if term["node"] != "web" || term["text"] != "ubuntu "+sid || term["recording"] != rec || term["who"] != "a@example.com" {
		t.Fatalf("터미널 줄 %v", term)
	}
	for _, it := range items {
		switch it["event"] {
		case "file_downloaded":
			if it["node"] != "web-2" || it["node_id"] != float64(web2) || it["kind"] != "file" {
				t.Errorf("파일 줄 %v", it)
			}
		case "app_deploy_cli":
			if it["node"] != "web" || it["ip"] != nil {
				t.Errorf("서버에서 배포 %v", it)
			}
		case "login":
			if it["node"] != nil || it["kind"] != "login" {
				t.Errorf("로그인 %v", it)
			}
		case "settings_changed":
			t.Error("설정 변경이 들어감")
		}
	}
	// 거르기
	if _, l, _ := get(admin, "?node="+strconv.FormatInt(web, 10)); len(l) != 2 {
		t.Errorf("서버 거르기 %v", l)
	}
	if _, l, _ := get(admin, "?kind=server"); len(l) != 1 {
		t.Errorf("종류 거르기 %v", l)
	}
	if _, l, _ := get(admin, "?kind=douve&days=30"); len(l) != 1 {
		t.Errorf("Douve 출입 %v", l)
	}
	if _, l, _ := get(admin, "?q=hosts"); len(l) != 1 {
		t.Errorf("찾기 %v", l)
	}
	if _, l, _ := get(admin, "?who=nobody@example.com"); len(l) != 0 {
		t.Errorf("사람 거르기 %v", l)
	}
	if _, l, _ := get(admin, "?before="+strconv.FormatInt(now-151, 10)); len(l) != 2 {
		t.Errorf("더 보기 %v", l)
	}
	// 200건을 넘으면 more·next
	for i := 0; i < 205; i++ {
		s.audit(uid(u.ID), "file_uploaded", "", "web ubuntu /tmp/x "+strconv.Itoa(i), now-10)
	}
	_, l, m := get(admin, "?kind=file")
	if len(l) != 200 || m["more"] != true || m["next"] != float64(now-10) || m["skip"] != float64(200) {
		t.Fatalf("페이지 %d %v %v %v", len(l), m["more"], m["next"], m["skip"])
	}
	// 같은 초의 나머지 5건과 그 앞의 파일 1건 — 빠지는 것 없이
	_, l, m = get(admin, "?kind=file&before="+strconv.FormatInt(now-10, 10)+"&skip=200")
	if len(l) != 6 || m["more"] != false {
		t.Errorf("다음 페이지 %d %v", len(l), m["more"])
	}
}

// 한 서버의 기록이 많아 다른 서버 기록을 덜 읽었을 때: 오래된 서버 사건을 먼저 보여 주지 않고 다음 페이지에서 순서대로
func TestAccessLogScanLimit(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.DatabasePath = filepath.Join(t.TempDir(), "hub.db")
	web, _ := enroll(t, s, "web")
	enroll(t, s, "busy")
	admin := loginAs(t, s, "a@example.com", store.RoleAdmin)
	now := s.now()
	tx, _ := s.db.Begin()
	for i := 0; i < 2000; i++ {
		tx.Exec("INSERT INTO audit_log (ts, user_id, event, ip, detail) VALUES (?, NULL, 'file_uploaded', '', ?)", now-100-int64(i), "busy root /tmp/x")
	}
	tx.Commit()
	s.audit(nil, "file_uploaded", "", "web root /tmp/web", now-4000)
	if _, err := s.db.Exec("INSERT INTO security_events (node_id, ts, kind, severity, fingerprint, summary, fields, via, status) "+
		"VALUES (?, ?, 'ssh_login', 'info', 'f', 'SSH 로그인', '{}', '', 'info')", web, now-5000); err != nil {
		t.Fatal(err)
	}
	q := "/api/access?node=" + strconv.FormatInt(web, 10)
	_, m := call(t, hs, admin, "GET", q, "")
	if l, _ := m["items"].([]any); len(l) != 0 || m["more"] != true || m["next"] != float64(now-2099) {
		t.Fatalf("첫 페이지 %v %v %v", l, m["more"], m["next"])
	}
	_, m = call(t, hs, admin, "GET", q+"&before="+strconv.FormatInt(now-2099, 10), "")
	l, _ := m["items"].([]any)
	if len(l) != 2 || l[0].(map[string]any)["kind"] != "file" || l[1].(map[string]any)["kind"] != "server" || m["more"] != false {
		t.Fatalf("다음 페이지 %v %v", l, m["more"])
	}
}
