package store

import (
	"strings"
	"testing"
)

// C++ hub/tests/security_test.cc를 옮긴 것

func sev(kind string, fields map[string]any, summary string, ts int64, via string) SecurityEvent {
	return SecurityEvent{Kind: kind, Fields: fields, Summary: summary, TS: ts, ViaSid: via}
}

func secDB(t *testing.T) *DB {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (1, 'n1', x'00', 0)")
	db.Exec("INSERT INTO users (id, email, created_at) VALUES (1, 'me@x.com', 0)")
	return db
}

func issueStatus(db *DB, like string) string {
	var s string
	db.QueryRow("SELECT status FROM security_issues WHERE fingerprint LIKE ?", like).Scan(&s)
	return s
}

func TestSecurityClassification(t *testing.T) {
	admins := []string{"ubuntu"}
	if s, _ := ClassifySecurity(1, sev("sudo", map[string]any{"user": "ubuntu", "command": "/bin/ls -la"}, "", 100, ""), admins); s != "info" {
		t.Fatal(s)
	}
	s1, f1 := ClassifySecurity(1, sev("sudo", map[string]any{"user": "monitor", "command": "/usr/local/bin/health-check certs"}, "", 100, ""), admins)
	_, f2 := ClassifySecurity(1, sev("sudo", map[string]any{"user": "monitor", "command": "/usr/local/bin/health-check disk"}, "", 100, ""), admins)
	if s1 != "warn" || f1 != f2 {
		t.Fatal(s1, f1, f2)
	}
	if s, _ := ClassifySecurity(1, sev("file_changed", map[string]any{"path": "/home/u/.ssh/authorized_keys", "sha256": "ab"}, "", 0, ""), admins); s != "crit" {
		t.Fatal(s)
	}
	if s, _ := ClassifySecurity(1, sev("file_changed", map[string]any{"path": "/etc/cron.d/x", "sha256": "ab"}, "", 0, ""), admins); s != "warn" {
		t.Fatal(s)
	}
	_, a := ClassifySecurity(1, sev("ssh_login", map[string]any{"user": "a", "ip": "1.1.1.1"}, "", 0, ""), admins)
	_, b := ClassifySecurity(2, sev("ssh_login", map[string]any{"user": "a", "ip": "1.1.1.1"}, "", 0, ""), admins)
	if a == b {
		t.Fatal("노드별 지문")
	}
}

func TestSecurityIssueLifecycle(t *testing.T) {
	db := secDB(t)
	ctx := SecurityContext{NodeID: 1, NodeName: "n1"}
	login := func() []SecurityEvent {
		return []SecurityEvent{sev("ssh_login", map[string]any{"user": "monitor", "ip": "10.200.0.2"}, "SSH 로그인: monitor", 100, "")}
	}
	n := func(evs []SecurityEvent, now int64) []string {
		out, err := db.IngestSecurity(ctx, evs, now)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const fp = "ssh_login|1|monitor|10.200.0.2"
	if len(n(login(), 1000)) != 1 {
		t.Fatal("첫 발생")
	}
	if len(n(append(login(), login()...), 2000)) != 0 {
		t.Fatal("6시간 안에는 조용")
	}
	if len(n(login(), 1000+6*3600)) != 1 {
		t.Fatal("6시간 뒤 다시")
	}
	if c, _ := db.ResolveSecurityIssues([]string{fp}, "ignore", 1, 30000); c != 1 {
		t.Fatal(c)
	}
	if len(n(login(), 90000)) != 0 || issueStatus(db, "ssh_login%") != "ignored" {
		t.Fatal("문제 없음")
	}
	if ok, _ := ReopenSecurityIssue(db, fp); !ok || len(n(login(), 91000)) != 1 {
		t.Fatal("무시 해제")
	}
	db.ResolveSecurityIssues([]string{fp}, "ack", 1, 92000)
	if len(n(login(), 93000)) != 0 || issueStatus(db, "ssh_login%") != "acked" {
		t.Fatal("확인함 24시간 조용")
	}
	if got := n(login(), 92000+24*3600+1); len(got) != 1 || !strings.Contains(got[0], "다시 발생") || issueStatus(db, "ssh_login%") != "open" {
		t.Fatal(got)
	}
	if c, _ := db.ResolveSecurityIssues([]string{"x"}, "bogus", 1, 1); c != 0 {
		t.Fatal(c)
	}
}

func TestSecurityDouveTerminalActionsAreQuiet(t *testing.T) {
	db := secDB(t)
	ctx := SecurityContext{NodeID: 1, NodeName: "n1",
		TerminalUser: func(sid string) string {
			if sid == "sid1" {
				return "me@x.com"
			}
			return ""
		},
		TerminalActiveAt: func(ts int64) string {
			if ts >= 500 && ts <= 700 {
				return "me@x.com"
			}
			return ""
		}}
	ing := func(e SecurityEvent) int {
		out, err := db.IngestSecurity(ctx, []SecurityEvent{e}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(out)
	}
	if ing(sev("su", map[string]any{"user": "ubuntu", "as": "root"}, "su", 100, "sid1")) != 0 ||
		ing(sev("file_changed", map[string]any{"path": "/root/.ssh/authorized_keys", "sha256": "aa"}, "f", 600, "")) != 0 ||
		ing(sev("file_changed", map[string]any{"path": "/root/.ssh/authorized_keys", "sha256": "bb"}, "f", 900, "")) != 1 {
		t.Fatal()
	}
	var c int
	db.QueryRow("SELECT count(*) FROM security_events WHERE status = 'auto' AND via = 'me@x.com'").Scan(&c)
	if c != 2 {
		t.Fatal(c)
	}
}

func TestSecurityEventParsingLimits(t *testing.T) {
	var evs []any
	for i := 0; i < 600; i++ {
		evs = append(evs, map[string]any{"kind": "sudo", "summary": strings.Repeat("x", 1000)})
	}
	got := ParseSecurityEvents(evs)
	if len(got) != 500 || len(got[0].Summary) != 400 {
		t.Fatal(len(got))
	}
}

// 자동 업데이트가 만든 시스템 그룹: 주의로 낮추고 여러 줄을 한 이슈로. 유닛이 없거나 사람의 세션이면 그대로 위험.
func TestAccountChangeByPackageUpdate(t *testing.T) {
	pkg := func(msg, unit string) SecurityEvent {
		f := map[string]any{"tool": "groupadd", "message": msg}
		if unit != "" {
			f["unit"] = unit
		}
		return sev("account", f, "groupadd: "+msg, 100, "")
	}
	lines := []string{"group added to /etc/group: name=printadmin, GID=993", "group added to /etc/gshadow: name=printadmin",
		"new group: name=printadmin, GID=993"}
	fps := map[string]bool{}
	for _, l := range lines {
		s, fp := ClassifySecurity(3, pkg(l, "dnf-automatic-install.service"), nil)
		if s != "warn" {
			t.Fatalf("자동 업데이트: %s", s)
		}
		fps[fp] = true
	}
	if len(fps) != 1 {
		t.Fatalf("한 그룹의 여러 줄이 이슈 %d개", len(fps))
	}
	for _, unit := range []string{"", "session-3.scope", "sshd.service", "dnf-automatic-install.service.evil"} {
		if s, _ := ClassifySecurity(3, pkg(lines[2], unit), nil); s != "crit" {
			t.Errorf("유닛 %q: %s", unit, s)
		}
	}
	db := secDB(t)
	if _, err := db.IngestSecurity(SecurityContext{NodeID: 1, NodeName: "n1"}, []SecurityEvent{pkg(lines[2], "unattended-upgrades.service")}, 200); err != nil {
		t.Fatal(err)
	}
	var summary, severity string
	db.QueryRow("SELECT summary, severity FROM security_issues").Scan(&summary, &severity)
	if severity != "warn" || !strings.Contains(summary, "자동 업데이트 중 (unattended-upgrades.service)") {
		t.Fatalf("%s %q", severity, summary)
	}
}

// SSH 로그인 실패는 IP가 달라도 서버마다 이슈 하나·알림 한 번 (12-13). 알림 둘째 줄에 할 일.
func TestSSHFailGroupedPerNode(t *testing.T) {
	db := secDB(t)
	ctx := SecurityContext{NodeID: 1, NodeName: "n1"}
	fail := func(ip string) []SecurityEvent {
		return []SecurityEvent{sev("ssh_fail", map[string]any{"ip": ip, "count": "7"}, "SSH 로그인 실패 7회 ("+ip+")", 100, "")}
	}
	notes, _ := db.IngestSecurity(ctx, fail("1.2.3.4"), 1000)
	if len(notes) != 1 || !strings.Contains(notes[0], "\n할 일: ") {
		t.Fatalf("첫 알림 %q", notes)
	}
	notes, _ = db.IngestSecurity(ctx, fail("5.6.7.8"), 1100)
	if len(notes) != 0 {
		t.Fatalf("다른 IP라고 또 알림 %q", notes)
	}
	var n, count int
	var summary string
	db.QueryRow("SELECT COUNT(*), MAX(count), MAX(summary) FROM security_issues WHERE kind = 'ssh_fail'").Scan(&n, &count, &summary)
	if n != 1 || count != 2 || !strings.Contains(summary, "5.6.7.8") {
		t.Fatalf("이슈 %d개, %d회, %q", n, count, summary)
	}
	// 다른 서버는 따로
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (2, 'n2', x'01', 0)")
	if notes, _ := db.IngestSecurity(SecurityContext{NodeID: 2, NodeName: "n2"}, fail("1.2.3.4"), 1200); len(notes) != 1 {
		t.Fatalf("다른 서버 알림 %q", notes)
	}
	// 할 일은 종류마다 있다
	for _, k := range []string{"ssh_fail", "ssh_login", "sudo", "su", "account", "file_changed", "port_opened"} {
		if SecurityTodo(k, "warn", "") == "" {
			t.Errorf("%s 할 일 없음", k)
		}
	}
	if SecurityTodo("account", "warn", "account|1|pkg|dnf-automatic.service|groupadd|x") == SecurityTodo("account", "crit", "account|1|x") {
		t.Error("자동 업데이트 계정 변경과 그 밖의 계정 변경이 같은 안내")
	}
}
