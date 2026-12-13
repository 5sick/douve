package store

import (
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func mem(t *testing.T) *DB {
	t.Helper()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestOpenMigratesToLatest(t *testing.T) {
	db := mem(t)
	v, err := db.SchemaVersion()
	if err != nil || v != 25 {
		t.Fatalf("v%d %v", v, err)
	}
	var n int
	db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&n)
	if n != 30 {
		t.Fatalf("테이블 %d개", n)
	}
	// 새 버전 DB는 거부
	p := filepath.Join(t.TempDir(), "x.db")
	d2, _ := Open(p)
	d2.Exec("PRAGMA user_version = 99")
	d2.Close()
	if _, err := Open(p); err == nil || !strings.Contains(err.Error(), "새 버전") {
		t.Fatal(err)
	}
}

// 체인 공식은 C++ auditHash와 같다 (고정 값은 공식을 따로 구현한 Python으로 계산)
func TestAuditHashVector(t *testing.T) {
	uid := int64(7)
	a := AuditHash(make([]byte, 32), AuditRow{ID: 1, TS: 1700000000, UserID: &uid, Event: "login", IP: "1.2.3.4", Detail: "passkey"})
	b := AuditHash(a, AuditRow{ID: 2, TS: 1700000001, Event: "login_failed", Detail: "google: 한글"})
	if hex.EncodeToString(a) != "6b3208bf39d65436d3ad7b042e3d766257224698ab985ec6a8e2734914c56bc0" ||
		hex.EncodeToString(b) != "9aa277ac1ab086b9b1b319d722bdc90e2fdf89be350cc0be7d1f240ddf0aaecd" {
		t.Fatalf("%x %x", a, b)
	}
}

func TestAuditChain(t *testing.T) {
	db := mem(t)
	uid := int64(1)
	db.Exec("INSERT INTO users (id, email, created_at) VALUES (1, 'a@x', 0)")
	for i := 0; i < 3; i++ {
		if err := db.Audit(&uid, "login", "1.1.1.1", "passkey", int64(100+i)); err != nil {
			t.Fatal(err)
		}
	}
	// 이전 버전이 해시 없이 쓴 행 → 다음 기록 때 채워진다
	db.Exec("INSERT INTO audit_log (ts, event) VALUES (200, 'old')")
	if err := db.Audit(nil, "logout", "", "", 300); err != nil {
		t.Fatal(err)
	}
	c, err := VerifyAuditChain(db)
	if err != nil || !c.OK || c.Rows != 5 {
		t.Fatalf("%+v %v", c, err)
	}
	db.Exec("UPDATE audit_log SET detail = 'tampered' WHERE id = 2")
	c, _ = VerifyAuditChain(db)
	if c.OK || c.BrokenAt != 2 {
		t.Fatalf("%+v", c)
	}
}

func TestSessions(t *testing.T) {
	db := mem(t)
	u, _ := FindOrCreateUser(db, "a@x", 0)
	tm := SessionTimes{IdleDays: 30, MaxDays: 90}
	tok, err := db.CreateSession(u.ID, "passkey", "1.1.1.1", strings.Repeat("u", 400), 1000, "dev1", tm)
	if err != nil || len(tok) != 43 {
		t.Fatal(tok, err)
	}
	s, err := db.ValidateSession(tok, 1001, tm)
	if err != nil || s.Email != "a@x" || len(s.UserAgent) != 300 || len(s.IDHint) != 8 {
		t.Fatalf("%+v %v", s, err)
	}
	// 같은 기기에서 다시 로그인 → 이전 세션 정리
	tok2, _ := db.CreateSession(u.ID, "passkey", "", "", 1002, "dev1", tm)
	if _, err := db.ValidateSession(tok, 1003, tm); err == nil {
		t.Fatal("같은 기기 이전 세션이 남음")
	}
	// 미사용 만료
	if _, err := db.ValidateSession(tok2, 1002+30*day, tm); err == nil {
		t.Fatal("만료 세션")
	}
	if _, err := db.ValidateSession("short", 1, tm); err == nil {
		t.Fatal("짧은 토큰")
	}
	tok3, _ := db.CreateSession(u.ID, "google", "", "", 2000, "", tm)
	s3, _ := db.ValidateSession(tok3, 2001, tm)
	db.RevokeSessionByHint(u.ID, s3.IDHint)
	if _, err := db.ValidateSession(tok3, 2002, tm); err == nil {
		t.Fatal("힌트로 지우기")
	}
}

func TestPendingIsOneShot(t *testing.T) {
	db := mem(t)
	id, _ := PutPending(db, "oidc", "p", 600, 100)
	if v, err := db.TakePending(id, "webauthn", 100); err == nil {
		t.Fatal("다른 종류로 꺼냄", v)
	}
	id, _ = PutPending(db, "oidc", "p", 600, 100)
	if v, err := db.TakePending(id, "oidc", 101); err != nil || v != "p" {
		t.Fatal(v, err)
	}
	if _, err := db.TakePending(id, "oidc", 101); err == nil {
		t.Fatal("두 번 꺼냄")
	}
	id, _ = PutPending(db, "oidc", "p", 10, 100)
	if _, err := db.TakePending(id, "oidc", 200); err == nil {
		t.Fatal("만료")
	}
}

func TestRecoveryCodes(t *testing.T) {
	db := mem(t)
	u, _ := FindOrCreateUser(db, "a@x", 0)
	codes, err := db.GenerateRecoveryCodes(u.ID, 10)
	if err != nil || len(codes) != 10 || !regexp.MustCompile(`^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$`).MatchString(codes[0]) {
		t.Fatal(codes, err)
	}
	if id, err := db.UseRecoveryCode(" "+strings.ToUpper(codes[0])+" ", 11); err != nil || id != u.ID {
		t.Fatal(id, err)
	}
	if _, err := db.UseRecoveryCode(codes[0], 12); err == nil {
		t.Fatal("두 번 사용")
	}
	if left, at, _ := RecoveryStatus(db, u.ID); left != 9 || at != 10 {
		t.Fatal(left, at)
	}
	db.GenerateRecoveryCodes(u.ID, 20)
	if _, err := db.UseRecoveryCode(codes[1], 21); err == nil {
		t.Fatal("새로 만든 뒤 옛 코드")
	}
}

func TestInvitesAndAccess(t *testing.T) {
	db := mem(t)
	inv, err := CreateInvite(db, "Bob@Example.com", nil, 3600, 100, InviteAccess{Role: RoleOperator, Nodes: []int64{3}})
	if err != nil || inv.Email != "bob@example.com" {
		t.Fatal(err)
	}
	if e, err := PeekInvite(db, inv.Token, 200); err != nil || e != "bob@example.com" {
		t.Fatal(e, err)
	}
	acc, _ := InviteAccessOf(db, inv.Token)
	if acc.Role != RoleOperator || len(acc.Nodes) != 1 || acc.Nodes[0] != 3 {
		t.Fatalf("%+v", acc)
	}
	ok1, _ := ConsumeInvite(db, inv.Token, 300)
	ok2, _ := ConsumeInvite(db, inv.Token, 300)
	if !ok1 || ok2 {
		t.Fatal("한 번만")
	}
	u, _ := FindOrCreateUser(db, "bob@example.com", 0)
	db.Tx(func(tx *sql.Tx) error { return SetAccess(tx, u.ID, RoleOperator, []int64{3, 4}, []int64{9}) })
	a, _ := LoadAccess(db, u.ID)
	nid := int64(4)
	if !a.Node(3) || a.Node(5) || !a.Service(9, nil) || !a.Service(100, &nid) || a.Admin() {
		t.Fatalf("%+v", a)
	}
}
