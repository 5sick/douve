package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C++ hub/tests/recovery_test.cc의 백업 시험을 옮긴 것 + C++ Hub와 백업 형식 호환

func open(t *testing.T, p string) *DB {
	db, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestBackupRoundtrip(t *testing.T) {
	dir := t.TempDir()
	dbPath, cfgPath := filepath.Join(dir, "hub.db"), filepath.Join(dir, "hub.json")
	os.WriteFile(cfgPath, []byte(`{"public_url":"https://douve.example.com"}`), 0o600)
	db := open(t, dbPath)
	FindOrCreateUser(db, "keep@x.com", 1)
	out := filepath.Join(dir, "b1.db")
	if err := db.WriteBackup(cfgPath, out, "v1", 500); err != nil {
		t.Fatal(err)
	}
	if db.WriteBackup(cfgPath, out, "v1", 500) == nil {
		t.Fatal("덮어씀")
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	info, err := ReadBackupInfo(out)
	if err != nil || info.Version != "v1" || info.CreatedAt != 500 || !strings.Contains(info.Config, "douve.example.com") || info.Schema != LatestSchema() {
		t.Fatal(info, err)
	}
	if _, err := os.Stat(out + "-wal"); err == nil {
		t.Fatal("WAL 남음")
	}
	FindOrCreateUser(db, "later@x.com", 2) // 백업 뒤에 바뀐 내용은 복원하면 사라진다
	db.Close()
	if err := RestoreDatabase(out, dbPath, 600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbPath + ".before-restore-600"); err != nil {
		t.Fatal("이전 DB 보관")
	}
	db = open(t, dbPath)
	if _, err := FindUserByEmail(db, "keep@x.com"); err != nil {
		t.Fatal("keep")
	}
	if _, err := FindUserByEmail(db, "later@x.com"); !errors.Is(err, ErrNotFound) {
		t.Fatal("later")
	}
	var n int
	db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'douve_backup'").Scan(&n)
	if n != 0 {
		t.Fatal("백업 표 남음")
	}
	os.WriteFile(filepath.Join(dir, "junk.db"), []byte("not sqlite"), 0o600)
	if _, err := ReadBackupInfo(filepath.Join(dir, "junk.db")); err == nil {
		t.Fatal("junk")
	}
	bdir := filepath.Join(dir, "backups")
	for d := int64(0); d < 5; d++ {
		if made, err := db.DailyBackup(cfgPath, bdir, "v1", 1700000000+d*86400, 3); err != nil || made == "" {
			t.Fatal(made, err)
		}
	}
	if made, _ := db.DailyBackup(cfgPath, bdir, "v1", 1700000000+4*86400+60, 3); made != "" {
		t.Fatal("하루 하나")
	}
	if e, _ := os.ReadDir(bdir); len(e) != 3 {
		t.Fatal(len(e))
	}
	db.Close()
}

func TestBackupReadsOldMoatFormat(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.db")
	b := open(t, old)
	FindOrCreateUser(b, "keep@x.com", 1)
	b.Exec("CREATE TABLE moat_backup (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
	b.Exec("INSERT INTO moat_backup VALUES ('format','moat-backup-1'),('version','v0.1.0'),('created_at','42'),('hub.json','{}')")
	b.Exec("PRAGMA journal_mode = DELETE")
	b.Close()
	if info, err := ReadBackupInfo(old); err != nil || info.Version != "v0.1.0" || info.CreatedAt != 42 {
		t.Fatal(info, err)
	}
	dbPath := filepath.Join(dir, "hub.db")
	if err := RestoreDatabase(old, dbPath, 7); err != nil {
		t.Fatal(err)
	}
	db := open(t, dbPath)
	defer db.Close()
	var n int
	db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name IN ('moat_backup','douve_backup')").Scan(&n)
	if _, err := FindUserByEmail(db, "keep@x.com"); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
