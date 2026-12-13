package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Hub 백업: DB 전체(VACUUM INTO) + 설정 파일 원문을 SQLite 파일 하나에 담는다 (형식은 C++ Hub와 같다:
// 표 douve_backup, format douve-backup-1). 비밀(세션 해시·텔레그램 토큰·Agent 키)이 들어 있으니 권한 600.

func sqlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func removeDB(p string) {
	for _, sfx := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(p + sfx)
	}
}

// openRaw는 마이그레이션 없이 연다 (백업 파일 안 표를 다룰 때).
func openRaw(path string) (*sql.DB, error) {
	d, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err == nil {
		d.SetMaxOpenConns(1)
	}
	return d, err
}

// WriteBackup: outPath가 이미 있으면 실패.
func (db *DB) WriteBackup(configPath, outPath, version string, now int64) error {
	if _, err := os.Stat(outPath); err == nil {
		return errors.New("이미 있는 파일입니다: " + outPath)
	}
	tmp := outPath + ".partial"
	removeDB(tmp)
	fail := func(err error) error {
		removeDB(tmp)
		return fmt.Errorf("백업 실패: %w", err)
	}
	old := syscall.Umask(0o077) // 만들기 전에 권한부터 좁힌다 (비밀이 들어 있음)
	_, err := db.Exec("VACUUM INTO " + sqlQuote(tmp))
	syscall.Umask(old)
	if err != nil {
		return fail(err)
	}
	b, err := openRaw(tmp)
	if err != nil {
		return fail(err)
	}
	err = func() error {
		defer b.Close()
		var schema int
		if err := b.QueryRow("PRAGMA user_version").Scan(&schema); err != nil {
			return err
		}
		if _, err := b.Exec("CREATE TABLE douve_backup (key TEXT PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
			return err
		}
		kv := [][2]string{{"format", "douve-backup-1"}, {"version", version}, {"created_at", strconv.FormatInt(now, 10)},
			{"schema", strconv.Itoa(schema)}}
		if configPath != "" {
			c, _ := os.ReadFile(configPath)
			kv = append(kv, [2]string{"hub.json", string(c)})
		}
		for _, x := range kv {
			if _, err := b.Exec("INSERT INTO douve_backup (key, value) VALUES (?, ?)", x[0], x[1]); err != nil {
				return err
			}
		}
		_, err := b.Exec("PRAGMA journal_mode = DELETE") // 파일 하나로 (WAL 파일 남기지 않음)
		return err
	}()
	if err != nil {
		return fail(err)
	}
	_ = os.Remove(tmp + "-wal")
	_ = os.Remove(tmp + "-shm")
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, outPath); err != nil {
		return fail(err)
	}
	return nil
}

type BackupInfo struct {
	Config    string // hub.json 원문 (없을 수 있음)
	Version   string
	CreatedAt int64
	Schema    int
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// ReadBackupInfo는 백업 파일을 읽는다 (원본은 건드리지 않는다). 이름을 바꾸기 전(Moat) 백업도 읽는다.
func ReadBackupInfo(path string) (BackupInfo, error) {
	var info BackupInfo
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		return info, errors.New("백업 파일이 없습니다: " + path)
	}
	tmp := path + ".inspect"
	defer removeDB(tmp)
	if err := copyFile(path, tmp); err != nil {
		return info, fmt.Errorf("백업 파일을 읽을 수 없습니다: %w", err)
	}
	b, err := openRaw(tmp)
	if err != nil {
		return info, fmt.Errorf("백업 파일을 읽을 수 없습니다: %w", err)
	}
	defer b.Close()
	table := "douve_backup"
	var t string
	if b.QueryRow("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('douve_backup', 'moat_backup') ORDER BY name LIMIT 1").Scan(&t) == nil {
		table = t
	}
	rows, err := b.Query("SELECT key, value FROM " + table)
	if err != nil {
		return info, errors.New("Douve 백업 파일이 아닙니다")
	}
	defer rows.Close()
	ok := false
	for rows.Next() {
		var k, v string
		rows.Scan(&k, &v)
		switch k {
		case "format":
			ok = v == "douve-backup-1" || v == "moat-backup-1"
		case "hub.json":
			info.Config = v
		case "version":
			info.Version = v
		case "created_at":
			info.CreatedAt, _ = strconv.ParseInt(v, 10, 64)
		case "schema":
			info.Schema, _ = strconv.Atoi(v)
		}
	}
	if !ok {
		return info, errors.New("Douve 백업 파일이 아닙니다")
	}
	return info, nil
}

// RestoreDatabase는 백업을 DB 경로에 복원한다: 기존 DB·WAL을 <db>.before-restore-<시각>으로 옮기고 백업을
// 복사(백업 표 제거). Hub가 꺼져 있어야 한다.
func RestoreDatabase(backupPath, dbPath string, now int64) error {
	staged := dbPath + ".restoring"
	fail := func(err error) error {
		removeDB(staged)
		return fmt.Errorf("복원 실패: %w", err)
	}
	_ = os.MkdirAll(filepath.Dir(dbPath), 0o700)
	if err := copyFile(backupPath, staged); err != nil {
		return fail(err)
	}
	b, err := Open(staged) // 이 douve-hub보다 새 스키마면 여기서 실패
	if err != nil {
		return fail(err)
	}
	for _, q := range []string{"DROP TABLE IF EXISTS douve_backup", "DROP TABLE IF EXISTS moat_backup", "PRAGMA wal_checkpoint(TRUNCATE)"} {
		if _, err := b.Exec(q); err != nil {
			b.Close()
			return fail(err)
		}
	}
	b.Close()
	_ = os.Remove(staged + "-wal")
	_ = os.Remove(staged + "-shm")
	if _, err := os.Stat(dbPath); err == nil {
		keep := dbPath + ".before-restore-" + strconv.FormatInt(now, 10)
		if err := os.Rename(dbPath, keep); err != nil {
			return fail(err)
		}
		for _, sfx := range []string{"-wal", "-shm"} {
			if _, err := os.Stat(dbPath + sfx); err == nil {
				_ = os.Rename(dbPath+sfx, keep+sfx)
			}
		}
	}
	// 원래 DB 파일 소유자(DynamicUser)에 맞춘다 — 디렉터리 소유자를 따른다
	if st, err := os.Stat(filepath.Dir(dbPath)); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(staged, int(sys.Uid), int(sys.Gid))
		}
	}
	_ = os.Chmod(staged, 0o600)
	if err := os.Rename(staged, dbPath); err != nil {
		return fail(err)
	}
	return nil
}

// DailyBackup은 dir/auto-YYYYMMDD.db 하루 하나, 최근 keep개만 남긴다. 만들었으면 경로.
func (db *DB) DailyBackup(configPath, dir, version string, now int64, keep int) (string, error) {
	_ = os.MkdirAll(dir, 0o700)
	_ = os.Chmod(dir, 0o700)
	p := filepath.Join(dir, "auto-"+time.Unix(now, 0).UTC().Format("20060102")+".db")
	made := ""
	if _, err := os.Stat(p); err != nil {
		if err := db.WriteBackup(configPath, p, version, now); err != nil {
			return "", err
		}
		made = p
	}
	entries, _ := os.ReadDir(dir)
	var autos []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "auto-") && len(n) == 16 && strings.HasSuffix(n, ".db") {
			autos = append(autos, filepath.Join(dir, n))
		}
	}
	sort.Strings(autos)
	for i := 0; i+keep < len(autos); i++ {
		_ = os.Remove(autos[i])
	}
	return made, nil
}
