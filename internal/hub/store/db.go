// Package store는 Hub의 SQLite 저장소다. 스키마·SQL은 C++ Hub(hub/src/store)와 같아서, 두 Hub가 같은
// DB 파일을 번갈아 열 수 있다. 시간은 모두 유닉스 초이며 호출자가 넘긴다 (시험하기 쉽게).
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	_ "modernc.org/sqlite" // 순수 Go SQLite (정적 빌드)
)

// DB는 SQLite 연결 하나다. 개인 서버 규모에서는 연결 하나면 충분하고, 쓰기 순서가 한 줄로 정해진다
// (C++ Hub와 같은 방식).
type DB struct {
	*sql.DB
}

// Q는 *sql.DB와 *sql.Tx 둘 다 받는 질의 인터페이스다.
type Q interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

var bg = context.Background()

// Open은 DB를 열고 마이그레이션한다. path가 ":memory:"면 메모리 DB.
func Open(path string) (*DB, error) {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"
	if path == ":memory:" {
		dsn = "file::memory:?_pragma=foreign_keys(1)&_txlock=immediate"
	} else {
		dsn += "&_pragma=journal_mode(WAL)"
	}
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("DB 열기 실패 (%s): %w", path, err)
	}
	d.SetMaxOpenConns(1)
	d.SetMaxIdleConns(1)
	d.SetConnMaxLifetime(0)
	db := &DB{d}
	if err := d.Ping(); err != nil {
		d.Close()
		return nil, fmt.Errorf("DB 열기 실패 (%s): %w", path, err)
	}
	if err := db.migrate(); err != nil {
		d.Close()
		return nil, err
	}
	return db, nil
}

// SchemaVersion은 PRAGMA user_version이다.
func (db *DB) SchemaVersion() (int, error) {
	var v int
	err := db.QueryRow("PRAGMA user_version").Scan(&v)
	return v, err
}

// LatestSchema는 이 Hub가 아는 마지막 스키마 버전이다.
func LatestSchema() int { return len(migrations) }

func (db *DB) migrate() error {
	cur, err := db.SchemaVersion()
	if err != nil {
		return err
	}
	if cur > len(migrations) {
		return fmt.Errorf("DB 스키마(v%d)가 이 douve-hub보다 새 버전입니다", cur)
	}
	for v := cur; v < len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			tx.Rollback()
			return fmt.Errorf("마이그레이션 v%d 실패: %w", v+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Tx는 fn을 트랜잭션(BEGIN IMMEDIATE) 안에서 실행한다. fn이 오류를 돌려주면 되돌린다.
func (db *DB) Tx(fn func(tx *sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// RandomToken은 n바이트 난수의 base64url(패딩 없음)이다 (C++ randomToken과 같은 형식).
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SHA256은 SHA-256 바이트다.
func SHA256(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// ErrNotFound는 찾는 행이 없을 때다.
var ErrNotFound = errors.New("없음")

func nullInt(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func lower(s string) string { return strings.ToLower(s) }
