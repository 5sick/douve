package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strconv"
)

// User는 사용자다.
type User struct {
	ID        int64
	Email     string
	CreatedAt int64
}

// FindOrCreateUser는 이메일(소문자)로 사용자를 찾거나 새로 만든다.
func FindOrCreateUser(q Q, email string, now int64) (User, error) {
	if u, err := FindUserByEmail(q, email); err == nil {
		return u, nil
	} else if !errors.Is(err, ErrNotFound) {
		return User{}, err
	}
	r, err := q.ExecContext(bg, "INSERT INTO users (email, created_at) VALUES (?, ?)", email, now)
	if err != nil {
		return User{}, err
	}
	id, _ := r.LastInsertId()
	return User{id, email, now}, nil
}

func scanUser(row *sql.Row) (User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Email, &u.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return u, ErrNotFound
		}
		return u, err
	}
	return u, nil
}

func FindUserByID(q Q, id int64) (User, error) {
	return scanUser(q.QueryRowContext(bg, "SELECT id, email, created_at FROM users WHERE id = ?", id))
}

func FindUserByEmail(q Q, email string) (User, error) {
	return scanUser(q.QueryRowContext(bg, "SELECT id, email, created_at FROM users WHERE email = ?", email))
}

func TouchUserLogin(q Q, userID, now int64) error {
	_, err := q.ExecContext(bg, "UPDATE users SET last_login_at = ? WHERE id = ?", now, userID)
	return err
}

func CountPasskeys(q Q, userID int64) (int64, error) {
	var n int64
	err := q.QueryRowContext(bg, "SELECT count(*) FROM passkeys WHERE user_id = ?", userID).Scan(&n)
	return n, err
}

func SetUserAllowed(q Q, userID int64, allowed bool) error {
	v := 0
	if allowed {
		v = 1
	}
	_, err := q.ExecContext(bg, "UPDATE users SET allowed = ? WHERE id = ?", v, userID)
	return err
}

func UserAllowed(q Q, email string) bool {
	var v int64
	err := q.QueryRowContext(bg, "SELECT allowed FROM users WHERE email = ?", email).Scan(&v)
	return err == nil && v != 0
}

// ---- pending: 1회용 임시 값 (OIDC state, WebAuthn challenge) ----

// PutPending은 값을 저장하고 id를 돌려준다.
func PutPending(q Q, kind, payload string, ttl int, now int64) (string, error) {
	id := RandomToken(24)
	_, err := q.ExecContext(bg, "INSERT INTO pending (id, kind, payload, expires_at) VALUES (?, ?, ?, ?)",
		id, kind, payload, now+int64(ttl))
	return id, err
}

// TakePending은 꺼내면서 지운다 (재사용 불가). 없거나 만료면 ErrNotFound.
func (db *DB) TakePending(id, kind string, now int64) (string, error) {
	var payload string
	var expires int64
	err := db.Tx(func(tx *sql.Tx) error {
		err := tx.QueryRow("SELECT payload, expires_at FROM pending WHERE id = ? AND kind = ?", id, kind).Scan(&payload, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM pending WHERE id = ?", id)
		return err
	})
	if err != nil {
		return "", err
	}
	if expires < now {
		return "", ErrNotFound
	}
	return payload, nil
}

func PurgeExpiredPending(q Q, now int64) error {
	_, err := q.ExecContext(bg, "DELETE FROM pending WHERE expires_at < ?", now)
	return err
}

// ---- settings (웹에서 바꾸는 값) ----

func GetSetting(q Q, key string) (string, bool) {
	var v string
	if err := q.QueryRowContext(bg, "SELECT value FROM settings WHERE key = ?", key).Scan(&v); err != nil {
		return "", false
	}
	return v, true
}

func PutSetting(q Q, key, value string, now int64) error {
	_, err := q.ExecContext(bg, "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "+
		"ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at", key, value, now)
	return err
}

func DeleteSetting(q Q, key string) error {
	_, err := q.ExecContext(bg, "DELETE FROM settings WHERE key = ?", key)
	return err
}

// ---- 감사 기록 해시 체인 ----

// AuditRow는 감사 기록 한 줄이다.
type AuditRow struct {
	ID, TS int64
	UserID *int64
	Event  string
	IP     string
	Detail string
	Hash   []byte
}

// AuditHash는 이 행의 체인 해시다 (prev: 이전 행 hash, 첫 행은 32바이트 0). C++ auditHash와 같다:
// SHA-256("douve-audit-v1" + 길이:값 …)
func AuditHash(prev []byte, r AuditRow) []byte {
	var m bytes.Buffer
	m.WriteString("douve-audit-v1")
	field := func(v string) {
		m.WriteString(strconv.Itoa(len(v)))
		m.WriteByte(':')
		m.WriteString(v)
	}
	field(string(prev))
	field(strconv.FormatInt(r.ID, 10))
	field(strconv.FormatInt(r.TS, 10))
	if r.UserID != nil {
		field(strconv.FormatInt(*r.UserID, 10))
	} else {
		field("")
	}
	field(r.Event)
	field(r.IP)
	field(r.Detail)
	h := sha256.Sum256(m.Bytes())
	return h[:]
}

const auditCols = "id, ts, user_id, event, ip, detail, hash"

func scanAudit(rows *sql.Rows) (AuditRow, error) {
	var r AuditRow
	var uid sql.NullInt64
	err := rows.Scan(&r.ID, &r.TS, &uid, &r.Event, &r.IP, &r.Detail, &r.Hash)
	if uid.Valid {
		v := uid.Int64
		r.UserID = &v
	}
	return r, err
}

// backfill은 해시가 없는 행(체인 도입 전·이전 버전이 쓴 행)에 차례로 해시를 채운다.
func backfill(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT " + auditCols + " FROM audit_log ORDER BY id")
	if err != nil {
		return err
	}
	prev := make([]byte, 32)
	type upd struct {
		id int64
		h  []byte
	}
	var ups []upd
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			rows.Close()
			return err
		}
		if len(r.Hash) == 0 {
			r.Hash = AuditHash(prev, r)
			ups = append(ups, upd{r.ID, r.Hash})
		}
		prev = r.Hash
	}
	rows.Close()
	for _, u := range ups {
		if _, err := tx.Exec("UPDATE audit_log SET hash = ? WHERE id = ?", u.h, u.id); err != nil {
			return err
		}
	}
	return nil
}

// SealAuditLog는 체인 도입 전 기록에 해시를 채운다 (Hub 시작 때 한 번).
func (db *DB) SealAuditLog() error { return db.Tx(backfill) }

// Audit는 감사 기록을 남긴다. 쓰기 잠금(BEGIN IMMEDIATE) 안에서 이전 해시를 읽어 체인이 갈라지지
// 않게 한다 (CLI 같은 다른 프로세스와 동시에 써도).
func (db *DB) Audit(userID *int64, event, ip, detail string, now int64) error {
	return db.Tx(func(tx *sql.Tx) error { return AuditTx(tx, userID, event, ip, detail, now) })
}

// AuditTx는 이미 열린 트랜잭션 안에서 감사 기록을 남긴다.
func AuditTx(tx *sql.Tx, userID *int64, event, ip, detail string, now int64) error {
	prev := make([]byte, 32)
	var null bool
	var h []byte
	err := tx.QueryRow("SELECT hash IS NULL, hash FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&null, &h)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case null:
		if err := backfill(tx); err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&prev); err != nil {
			return err
		}
	default:
		prev = h
	}
	res, err := tx.Exec("INSERT INTO audit_log (ts, user_id, event, ip, detail) VALUES (?, ?, ?, ?, ?)",
		now, nullInt(userID), event, ip, detail)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	r := AuditRow{ID: id, TS: now, UserID: userID, Event: event, IP: ip, Detail: detail}
	_, err = tx.Exec("UPDATE audit_log SET hash = ? WHERE id = ?", AuditHash(prev, r), id)
	return err
}

// AuditCheck는 체인 확인 결과다.
type AuditCheck struct {
	OK       bool
	Rows     int64
	BrokenAt int64  // 처음 맞지 않는 행 id
	Head     []byte // 마지막 행 hash
}

// VerifyAuditChain은 처음부터 체인을 다시 계산해 확인한다.
func VerifyAuditChain(q Q) (AuditCheck, error) {
	c := AuditCheck{OK: true}
	prev := make([]byte, 32)
	rows, err := q.QueryContext(bg, "SELECT "+auditCols+" FROM audit_log ORDER BY id")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			return c, err
		}
		c.Rows++
		if len(r.Hash) == 0 || !bytes.Equal(AuditHash(prev, r), r.Hash) {
			c.OK = false
			c.BrokenAt = r.ID
			break
		}
		prev = r.Hash
	}
	c.Head = prev
	return c, rows.Err()
}

// AuditRowsAfter는 id > afterID인 행들이다 (내보내기, 최대 limit개).
func AuditRowsAfter(q Q, afterID int64, limit int) ([]AuditRow, error) {
	rows, err := q.QueryContext(bg, "SELECT "+auditCols+" FROM audit_log WHERE id > ? ORDER BY id LIMIT ?", afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		r, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AuditHashAt은 id <= afterID인 마지막 행의 hash다 (없으면 32바이트 0).
func AuditHashAt(q Q, afterID int64) []byte {
	var h []byte
	if err := q.QueryRowContext(bg, "SELECT hash FROM audit_log WHERE id <= ? ORDER BY id DESC LIMIT 1", afterID).Scan(&h); err != nil || len(h) == 0 {
		return make([]byte, 32)
	}
	return h
}
