package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// ---- 세션 (DB에는 토큰의 SHA-256만) ----

const day = 24 * 60 * 60

// Session은 세션 정보다.
type Session struct {
	UserID     int64
	Email      string
	AuthMethod string // google | passkey | recovery | tailscale
	CreatedAt  int64
	LastSeenAt int64
	ReauthAt   int64 // 마지막으로 패스키·Google로 직접 인증한 시각
	IP         string
	UserAgent  string
	IDHint     string // 목록 표시용 (토큰 해시 앞 8자 hex)
}

// SessionTimes는 세션 기간 설정이다 (일).
type SessionTimes struct {
	IdleDays, MaxDays int
}

func tokenHash(token string) []byte { return SHA256(token) }

// CreateSession은 세션을 만들고 쿠키에 넣을 원본 토큰을 돌려준다. deviceHash가 있으면 같은 사용자의
// 같은 기기 세션은 이 새 세션 하나만 남긴다.
func (db *DB) CreateSession(userID int64, method, ip, userAgent string, now int64, deviceHash string, t SessionTimes) (string, error) {
	token := RandomToken(32)
	if len(userAgent) > 300 {
		userAgent = userAgent[:300]
	}
	err := db.Tx(func(tx *sql.Tx) error {
		if deviceHash != "" {
			if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ? AND device_hash = ?", userID, deviceHash); err != nil {
				return err
			}
		}
		_, err := tx.Exec("INSERT INTO sessions (token_hash, user_id, auth_method, created_at, last_seen_at, "+
			"idle_expires_at, absolute_expires_at, reauth_at, ip, user_agent, device_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			tokenHash(token), userID, method, now, now, now+int64(t.IdleDays)*day, now+int64(t.MaxDays)*day, now, ip, userAgent, deviceHash)
		return err
	})
	return token, err
}

const touchInterval = 5 * 60

// ValidateSession은 유효하면 세션을 돌려주고 미사용 만료를 연장한다 (5분 단위로만 갱신).
func (db *DB) ValidateSession(token string, now int64, t SessionTimes) (*Session, error) {
	if len(token) < 32 || len(token) > 128 {
		return nil, ErrNotFound
	}
	h := tokenHash(token)
	var s Session
	var idleExp, absExp int64
	err := db.QueryRow("SELECT s.user_id, u.email, s.auth_method, s.created_at, s.last_seen_at, s.reauth_at, "+
		"s.idle_expires_at, s.absolute_expires_at, s.ip, s.user_agent FROM sessions s JOIN users u ON u.id = s.user_id "+
		"WHERE s.token_hash = ?", h).Scan(&s.UserID, &s.Email, &s.AuthMethod, &s.CreatedAt, &s.LastSeenAt, &s.ReauthAt,
		&idleExp, &absExp, &s.IP, &s.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.IDHint = hex.EncodeToString(h)[:8]
	if now >= idleExp || now >= absExp {
		_, _ = db.Exec("DELETE FROM sessions WHERE token_hash = ?", h)
		return nil, ErrNotFound
	}
	if now-s.LastSeenAt >= touchInterval {
		_, _ = db.Exec("UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE token_hash = ?",
			now, min(now+int64(t.IdleDays)*day, absExp), h)
		s.LastSeenAt = now
	}
	return &s, nil
}

func (db *DB) MarkReauth(token string, now int64) error {
	_, err := db.Exec("UPDATE sessions SET reauth_at = ? WHERE token_hash = ?", now, tokenHash(token))
	return err
}

func (db *DB) RevokeSession(token string) error {
	_, err := db.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash(token))
	return err
}

// RevokeSessionByHint는 그 사용자의 세션 중 해시 앞 8자가 hint인 것을 지운다.
func (db *DB) RevokeSessionByHint(userID int64, hint string) error {
	if len(hint) != 8 {
		return nil
	}
	_, err := db.Exec("DELETE FROM sessions WHERE user_id = ? AND lower(hex(substr(token_hash, 1, 4))) = ?", userID, hint)
	return err
}

func (db *DB) RevokeAllSessions(userID int64) (int64, error) {
	r, err := db.Exec("DELETE FROM sessions WHERE user_id = ?", userID)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (db *DB) ListSessions(userID, now int64) ([]Session, error) {
	rows, err := db.Query("SELECT s.token_hash, u.email, s.auth_method, s.created_at, s.last_seen_at, s.reauth_at, "+
		"s.ip, s.user_agent FROM sessions s JOIN users u ON u.id = s.user_id "+
		"WHERE s.user_id = ? AND s.idle_expires_at > ? AND s.absolute_expires_at > ? ORDER BY s.last_seen_at DESC", userID, now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		s := Session{UserID: userID}
		var h []byte
		if err := rows.Scan(&h, &s.Email, &s.AuthMethod, &s.CreatedAt, &s.LastSeenAt, &s.ReauthAt, &s.IP, &s.UserAgent); err != nil {
			return nil, err
		}
		s.IDHint = hex.EncodeToString(h)[:8]
		out = append(out, s)
	}
	return out, rows.Err()
}

func (db *DB) PurgeExpiredSessions(now int64) error {
	_, err := db.Exec("DELETE FROM sessions WHERE idle_expires_at <= ? OR absolute_expires_at <= ?", now, now)
	return err
}

// ---- 패스키 ----

// Passkey는 등록된 패스키다.
type Passkey struct {
	ID            int64
	UserID        int64
	CredentialID  []byte
	PublicKeyCOSE []byte
	SignCount     uint32
	Name          string
	Transports    string // 쉼표 구분
	CreatedAt     int64
	LastUsedAt    *int64
}

const passkeyCols = "id, user_id, credential_id, public_key_cose, sign_count, name, transports, created_at, last_used_at"

func scanPasskey(sc interface{ Scan(...any) error }) (Passkey, error) {
	var p Passkey
	var sc32 int64
	var last sql.NullInt64
	err := sc.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKeyCOSE, &sc32, &p.Name, &p.Transports, &p.CreatedAt, &last)
	p.SignCount = uint32(sc32)
	if last.Valid {
		v := last.Int64
		p.LastUsedAt = &v
	}
	return p, err
}

// ErrExists는 같은 값이 이미 있을 때다.
var ErrExists = errors.New("이미 있음")

// InsertPasskey는 같은 credentialId가 이미 있으면 ErrExists (다른 계정에 붙이는 공격 방지).
func (db *DB) InsertPasskey(p Passkey) (int64, error) {
	var id int64
	err := db.Tx(func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRow("SELECT 1 FROM passkeys WHERE credential_id = ?", p.CredentialID).Scan(&one); err == nil {
			return ErrExists
		}
		r, err := tx.Exec("INSERT INTO passkeys (user_id, credential_id, public_key_cose, sign_count, name, transports, created_at) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?)", p.UserID, p.CredentialID, p.PublicKeyCOSE, int64(p.SignCount), p.Name, p.Transports, p.CreatedAt)
		if err != nil {
			return err
		}
		id, _ = r.LastInsertId()
		return nil
	})
	return id, err
}

func FindPasskeyByCredentialID(q Q, credID []byte) (Passkey, error) {
	p, err := scanPasskey(q.QueryRowContext(bg, "SELECT "+passkeyCols+" FROM passkeys WHERE credential_id = ?", credID))
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	return p, err
}

func ListPasskeys(q Q, userID int64) ([]Passkey, error) {
	rows, err := q.QueryContext(bg, "SELECT "+passkeyCols+" FROM passkeys WHERE user_id = ? ORDER BY created_at", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func UpdatePasskeyUse(q Q, id int64, signCount uint32, now int64) error {
	_, err := q.ExecContext(bg, "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?", int64(signCount), now, id)
	return err
}

func DeletePasskey(q Q, userID, id int64) (bool, error) {
	r, err := q.ExecContext(bg, "DELETE FROM passkeys WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

func RenamePasskey(q Q, userID, id int64, name string) (bool, error) {
	r, err := q.ExecContext(bg, "UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?", name, id, userID)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

// ---- 역할과 권한 ----

// Role은 역할이다.
type Role int

const (
	RoleApp Role = iota
	RoleOperator
	RoleAdmin
)

func (r Role) String() string {
	switch r {
	case RoleAdmin:
		return "admin"
	case RoleOperator:
		return "operator"
	}
	return "app"
}

// ParseRole은 역할 이름이다. 모르는 값은 false.
func ParseRole(s string) (Role, bool) {
	switch s {
	case "admin":
		return RoleAdmin, true
	case "operator":
		return RoleOperator, true
	case "app":
		return RoleApp, true
	}
	return RoleApp, false
}

// Access는 역할과 서버·앱별 권한이다.
type Access struct {
	Role     Role
	Nodes    map[int64]bool // operator: 허락된 서버
	Services map[int64]bool // 따로 허락된 앱 (모든 역할)
	// Logins는 일반 사용자의 서버 계정이다 (서버 id → 리눅스 계정). 그 계정으로 들어가는 일만 되고
	// 서버 관리 화면은 볼 수 없다. 역할 app에만 있다.
	Logins map[int64]string
}

// CanEnter: 서버에 들어갈 수 있는 사람인가 (운영자 이상, 또는 서버 계정이 있는 일반 사용자)
func (a Access) CanEnter() bool { return a.AtLeastOperator() || len(a.Logins) > 0 }

func (a Access) Admin() bool           { return a.Role == RoleAdmin }
func (a Access) AtLeastOperator() bool { return a.Role != RoleApp }
func (a Access) Node(nodeID int64) bool {
	return a.Admin() || (a.Role == RoleOperator && a.Nodes[nodeID])
}

// Service: 따로 허락됐거나, operator이고 그 서비스가 허락된 서버에서 돈다.
func (a Access) Service(serviceID int64, nodeID *int64) bool {
	if a.Admin() || a.Services[serviceID] {
		return true
	}
	return a.Role == RoleOperator && nodeID != nil && a.Nodes[*nodeID]
}

// SortedIDs는 id 목록을 정렬해 돌려준다.
func SortedIDs(m map[int64]bool) []int64 {
	out := make([]int64, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// LoadAccess는 사용자의 권한이다. 없는 사용자는 아무 권한 없음 (app + 빈 목록).
func LoadAccess(q Q, userID int64) (Access, error) {
	a := Access{Role: RoleApp, Nodes: map[int64]bool{}, Services: map[int64]bool{}, Logins: map[int64]string{}}
	var role string
	if err := q.QueryRowContext(bg, "SELECT role FROM users WHERE id = ?", userID).Scan(&role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return a, nil
		}
		return a, err
	}
	a.Role, _ = ParseRole(role) // 모르는 값은 가장 좁은 권한
	rows, err := q.QueryContext(bg, "SELECT kind, target_id FROM user_grants WHERE user_id = ?", userID)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var id int64
		if err := rows.Scan(&kind, &id); err != nil {
			return a, err
		}
		switch kind {
		case "node":
			a.Nodes[id] = true
		case "service":
			a.Services[id] = true
		}
	}
	if err := rows.Err(); err != nil {
		return a, err
	}
	if a.Role != RoleApp {
		return a, nil
	}
	lr, err := q.QueryContext(bg, "SELECT node_id, account FROM user_logins WHERE user_id = ?", userID)
	if err != nil {
		return a, err
	}
	defer lr.Close()
	for lr.Next() {
		var id int64
		var account string
		if err := lr.Scan(&id, &account); err != nil {
			return a, err
		}
		a.Logins[id] = account
	}
	return a, lr.Err()
}

// SetLogins는 일반 사용자의 서버 계정을 통째로 바꾼다 (역할이 app이 아니면 비운다 — SetAccess 뒤에 부른다).
func SetLogins(tx *sql.Tx, userID int64, logins map[int64]string) error {
	if _, err := tx.Exec("DELETE FROM user_logins WHERE user_id = ?", userID); err != nil {
		return err
	}
	var role string
	if err := tx.QueryRow("SELECT role FROM users WHERE id = ?", userID).Scan(&role); err != nil || role != RoleApp.String() {
		return err
	}
	for node, account := range logins {
		if _, err := tx.Exec("INSERT INTO user_logins (user_id, node_id, account) VALUES (?, ?, ?)", userID, node, account); err != nil {
			return err
		}
	}
	return nil
}

// SetAccess는 역할과 권한을 통째로 바꾼다 (admin이면 목록은 비운다).
func SetAccess(tx *sql.Tx, userID int64, role Role, nodes, services []int64) error {
	if role != RoleApp { // 서버 계정은 일반 사용자에게만
		if _, err := tx.Exec("DELETE FROM user_logins WHERE user_id = ?", userID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE users SET role = ? WHERE id = ?", role.String(), userID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM user_grants WHERE user_id = ?", userID); err != nil {
		return err
	}
	add := func(kind string, id int64) error {
		_, err := tx.Exec("INSERT OR IGNORE INTO user_grants (user_id, kind, target_id) VALUES (?, ?, ?)", userID, kind, id)
		return err
	}
	if role != RoleAdmin {
		if role == RoleOperator {
			for _, id := range nodes {
				if err := add("node", id); err != nil {
					return err
				}
			}
		}
		for _, id := range services {
			if err := add("service", id); err != nil {
				return err
			}
		}
	}
	return nil
}

// CountAdmins는 실제로 들어올 수 있는 관리자 수다 (패스키가 있거나 초대로 허용됨).
func CountAdmins(q Q) (int, error) {
	var n int
	err := q.QueryRowContext(bg, "SELECT count(*) FROM users u WHERE u.role = 'admin' AND (u.allowed = 1 OR "+
		"EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id = u.id))").Scan(&n)
	return n, err
}

// UserSummary는 사용자 관리 화면의 한 줄이다.
type UserSummary struct {
	ID          int64
	Email       string
	Access      Access
	CreatedAt   int64
	LastLoginAt *int64
	Passkeys    int
}

func ListUsers(q Q) ([]UserSummary, error) {
	rows, err := q.QueryContext(bg, "SELECT u.id, u.email, u.created_at, u.last_login_at, "+
		"(SELECT count(*) FROM passkeys p WHERE p.user_id = u.id) FROM users u ORDER BY u.id")
	if err != nil {
		return nil, err
	}
	var out []UserSummary
	for rows.Next() {
		var u UserSummary
		var last sql.NullInt64
		if err := rows.Scan(&u.ID, &u.Email, &u.CreatedAt, &last, &u.Passkeys); err != nil {
			rows.Close()
			return nil, err
		}
		if last.Valid {
			v := last.Int64
			u.LastLoginAt = &v
		}
		out = append(out, u)
	}
	rows.Close()
	for i := range out {
		if out[i].Access, err = LoadAccess(q, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func DeleteUser(q Q, userID int64) (bool, error) {
	r, err := q.ExecContext(bg, "DELETE FROM users WHERE id = ?", userID)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

// ---- 초대 ----

// InviteAccess는 초대로 들어온 사람의 역할과 권한이다 (기본: 관리자 — CLI로 만드는 첫 초대).
type InviteAccess struct {
	Role            Role
	Nodes, Services []int64
}

// Invite는 만든 초대다 (Token 평문은 만들 때만).
type Invite struct {
	Token     string
	Email     string
	ExpiresAt int64
}

func CreateInvite(q Q, email string, createdBy *int64, ttl int, now int64, acc InviteAccess) (Invite, error) {
	inv := Invite{Token: RandomToken(32), Email: lower(email), ExpiresAt: now + int64(ttl)}
	g := struct {
		Nodes    []int64 `json:"nodes"`
		Services []int64 `json:"services"`
	}{nonNil(acc.Nodes), nonNil(acc.Services)}
	gb, _ := json.Marshal(g)
	_, err := q.ExecContext(bg, "INSERT INTO invites (token_hash, email, created_by, created_at, expires_at, role, grants) "+
		"VALUES (?, ?, ?, ?, ?, ?, ?)", SHA256(inv.Token), inv.Email, nullInt(createdBy), now, inv.ExpiresAt, acc.Role.String(), string(gb))
	return inv, err
}

func nonNil(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}

// InviteAccessOf는 초대에 담긴 역할과 권한이다 (사용 여부와 관계없이).
func InviteAccessOf(q Q, token string) (InviteAccess, error) {
	var role, grants string
	err := q.QueryRowContext(bg, "SELECT role, grants FROM invites WHERE token_hash = ?", SHA256(token)).Scan(&role, &grants)
	if errors.Is(err, sql.ErrNoRows) {
		return InviteAccess{}, ErrNotFound
	}
	if err != nil {
		return InviteAccess{}, err
	}
	a := InviteAccess{}
	a.Role, _ = ParseRole(role)
	var g struct {
		Nodes    []json.Number `json:"nodes"`
		Services []json.Number `json:"services"`
	}
	if json.Unmarshal([]byte(grants), &g) == nil {
		for _, n := range g.Nodes {
			if v, err := n.Int64(); err == nil {
				a.Nodes = append(a.Nodes, v)
			}
		}
		for _, n := range g.Services {
			if v, err := n.Int64(); err == nil {
				a.Services = append(a.Services, v)
			}
		}
	}
	return a, nil
}

// PeekInvite는 유효한(미사용·미만료) 초대의 이메일이다. 소모하지 않는다.
func PeekInvite(q Q, token string, now int64) (string, error) {
	if len(token) < 32 || len(token) > 128 {
		return "", ErrNotFound
	}
	var email string
	err := q.QueryRowContext(bg, "SELECT email FROM invites WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
		SHA256(token), now).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return email, err
}

// ConsumeInvite는 초대를 소모한다. 동시에 두 번 써도 한 번만 성공한다.
func ConsumeInvite(q Q, token string, now int64) (bool, error) {
	r, err := q.ExecContext(bg, "UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
		now, SHA256(token), now)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n == 1, nil
}

// ---- 복구 코드 ----

// RecoveryCodeCount는 사용자당 복구 코드 수다.
const RecoveryCodeCount = 10

// 0/o, 1/l/i 처럼 헷갈리는 글자를 뺀 31자
const recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
const recoveryCodeLen = 12

// NormalizeRecoveryCode는 비교용 정규화다 (소문자, 알파벳 밖 글자 제거).
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(code) {
		if strings.ContainsRune(recoveryAlphabet, c) {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// GenerateRecoveryCodes는 새 코드 묶음을 만들고(기존 코드는 모두 무효) 원문을 돌려준다.
// 형식: xxxx-xxxx-xxxx (31자 알파벳, 약 59비트)
func (db *DB) GenerateRecoveryCodes(userID, now int64) ([]string, error) {
	var codes []string
	for len(codes) < RecoveryCodeCount {
		var c []byte
		for len(c) < recoveryCodeLen {
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			for _, x := range b {
				if x < 248 && len(c) < recoveryCodeLen { // 248 = 31*8 미만만 써서 치우침 없이
					c = append(c, recoveryAlphabet[int(x)%len(recoveryAlphabet)])
				}
			}
		}
		s := string(c)
		codes = append(codes, s[:4]+"-"+s[4:8]+"-"+s[8:12])
	}
	err := db.Tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM recovery_codes WHERE user_id = ?", userID); err != nil {
			return err
		}
		for _, c := range codes {
			if _, err := tx.Exec("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
				userID, SHA256(NormalizeRecoveryCode(c)), now); err != nil {
				return err
			}
		}
		return nil
	})
	return codes, err
}

// UseRecoveryCode는 코드를 쓰고 그 사용자 id를 돌려준다. 없거나 이미 쓴 코드면 ErrNotFound.
func (db *DB) UseRecoveryCode(code string, now int64) (int64, error) {
	n := NormalizeRecoveryCode(code)
	if len(n) != recoveryCodeLen {
		return 0, ErrNotFound
	}
	var userID int64
	err := db.Tx(func(tx *sql.Tx) error {
		var id int64
		err := tx.QueryRow("SELECT id, user_id FROM recovery_codes WHERE code_hash = ? AND used_at IS NULL", SHA256(n)).Scan(&id, &userID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		r, err := tx.Exec("UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL", now, id)
		if err != nil {
			return err
		}
		if c, _ := r.RowsAffected(); c != 1 {
			return ErrNotFound
		}
		return nil
	})
	return userID, err
}

// RecoveryStatus는 남은 코드 수와 만든 시각(0 = 만든 적 없음)이다.
func RecoveryStatus(q Q, userID int64) (remaining int, createdAt int64, err error) {
	err = q.QueryRowContext(bg, "SELECT count(*) FILTER (WHERE used_at IS NULL), coalesce(max(created_at), 0) "+
		"FROM recovery_codes WHERE user_id = ?", userID).Scan(&remaining, &createdAt)
	return
}

// DeviceHash는 기기 쿠키 원문의 SHA-256 hex다 (원문은 저장하지 않는다).
func DeviceHash(device string) string {
	h := sha256.Sum256([]byte(device))
	return hex.EncodeToString(h[:])
}
