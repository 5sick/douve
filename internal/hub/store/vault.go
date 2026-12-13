package store

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
)

// 앱(docker compose)·비밀값 보관함 저장소 (C++ store/vault와 같다).
//
//	app_reports: Agent가 보고한 compose 앱과 비밀값 찾기 결과 (값 없이 가린 미리보기만), 보관함 공개키
//	secrets:     비밀값. 그 서버 Agent의 보관함 키(X25519)로 암호화된 것만 — Hub는 풀 수 없다.
//	             브라우저(직접 넣기)나 Agent(가져오기)가 암호화해서 보낸다.

type AppReport struct {
	NodeID      int64
	Apps        []any
	VaultPubkey string
	Error       string
	At          int64
}

var secretNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidSecretName: 소문자·숫자·._- (64자). Agent apps.ValidName과 같다.
func ValidSecretName(n string) bool { return secretNameRe.MatchString(n) }

func b64url(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidSecretBox: 1 + 32 + 12 + 16(태그) = 61바이트 이상 → base64url 82자 이상, 값 16KB면 약 22KB
func ValidSecretBox(box string) bool { return len(box) >= 82 && len(box) <= 24000 && b64url(box) }

// ValidVaultPubkey: base64url 32바이트
func ValidVaultPubkey(k string) bool {
	if len(k) != 43 || !b64url(k) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(k)
	return err == nil && len(b) == 32
}

func clipStr(m map[string]any, k string, n int) string {
	s, _ := m[k].(string)
	return Clip(s, n)
}

func clipStrings(v any, maxItems, maxLen int) []string {
	out := []string{}
	a, _ := v.([]any)
	for _, x := range a {
		if s, ok := x.(string); ok && len(out) < maxItems {
			out = append(out, Clip(s, maxLen))
		}
	}
	return out
}

func intOf(v any) int {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0
	}
	return int(f)
}

// cleanApp: Agent가 보낸 앱 하나 → 저장할 형태 (모르는 필드는 버린다)
var appOwnerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

var quadletUnitRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,120}\.service$`)

func cleanApp(a map[string]any) map[string]any {
	v := map[string]any{"name": clipStr(a, "name", 64), "dir": clipStr(a, "dir", 300), "files": clipStrings(a["files"], 10, 300),
		"services": clipStrings(a["services"], 50, 64), "running": intOf(a["running"]), "total": intOf(a["total"])}
	if _, has := a["error"]; has {
		v["error"] = clipStr(a, "error", 300)
	}
	if e := clipStr(a, "engine", 10); e == "podman" { // 정해진 값만 (화면 표시)
		v["engine"] = e
	}
	if o := clipStr(a, "owner", 32); appOwnerRe.MatchString(o) { // 계정(rootless Podman) 앱
		v["owner"] = o
	}
	if clipStr(a, "kind", 10) == "quadlet" { // Quadlet(.container) 앱
		v["kind"] = "quadlet"
		if u := clipStr(a, "unit", 130); quadletUnitRe.MatchString(u) {
			v["unit"] = u
		}
	}
	fs := []any{}
	list, _ := a["findings"].([]any)
	for _, fv := range list {
		f, ok := fv.(map[string]any)
		if !ok || len(fs) >= 100 {
			continue
		}
		managed, _ := f["managed"].(bool)
		conflict, _ := f["conflict"].(bool)
		fs = append(fs, map[string]any{"key": clipStr(f, "key", 100), "name": clipStr(f, "name", 64),
			"why": clipStr(f, "why", 10), "preview": clipStr(f, "preview", 120), "managed": managed, "conflict": conflict,
			"services": clipStrings(f["services"], 50, 64), "copies": clipStrings(f["copies"], 20, 300),
			"refs": clipStrings(f["refs"], 10, 64), "template": clipStr(f, "template", 300)})
	}
	v["findings"] = fs
	return v
}

// SaveAppReport는 Agent 보고를 그대로가 아니라 정해진 필드만 골라 저장한다 (크기·형식 제한).
// 오류 보고면 앱 목록은 지난 것을 둔다. 보관함 키가 빠졌으면 지난 키를 둔다.
func SaveAppReport(q Q, nodeID int64, msg map[string]any, now int64) error {
	apps := []any{}
	list, _ := msg["apps"].([]any)
	for _, a := range list {
		if m, ok := a.(map[string]any); ok && len(apps) < 50 {
			apps = append(apps, cleanApp(m))
		}
	}
	pub := clipStr(msg, "vault_pubkey", 64)
	if !ValidVaultPubkey(pub) {
		pub = ""
	}
	b, _ := json.Marshal(apps)
	_, err := q.ExecContext(bg, "INSERT INTO app_reports (node_id, apps, vault_pubkey, error, at) VALUES (?, ?, ?, ?, ?) "+
		"ON CONFLICT(node_id) DO UPDATE SET apps = CASE WHEN excluded.error = '' THEN excluded.apps ELSE app_reports.apps END, "+
		"vault_pubkey = CASE WHEN excluded.vault_pubkey = '' THEN app_reports.vault_pubkey ELSE excluded.vault_pubkey END, "+
		"error = excluded.error, at = excluded.at", nodeID, string(b), pub, clipStr(msg, "error", 300), now)
	return err
}

func scanReport(sc interface{ Scan(...any) error }) (AppReport, error) {
	var r AppReport
	var apps string
	if err := sc.Scan(&r.NodeID, &apps, &r.VaultPubkey, &r.Error, &r.At); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, err
	}
	if json.Unmarshal([]byte(apps), &r.Apps) != nil || r.Apps == nil {
		r.Apps = []any{}
	}
	return r, nil
}

func ListAppReports(q Q) ([]AppReport, error) {
	rows, err := q.QueryContext(bg, "SELECT node_id, apps, vault_pubkey, error, at FROM app_reports")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppReport
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func FindAppReport(q Q, nodeID int64) (AppReport, error) {
	return scanReport(q.QueryRowContext(bg, "SELECT node_id, apps, vault_pubkey, error, at FROM app_reports WHERE node_id = ?", nodeID))
}

type Secret struct {
	ID, NodeID                      int64
	Name, Box, Pubkey, Note, Source string
	CreatedAt, UpdatedAt            int64
	UpdatedBy                       *int64
}

const secretCols = "id, node_id, name, box, pubkey, note, source, created_at, updated_at, updated_by"

func listSecrets(q Q, where string, args ...any) ([]Secret, error) {
	rows, err := q.QueryContext(bg, "SELECT "+secretCols+" FROM secrets"+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Secret
	for rows.Next() {
		var s Secret
		if err := rows.Scan(&s.ID, &s.NodeID, &s.Name, &s.Box, &s.Pubkey, &s.Note, &s.Source, &s.CreatedAt, &s.UpdatedAt, &s.UpdatedBy); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func ListSecrets(q Q) ([]Secret, error) { return listSecrets(q, " ORDER BY node_id, name") }
func ListSecretsOf(q Q, nodeID int64) ([]Secret, error) {
	return listSecrets(q, " WHERE node_id = ? ORDER BY name", nodeID)
}

func one(l []Secret, err error) (Secret, error) {
	if err == nil && len(l) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Secret{}, err
	}
	return l[0], nil
}

func FindSecret(q Q, id int64) (Secret, error) { return one(listSecrets(q, " WHERE id = ?", id)) }
func FindSecretByName(q Q, nodeID int64, name string) (Secret, error) {
	return one(listSecrets(q, " WHERE node_id = ? AND name = ?", nodeID, name))
}

// PutSecret: 같은 서버·같은 이름이면 값을 바꾼다 (만든 시각은 유지, note는 비어 있지 않을 때만 바꾼다).
func PutSecret(q Q, nodeID int64, name, box, pubkey, note, source string, userID *int64, now int64) (int64, error) {
	_, err := q.ExecContext(bg, "INSERT INTO secrets (node_id, name, box, pubkey, note, source, created_at, updated_at, updated_by) "+
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(node_id, name) DO UPDATE SET box = excluded.box, "+
		"pubkey = excluded.pubkey, source = excluded.source, "+
		"note = CASE WHEN excluded.note = '' THEN secrets.note ELSE excluded.note END, "+
		"updated_at = excluded.updated_at, updated_by = excluded.updated_by",
		nodeID, name, box, pubkey, Clip(note, 200), Clip(source, 80), now, now, nullInt(userID))
	if err != nil {
		return 0, err
	}
	var id int64
	err = q.QueryRowContext(bg, "SELECT id FROM secrets WHERE node_id = ? AND name = ?", nodeID, name).Scan(&id)
	return id, err
}

func DeleteSecret(q Q, id int64) (bool, error) {
	return changed(q.ExecContext(bg, "DELETE FROM secrets WHERE id = ?", id))
}
