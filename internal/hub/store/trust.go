package store

import (
	"database/sql"
	"errors"
)

// TrustRecord는 터미널 신뢰 목록의 한 판이다. Sig는 서명 JSON {id, client_data, auth_data, sig},
// 빈 문자열이면 서명 없는 첫 판.
type TrustRecord struct {
	Version   int64
	Snapshot  string
	Sig       string
	SignerID  *int64
	CreatedAt int64
}

const trustCols = "version, snapshot, sig, signer_id, created_at"

func scanTrust(sc interface{ Scan(...any) error }) (TrustRecord, error) {
	var r TrustRecord
	err := sc.Scan(&r.Version, &r.Snapshot, &r.Sig, &r.SignerID, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func LatestTrust(q Q) (TrustRecord, error) {
	return scanTrust(q.QueryRowContext(bg, "SELECT "+trustCols+" FROM term_trust ORDER BY version DESC LIMIT 1"))
}

// TrustRecords는 최근 limit개를 오래된 판부터 돌려준다.
func TrustRecords(q Q, limit int) ([]TrustRecord, error) {
	rows, err := q.QueryContext(bg, "SELECT "+trustCols+" FROM term_trust ORDER BY version DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrustRecord
	for rows.Next() {
		r, err := scanTrust(rows)
		if err != nil {
			return nil, err
		}
		out = append([]TrustRecord{r}, out...)
	}
	return out, rows.Err()
}

// InsertTrust: 같은 버전이 이미 있으면 false.
func InsertTrust(q Q, r TrustRecord) (bool, error) {
	var one int
	if q.QueryRowContext(bg, "SELECT 1 FROM term_trust WHERE version = ?", r.Version).Scan(&one) == nil {
		return false, nil
	}
	_, err := q.ExecContext(bg, "INSERT INTO term_trust (version, snapshot, sig, signer_id, created_at) VALUES (?, ?, ?, ?, ?)",
		r.Version, r.Snapshot, r.Sig, nullInt(r.SignerID), r.CreatedAt)
	return err == nil, err
}
