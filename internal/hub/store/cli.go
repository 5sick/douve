package store

// 명령줄 도구(douve) 토큰. `douve login`으로 브라우저에서 승인하면 만들어진다.
// DB에는 SHA-256만 둔다. 토큰은 접속 요청을 만들 수 있을 뿐이고, 접속은 매번 패스키 승인이 필요하다.

type CLIToken struct {
	ID         int64
	UserID     int64
	Name       string
	CreatedAt  int64
	LastUsedAt int64
}

// CreateCLIToken은 토큰을 만들고 원문을 돌려준다 (다시 볼 수 없다).
func CreateCLIToken(q Q, userID int64, name string, now int64) (string, error) {
	token := "dv_" + RandomToken(32)
	_, err := q.ExecContext(bg, "INSERT INTO cli_tokens (user_id, token_hash, name, created_at, last_used_at) VALUES (?, ?, ?, ?, ?)",
		userID, tokenHash(token), Clip(name, 64), now, now)
	return token, err
}

// FindCLIToken은 원문으로 토큰을 찾고 마지막 사용 시각을 갱신한다 (1분에 한 번).
func FindCLIToken(q Q, token string, now int64) (CLIToken, error) {
	var t CLIToken
	err := q.QueryRowContext(bg, "SELECT id, user_id, name, created_at, last_used_at FROM cli_tokens WHERE token_hash = ?",
		tokenHash(token)).Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.LastUsedAt)
	if err != nil {
		return t, ErrNotFound
	}
	if now-t.LastUsedAt >= 60 {
		_, _ = q.ExecContext(bg, "UPDATE cli_tokens SET last_used_at = ? WHERE id = ?", now, t.ID)
	}
	return t, nil
}

func ListCLITokens(q Q, userID int64) ([]CLIToken, error) {
	rows, err := q.QueryContext(bg, "SELECT id, user_id, name, created_at, last_used_at FROM cli_tokens WHERE user_id = ? ORDER BY created_at", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CLIToken{}
	for rows.Next() {
		var t CLIToken
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteCLIToken은 자기 토큰만 지운다.
func DeleteCLIToken(q Q, userID, id int64) (bool, error) {
	res, err := q.ExecContext(bg, "DELETE FROM cli_tokens WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
