// Package channels는 알림 채널이다: 텔레그램 말고도 ntfy, Discord, Slack, 일반 웹훅으로 같은 알림을 보낸다.
// 저장 형식·요청 모양은 C++ Hub(cluster/channels)와 같다.
package channels

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/hub/store"
)

var bg = context.Background()

// Channel의 Config: ntfy는 server·topic·token, discord·slack은 url, webhook은 url·secret·audit.
type Channel struct {
	ID        int64
	Kind      string // ntfy | discord | slack | webhook
	Name      string
	Config    map[string]any
	Enabled   bool
	CreatedAt int64
}

func (c Channel) str(k string) string {
	s, _ := c.Config[k].(string)
	return s
}

func (c Channel) flag(k string) bool {
	b, _ := c.Config[k].(bool)
	return b
}

func (c Channel) has(k string) bool {
	_, ok := c.Config[k]
	return ok
}

func cleanText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == ' ' {
			return false
		}
	}
	return true
}

func httpURL(u string, allowHTTP bool) bool {
	return cleanText(u, 2000) && (strings.HasPrefix(u, "https://") || allowHTTP && strings.HasPrefix(u, "http://")) &&
		!strings.Contains(u, "@")
}

var (
	topicRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	discordRe = regexp.MustCompile(`^https://((ptb\.|canary\.)?discord\.com|discordapp\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$`)
	slackRe   = regexp.MustCompile(`^https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+$`)
)

// Validate는 입력 검사·정규화다 (기본값 채움, 모르는 키는 버림). 문제가 있으면 이유.
func Validate(c *Channel) string {
	if c.Config == nil {
		c.Config = map[string]any{}
	}
	if c.Name == "" {
		c.Name = c.Kind
	}
	if len(c.Name) > 40 {
		return "이름은 40자까지입니다"
	}
	out := map[string]any{}
	switch c.Kind {
	case "ntfy":
		server := strings.TrimRight(c.str("server"), "/")
		if c.str("server") == "" {
			server = "https://ntfy.sh"
		}
		// 집 안의 ntfy 서버(http)도 쓸 수 있게
		if !httpURL(server, true) {
			return "ntfy 서버 주소는 https:// 또는 http:// 로 시작해야 합니다"
		}
		topic, token := c.str("topic"), c.str("token")
		if !topicRe.MatchString(topic) {
			return "ntfy 토픽은 영문·숫자·_·- 1~64자입니다"
		}
		if !cleanText(token, 200) {
			return "ntfy 토큰 형식이 올바르지 않습니다"
		}
		out["server"], out["topic"] = server, topic
		if token != "" {
			out["token"] = token
		}
	case "discord":
		if !discordRe.MatchString(c.str("url")) {
			return "Discord 웹훅 주소가 아닙니다 (https://discord.com/api/webhooks/…)"
		}
		out["url"] = c.str("url")
	case "slack":
		if !slackRe.MatchString(c.str("url")) {
			return "Slack 웹훅 주소가 아닙니다 (https://hooks.slack.com/services/…)"
		}
		out["url"] = c.str("url")
	case "webhook":
		if !httpURL(c.str("url"), true) {
			return "웹훅 주소는 https:// 또는 http:// 로 시작해야 합니다"
		}
		secret := c.str("secret")
		if !cleanText(secret, 200) {
			return "서명 비밀값 형식이 올바르지 않습니다"
		}
		out["url"] = c.str("url")
		if secret != "" {
			out["secret"] = secret
		}
		// 감사 기록 내보내기: 알림과 함께 감사 기록 묶음도 보낸다 (변조 방지용 외부 사본)
		if c.flag("audit") {
			if secret == "" {
				return "감사 기록을 보내려면 서명 비밀값이 필요합니다"
			}
			out["audit"] = true
		}
	default:
		return "알림 채널 종류는 ntfy, discord, slack, webhook 입니다"
	}
	c.Config = out
	return ""
}

// compact는 C++ jsoncpp 출력과 같은 모양이다 (키 정렬, UTF-8 그대로, <>& 그대로).
func compact(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimRight(b.String(), "\n")
}

const cols = "SELECT id, kind, name, config, enabled, created_at FROM notify_channels"

func scan(sc interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var cfg string
	var en int64
	if err := sc.Scan(&c.ID, &c.Kind, &c.Name, &cfg, &en, &c.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return c, store.ErrNotFound
		}
		return c, err
	}
	if json.Unmarshal([]byte(cfg), &c.Config) != nil || c.Config == nil {
		c.Config = map[string]any{}
	}
	c.Enabled = en != 0
	return c, nil
}

func List(q store.Q) ([]Channel, error) {
	rows, err := q.QueryContext(bg, cols+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		c, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func Find(q store.Q, id int64) (Channel, error) {
	return scan(q.QueryRowContext(bg, cols+" WHERE id = ?", id))
}

func Create(q store.Q, c Channel, now int64) (int64, error) {
	r, err := q.ExecContext(bg, "INSERT INTO notify_channels (kind, name, config, enabled, created_at) VALUES (?, ?, ?, ?, ?)",
		c.Kind, c.Name, compact(c.Config), boolInt(c.Enabled), now)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Delete는 채널과 그 내보내기 위치를 지운다 (id가 다시 쓰여도 새 채널이 이어받지 않게).
func Delete(db *store.DB, id int64) (bool, error) {
	var deleted bool
	err := db.Tx(func(tx *sql.Tx) error {
		r, err := tx.Exec("DELETE FROM notify_channels WHERE id = ?", id)
		if err != nil {
			return err
		}
		n, _ := r.RowsAffected()
		deleted = n > 0
		return store.DeleteSetting(tx, ExportKey(id))
	})
	return deleted, err
}

func SetEnabled(q store.Q, id int64, on bool) (bool, error) {
	r, err := q.ExecContext(bg, "UPDATE notify_channels SET enabled = ? WHERE id = ?", boolInt(on), id)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

// ExportKey는 감사 기록을 어디까지 보냈는지 저장하는 설정 키다.
func ExportKey(id int64) string { return "audit.fwd." + strconv.FormatInt(id, 10) }

// maskURL은 끝 일부만 남긴다: https://discord.com/…a1b2
func maskURL(u string) string {
	start := 0
	if i := strings.Index(u, "://"); i >= 0 {
		start = i + 3
	}
	base := u
	if i := strings.IndexByte(u[start:], '/'); i >= 0 {
		base = u[:start+i]
	}
	tail := ""
	if len(u) > 4 {
		tail = u[len(u)-4:]
	}
	return base + "/…" + tail
}

// JSON은 화면용이다: 비밀(웹훅 주소·토큰·ntfy 토픽)은 일부만.
func (c Channel) JSON() map[string]any {
	v := map[string]any{"id": c.ID, "kind": c.Kind, "name": c.Name, "enabled": c.Enabled}
	if c.Kind == "ntfy" {
		// 공개 ntfy.sh에서는 토픽 이름이 곧 비밀번호다
		topic := c.str("topic")
		if len(topic) > 2 {
			topic = topic[:2]
		}
		v["target"] = c.str("server") + "/" + topic + "…"
		v["has_token"] = c.has("token")
	} else {
		v["target"] = maskURL(c.str("url"))
		v["has_secret"] = c.has("secret")
		v["audit"] = c.flag("audit")
	}
	return v
}

// Post는 보낼 요청이다.
type Post struct {
	URL, Body, ContentType string
	Headers                [][2]string
}

// 알림 시작 이모지로 중요도 (🔴 장애, 🚨 심각 보안, ⚠️ 경고)
func urgent(text string) bool {
	for _, e := range []string{"🔴", "🚨", "⚠️"} {
		if strings.HasPrefix(text, e) {
			return true
		}
	}
	return false
}

// 받는 쪽 검증: HMAC-SHA256(secret, "<timestamp>.<body>")
func sign(p *Post, c Channel, now int64) {
	if !c.has("secret") {
		return
	}
	ts := strconv.FormatInt(now, 10)
	m := hmac.New(sha256.New, []byte(c.str("secret")))
	m.Write([]byte(ts + "." + p.Body))
	p.Headers = append(p.Headers, [2]string{"X-Douve-Timestamp", ts},
		[2]string{"X-Douve-Signature", "sha256=" + hex.EncodeToString(m.Sum(nil))})
}

// Request는 알림 하나를 보낼 요청이다 (now: 웹훅 서명 시각).
func (c Channel) Request(text string, now int64) Post {
	p := Post{ContentType: "application/json"}
	switch c.Kind {
	case "ntfy":
		server := c.str("server")
		if !c.has("server") {
			server = "https://ntfy.sh"
		}
		p.URL, p.Body, p.ContentType = server+"/"+c.str("topic"), text, "text/plain; charset=utf-8"
		prio := "default"
		if urgent(text) {
			prio = "high"
		}
		p.Headers = [][2]string{{"Title", "Douve"}, {"Priority", prio}}
		if c.has("token") {
			p.Headers = append(p.Headers, [2]string{"Authorization", "Bearer " + c.str("token")})
		}
	case "discord":
		// Discord 메시지는 2000자까지. 서버 이름 등에 든 @everyone 같은 멘션이 울리지 않게 막는다.
		content := text
		if len(text) > 1900 {
			content = store.Clip(text, 1900) + "…"
		}
		p.URL = c.str("url")
		p.Body = compact(map[string]any{"username": "Douve", "content": content,
			"allowed_mentions": map[string]any{"parse": []any{}}})
	case "slack":
		// Slack 서식 문자 이스케이프 (<!channel> 같은 멘션 방지)
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
		p.URL, p.Body = c.str("url"), compact(map[string]any{"text": esc})
	default: // webhook
		p.URL = c.str("url")
		p.Body = compact(map[string]any{"source": "douve", "type": "alert", "text": text, "time": now})
		sign(&p, c, now)
	}
	return p
}

// SendsAudit: 감사 기록을 받는 채널인가 (켜진 웹훅 + audit 설정 + 서명 비밀값)
func (c Channel) SendsAudit() bool {
	return c.Enabled && c.Kind == "webhook" && c.flag("audit") && c.has("secret")
}

// AuditRequest는 감사 기록 묶음이다. prev는 rows 첫 행 바로 앞 행의 hash (처음이면 32바이트 0).
// 받는 쪽은 prev부터 각 행의 hash를 이어 계산해 Hub의 기록이 바뀌지 않았는지 확인할 수 있다.
func (c Channel) AuditRequest(rows []store.AuditRow, prev []byte, now int64) Post {
	recs := []any{}
	for _, r := range rows {
		recs = append(recs, map[string]any{"id": r.ID, "ts": r.TS, "user_id": r.UserID, "event": r.Event,
			"ip": r.IP, "detail": r.Detail, "hash": hex.EncodeToString(r.Hash)})
	}
	p := Post{URL: c.str("url"), ContentType: "application/json",
		Body: compact(map[string]any{"source": "douve", "type": "audit", "time": now,
			"prev_hash": hex.EncodeToString(prev), "records": recs})}
	sign(&p, c, now)
	return p
}
