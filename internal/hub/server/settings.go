package server

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/hub/store"
)

type sqlTx = sql.Tx

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// Credentials는 웹에서 바꾸는 비밀 설정이다 (기본값은 hub.json, 웹에서 저장하면 DB가 우선).
type Credentials struct {
	GoogleClientID, GoogleClientSecret string
	TelegramBotToken, TelegramChatID   string
}

func (c Credentials) GoogleEnabled() bool {
	return c.GoogleClientID != "" && c.GoogleClientSecret != ""
}
func (c Credentials) TelegramEnabled() bool {
	return c.TelegramBotToken != "" && c.TelegramChatID != ""
}

// Features는 켜고 끌 수 있는 기능이다 (Agent는 접속할 때·바뀔 때 받는다). JSON 형식은 C++과 같다.
type Features struct {
	Monitoring    bool `json:"monitoring"`
	ServiceChecks bool `json:"service_checks"`
	Terminal      bool `json:"terminal"`
	Desktop       bool `json:"desktop"` // 원격 화면 (기본 끔 — 빠진 값도 끔)
	SSH           bool `json:"ssh"`     // douve ssh (12-12부터 기본 끔 — 빠진 값도 끔, 설정에서 켠다)
	// 공유기 포트 자동 열기 (UPnP/NAT-PMP). 기본 끔. 켜도 서버 화면에서 그 입구에 따로 켜야 연다
	PortForward bool `json:"port_forward"`
	Security    struct {
		SSH     bool `json:"ssh"`
		Sudo    bool `json:"sudo"`
		Account bool `json:"account"`
		Files   bool `json:"files"`
		Ports   bool `json:"ports"`
	} `json:"security"`
}

// DefaultFeatures는 전부 켜짐이다.
func DefaultFeatures() Features {
	f := Features{Monitoring: true, ServiceChecks: true, Terminal: true}
	f.Security.SSH, f.Security.Sudo, f.Security.Account, f.Security.Files, f.Security.Ports = true, true, true, true, true
	return f
}

// ParseFeatures는 빠진 값은 켜짐으로 읽는다.
func ParseFeatures(b []byte) Features {
	f := DefaultFeatures()
	_ = json.Unmarshal(b, &f)
	return f
}

var settingKeys = []struct {
	name     string
	field    func(*Credentials) *string
	fallback func(*config.Config) string
}{
	{"google.client_id", func(c *Credentials) *string { return &c.GoogleClientID }, func(c *config.Config) string { return c.GoogleClientID }},
	{"google.client_secret", func(c *Credentials) *string { return &c.GoogleClientSecret }, func(c *config.Config) string { return c.GoogleClientSecret }},
	{"telegram.bot_token", func(c *Credentials) *string { return &c.TelegramBotToken }, func(c *config.Config) string { return c.TelegramBotToken }},
	{"telegram.chat_id", func(c *Credentials) *string { return &c.TelegramChatID }, func(c *config.Config) string { return c.TelegramChatID }},
}

// Settings는 여러 요청이 읽으므로 잠금으로 보호하고 복사본을 돌려준다.
type Settings struct {
	mu sync.Mutex
	c  Credentials
	f  Features
}

// Load는 설정 파일 값 위에 DB에 저장된 값을 덮어 읽는다.
func (s *Settings) Load(cfg *config.Config, db *store.DB) error {
	f := DefaultFeatures()
	raw, ok := store.GetSetting(db, "features")
	if ok {
		f = ParseFeatures([]byte(raw))
	}
	// 공유기 포트 자동 열기가 "켜는 기능"이 되기 전(12-12)에 서버에서 켜 둔 곳은 켜진 채로 둔다
	if !strings.Contains(raw, `"port_forward"`) {
		var n int
		_ = db.QueryRow("SELECT count(*) FROM nodes WHERE port_forward = 1").Scan(&n)
		f.PortForward = n > 0
	}
	var c Credentials
	for _, k := range settingKeys {
		if v, ok := store.GetSetting(db, k.name); ok {
			*k.field(&c) = v
		} else {
			*k.field(&c) = k.fallback(cfg)
		}
	}
	s.mu.Lock()
	s.c, s.f = c, f
	s.mu.Unlock()
	return nil
}

func (s *Settings) Get() Credentials {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.c
}

func (s *Settings) Features() Features {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f
}

// SaveFeatures는 DB에 저장하고 적용한다.
func (s *Settings) SaveFeatures(db *store.DB, f Features, now int64) error {
	b, _ := json.Marshal(f)
	if err := store.PutSetting(db, "features", string(b), now); err != nil {
		return err
	}
	s.mu.Lock()
	s.f = f
	s.mu.Unlock()
	return nil
}

// Save는 저장하고 적용한다. 빈 값은 "설정 파일 값으로 되돌림"(DB 항목 삭제).
func (s *Settings) Save(db *store.DB, cfg *config.Config, c Credentials, now int64) error {
	err := db.Tx(func(tx *sql.Tx) error {
		for _, k := range settingKeys {
			v := *k.field(&c)
			var err error
			if v == "" {
				err = store.DeleteSetting(tx, k.name)
			} else {
				err = store.PutSetting(tx, k.name, v, now)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.Load(cfg, db)
}

var (
	telegramTokenRe = regexp.MustCompile(`^\d{5,15}:[A-Za-z0-9_-]{30,50}$`)
	telegramChatRe  = regexp.MustCompile(`^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$`)
	googleIDRe      = regexp.MustCompile(`^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$`)
)

// ValidateTelegram은 형식 검사다 (빈 값 허용). 문제가 있으면 이유.
func ValidateTelegram(token, chat string) string {
	if token != "" && !telegramTokenRe.MatchString(token) {
		return "텔레그램 봇 토큰 형식이 올바르지 않습니다 (예: 123456789:ABC…)"
	}
	if chat != "" && !telegramChatRe.MatchString(chat) {
		return "텔레그램 chat id 형식이 올바르지 않습니다 (숫자 또는 @채널이름)"
	}
	return ""
}

func ValidateGoogle(id, secret string) string {
	if id != "" && !googleIDRe.MatchString(id) {
		return "Google 클라이언트 ID 형식이 올바르지 않습니다 (…apps.googleusercontent.com)"
	}
	if len(secret) > 200 || regexp.MustCompile(`[ \t\r\n]`).MatchString(secret) {
		return "Google 클라이언트 보안 비밀 형식이 올바르지 않습니다"
	}
	return ""
}
