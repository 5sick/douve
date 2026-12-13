// Package config는 /etc/douve/hub.json이다. 키·의미·검사는 C++ Hub(hub/src/config.cc)와 같다.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/sign"
)

// Config는 Hub 설정이다.
type Config struct {
	SourcePath string `json:"-"` // 읽은 파일 (백업에 원문을 담을 때)

	PublicURL    string // 예: https://douve.example.com (origin 검사·리다이렉트)
	CookieDomain string // 세션 쿠키 도메인 (서브도메인 로그인 공유)
	RPID         string // WebAuthn RP ID (비우면 CookieDomain)
	RPName       string

	ListenAddress string
	ListenPort    int
	DatabasePath  string

	GoogleClientID, GoogleClientSecret           string
	GoogleAuthURL, GoogleTokenURL, GoogleJWKSURL string

	AllowedEmails []string // 소문자

	SessionIdleDays, SessionMaxDays, ReauthMinutes int

	TrustedProxies     []string // X-Forwarded-For·X-Real-IP를 믿을 프록시
	RedirectHostSuffix string   // 로그인 뒤 돌아갈 주소로 허용할 호스트 접미사

	InternalURL   string // 입구 Agent가 /auth/verify·Hub 프록시에 쓸 내부 주소
	TunnelURL     string
	TailscaleAuth bool

	AgentDir             string
	ReleaseKeys          []string // 관리자 승인 없이 올릴 Agent 판의 서명 키 (공식 키 말고 직접 빌드할 때)
	PrivacyContact       string
	Language             string
	MetricsRetentionDays int

	TelegramBotToken, TelegramChatID, TelegramAPIURL string
}

// Defaults는 C++ HubConfig의 기본값이다.
func Defaults() Config {
	return Config{
		RPName:          "Douve",
		ListenAddress:   "127.0.0.1",
		ListenPort:      8700,
		DatabasePath:    "/var/lib/douve/hub.db",
		GoogleAuthURL:   "https://accounts.google.com/o/oauth2/v2/auth",
		GoogleTokenURL:  "https://oauth2.googleapis.com/token",
		GoogleJWKSURL:   "https://www.googleapis.com/oauth2/v3/certs",
		SessionIdleDays: 30, SessionMaxDays: 90, ReauthMinutes: 5,
		TrustedProxies:       []string{"127.0.0.1", "::1"},
		AgentDir:             DefaultAgentDir,
		Language:             "ko",
		MetricsRetentionDays: 30,
		TelegramAPIURL:       "https://api.telegram.org",
	}
}

func (c *Config) GoogleEnabled() bool   { return c.GoogleClientID != "" && c.GoogleClientSecret != "" }
func (c *Config) TelegramEnabled() bool { return c.TelegramBotToken != "" && c.TelegramChatID != "" }

// EffectiveRPID는 RPID, 없으면 CookieDomain이다.
func (c *Config) EffectiveRPID() string {
	if c.RPID != "" {
		return c.RPID
	}
	return c.CookieDomain
}

// Origin은 PublicURL의 scheme://host[:port]다.
func (c *Config) Origin() string {
	i := strings.Index(c.PublicURL, "://")
	if i < 0 {
		return c.PublicURL
	}
	if j := strings.IndexByte(c.PublicURL[i+3:], '/'); j >= 0 {
		return c.PublicURL[:i+3+j]
	}
	return c.PublicURL
}

// Secure: 쿠키에 Secure를 붙일지 (https 공개 주소)
func (c *Config) Secure() bool { return strings.HasPrefix(c.PublicURL, "https://") }

// EffectiveInternalURL은 InternalURL, 없으면 http://<listen>:<port> (0.0.0.0이면 127.0.0.1).
func (c *Config) EffectiveInternalURL() string {
	if c.InternalURL != "" {
		return c.InternalURL
	}
	h := c.ListenAddress
	switch h {
	case "0.0.0.0", "":
		h = "127.0.0.1"
	case "::":
		h = "[::1]"
	}
	return "http://" + h + ":" + strconv.Itoa(c.ListenPort)
}

func hostOf(url string) string {
	i := strings.Index(url, "://")
	if i < 0 {
		return ""
	}
	rest := url[i+3:]
	if j := strings.IndexAny(rest, ":/"); j >= 0 {
		rest = rest[:j]
	}
	return strings.ToLower(rest)
}

// raw는 JSON 형식이다 (C++과 같은 키).
type raw struct {
	PublicURL            *string   `json:"public_url"`
	CookieDomain         *string   `json:"cookie_domain"`
	RPID                 *string   `json:"rp_id"`
	RPName               *string   `json:"rp_name"`
	ListenAddress        *string   `json:"listen_address"`
	ListenPort           *int      `json:"listen_port"`
	DatabasePath         *string   `json:"database_path"`
	RedirectHostSuffix   *string   `json:"redirect_host_suffix"`
	AllowedEmails        []string  `json:"allowed_emails"`
	TrustedProxies       *[]string `json:"trusted_proxies"`
	AgentDir             *string   `json:"agent_dir"`
	ReleaseKeys          []string  `json:"release_keys"`
	PrivacyContact       *string   `json:"privacy_contact"`
	Language             *string   `json:"language"`
	InternalURL          *string   `json:"internal_url"`
	TunnelURL            *string   `json:"tunnel_url"`
	TailscaleAuth        *bool     `json:"tailscale_auth"`
	MetricsRetentionDays *int      `json:"metrics_retention_days"`
	SessionIdleDays      *int      `json:"session_idle_days"`
	SessionMaxDays       *int      `json:"session_max_days"`
	ReauthMinutes        *int      `json:"reauth_minutes"`
	Google               *struct {
		ClientID     string  `json:"client_id"`
		ClientSecret string  `json:"client_secret"`
		AuthURL      *string `json:"auth_url"`
		TokenURL     *string `json:"token_url"`
		JWKSURL      *string `json:"jwks_url"`
	} `json:"google"`
	Telegram *struct {
		BotToken string  `json:"bot_token"`
		ChatID   string  `json:"chat_id"`
		APIURL   *string `json:"api_url"`
	} `json:"telegram"`
}

func set[T any](dst *T, src *T) {
	if src != nil {
		*dst = *src
	}
}

// Parse는 JSON에서 설정을 읽고 검사한다.
func Parse(data []byte) (*Config, error) {
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("설정 파일 JSON 오류: %v", err)
	}
	c := Defaults()
	set(&c.PublicURL, r.PublicURL)
	set(&c.CookieDomain, r.CookieDomain)
	set(&c.RPID, r.RPID)
	set(&c.RPName, r.RPName)
	set(&c.ListenAddress, r.ListenAddress)
	set(&c.DatabasePath, r.DatabasePath)
	set(&c.RedirectHostSuffix, r.RedirectHostSuffix)
	if r.ListenPort != nil {
		if *r.ListenPort <= 0 || *r.ListenPort > 65535 {
			return nil, errors.New("listen_port 범위 오류")
		}
		c.ListenPort = *r.ListenPort
	}
	if g := r.Google; g != nil {
		c.GoogleClientID, c.GoogleClientSecret = g.ClientID, g.ClientSecret
		set(&c.GoogleAuthURL, g.AuthURL)
		set(&c.GoogleTokenURL, g.TokenURL)
		set(&c.GoogleJWKSURL, g.JWKSURL)
	}
	for _, e := range r.AllowedEmails {
		c.AllowedEmails = append(c.AllowedEmails, strings.ToLower(e))
	}
	set(&c.TrustedProxies, r.TrustedProxies)
	set(&c.AgentDir, r.AgentDir)
	for _, k := range r.ReleaseKeys {
		if _, err := sign.ParsePublicKey(k); err != nil {
			return nil, fmt.Errorf("release_keys의 공개키를 읽을 수 없습니다: %w", err)
		}
		c.ReleaseKeys = append(c.ReleaseKeys, k)
	}
	set(&c.PrivacyContact, r.PrivacyContact)
	set(&c.Language, r.Language)
	set(&c.InternalURL, r.InternalURL)
	set(&c.TunnelURL, r.TunnelURL)
	set(&c.TailscaleAuth, r.TailscaleAuth)
	set(&c.MetricsRetentionDays, r.MetricsRetentionDays)
	if t := r.Telegram; t != nil {
		c.TelegramBotToken, c.TelegramChatID = t.BotToken, t.ChatID
		set(&c.TelegramAPIURL, t.APIURL)
	}
	set(&c.SessionIdleDays, r.SessionIdleDays)
	set(&c.SessionMaxDays, r.SessionMaxDays)
	set(&c.ReauthMinutes, r.ReauthMinutes)

	c.PublicURL = strings.TrimSuffix(c.PublicURL, "/")
	c.CookieDomain = strings.TrimPrefix(strings.ToLower(c.CookieDomain), ".")
	c.RPID = strings.ToLower(c.RPID)
	if c.RedirectHostSuffix == "" && c.CookieDomain != "" {
		c.RedirectHostSuffix = "." + c.CookieDomain
	}

	if !strings.HasPrefix(c.PublicURL, "https://") && !strings.HasPrefix(c.PublicURL, "http://localhost") &&
		!strings.HasPrefix(c.PublicURL, "http://127.0.0.1") {
		return nil, errors.New("public_url은 https:// 이어야 합니다 (로컬 테스트용 http://localhost 예외)")
	}
	if c.CookieDomain == "" {
		return nil, errors.New("cookie_domain이 필요합니다")
	}
	host := hostOf(c.PublicURL)
	if host != c.CookieDomain && !strings.HasSuffix(host, "."+c.CookieDomain) {
		return nil, fmt.Errorf("public_url 호스트(%s)가 cookie_domain(%s)에 속하지 않습니다", host, c.CookieDomain)
	}
	if rp := c.EffectiveRPID(); host != rp && !strings.HasSuffix(host, "."+rp) {
		return nil, fmt.Errorf("rp_id(%s)는 public_url 호스트와 같거나 그 상위 도메인이어야 합니다", rp)
	}
	if c.SessionIdleDays <= 0 || c.SessionMaxDays < c.SessionIdleDays || c.ReauthMinutes <= 0 {
		return nil, errors.New("세션 기간 설정 오류 (session_max_days >= session_idle_days > 0)")
	}
	if c.MetricsRetentionDays <= 0 {
		return nil, errors.New("metrics_retention_days는 1 이상이어야 합니다")
	}
	return &c, nil
}

// Load는 파일에서 읽는다.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("설정 파일을 열 수 없습니다: %s", path)
	}
	c, err := Parse(b)
	if err != nil {
		return nil, err
	}
	c.SourcePath = path
	// 패키지(.deb)로 설치하면 Agent 배포 파일은 /usr/share에 있다. 기본값 자리에 없으면 그쪽을 쓴다.
	if c.AgentDir == DefaultAgentDir && !isDir(DefaultAgentDir) && isDir(PackageAgentDir) {
		c.AgentDir = PackageAgentDir
	}
	return c, nil
}

// Agent 배포 파일 위치: 직접 설치(make·설치 스크립트) / 패키지
const (
	DefaultAgentDir = "/usr/local/share/douve/agent"
	PackageAgentDir = "/usr/share/douve/agent"
)

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
