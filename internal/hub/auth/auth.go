// Package auth는 로그인에 쓰는 순수 로직이다: Google OIDC(코드 교환·ID 토큰 확인), 안전한 리다이렉트,
// 요청 횟수 제한. C++ Hub(hub/src/auth)와 같은 규칙.
package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/hub/config"
)

var b64 = base64.RawURLEncoding

// ---------- 안전한 리다이렉트 ----------

// SafeRedirect는 로그인 뒤 돌아갈 주소를 검사한다. Hub 내부 경로이거나, 같은 scheme으로 cookie_domain
// 아래 호스트일 때만 그대로, 아니면 fallback.
func SafeRedirect(target string, cfg *config.Config, fallback string) string {
	if target == "" || len(target) > 2048 {
		return fallback
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		// 제어문자·공백·역슬래시는 브라우저마다 해석이 달라 우회에 쓰인다
		if c < 0x21 || c == 0x7f || c == '\\' {
			return fallback
		}
	}
	if target[0] == '/' {
		if len(target) > 1 && target[1] == '/' {
			return fallback // 프로토콜 상대 URL
		}
		return target
	}
	scheme := "http://"
	if strings.HasPrefix(cfg.PublicURL, "https://") {
		scheme = "https://"
	}
	if !strings.HasPrefix(target, scheme) {
		return fallback
	}
	rest := target[len(scheme):]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if strings.Contains(rest, "@") {
		return fallback // user:pass@host
	}
	host := rest
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(host)
	if host == "" {
		return fallback
	}
	if host == cfg.CookieDomain || strings.HasSuffix(host, cfg.RedirectHostSuffix) {
		return target
	}
	return fallback
}

// ---------- 요청 횟수 제한 ----------

// RateLimiter는 키(보통 IP)별로 window 초 동안 limit회까지 허용한다 (메모리, 재시작하면 초기화).
type RateLimiter struct {
	limit, window int64
	mu            sync.Mutex
	hits          map[string][]int64
	lastCleanup   int64
}

func NewRateLimiter(limit, windowSeconds int) *RateLimiter {
	return &RateLimiter{limit: int64(limit), window: int64(windowSeconds), hits: map[string][]int64{}}
}

func (r *RateLimiter) Allow(key string, now int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now-r.lastCleanup > r.window {
		r.lastCleanup = now
		for k, q := range r.hits {
			if q = trim(q, now-r.window); len(q) == 0 {
				delete(r.hits, k)
			} else {
				r.hits[k] = q
			}
		}
	}
	q := trim(r.hits[key], now-r.window)
	if int64(len(q)) >= r.limit {
		r.hits[key] = q
		return false
	}
	r.hits[key] = append(q, now)
	return true
}

func trim(q []int64, before int64) []int64 {
	i := 0
	for i < len(q) && q[i] <= before {
		i++
	}
	return q[i:]
}

// ---------- Google OIDC ----------

// PKCE는 코드 교환 증명이다.
type PKCE struct{ Verifier, Challenge string }

func NewPKCE(random func(int) string) PKCE {
	v := random(48)
	h := sha256.Sum256([]byte(v))
	return PKCE{v, b64.EncodeToString(h[:])}
}

func RedirectURI(cfg *config.Config) string { return cfg.PublicURL + "/auth/google/callback" }

// AuthorizeURL은 Google로 보낼 주소다.
func AuthorizeURL(cfg *config.Config, clientID, state, nonce, challenge string) string {
	q := URLEncode
	return cfg.GoogleAuthURL + "?response_type=code" + "&client_id=" + q(clientID) +
		"&redirect_uri=" + q(RedirectURI(cfg)) + "&scope=" + q("openid email") + "&state=" + q(state) +
		"&nonce=" + q(nonce) + "&code_challenge=" + q(challenge) + "&code_challenge_method=S256&prompt=select_account"
}

// URLEncode는 C++ urlEncode와 같다: 영숫자와 -_.~만 그대로, 나머지는 %XX (공백도 %20).
func URLEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// Identity는 확인된 Google 계정이다.
type Identity struct {
	Email   string // 소문자
	Subject string
}

// JWK 공개키 집합 (RS256, 2048비트 이상만)
type jwkSet map[string]*rsa.PublicKey

func parseJWKS(body []byte) (jwkSet, error) {
	var v struct {
		Keys []struct {
			Kty, Kid, N, E string
			Alg            *string
		} `json:"keys"`
	}
	if json.Unmarshal(body, &v) != nil {
		return nil, errors.New("JWKS 형식 오류")
	}
	set := jwkSet{}
	for _, k := range v.Keys {
		if k.Kty != "RSA" || (k.Alg != nil && *k.Alg != "RS256") || k.Kid == "" {
			continue
		}
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			continue
		}
		ev := 0
		for _, c := range e {
			ev = ev<<8 | int(c)
		}
		set[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}
	}
	if len(set) == 0 {
		return nil, errors.New("JWKS에 사용할 수 있는 RSA 키가 없습니다")
	}
	return set, nil
}

// JWT는 분해한 ID 토큰이다.
type JWT struct {
	Header       map[string]any
	Claims       map[string]any
	SigningInput string
	Signature    []byte
}

// SplitJWT는 서명 확인 없이 구조만 분해한다.
func SplitJWT(tok string) (*JWT, error) {
	if len(tok) > 16384 {
		return nil, errors.New("토큰이 너무 깁니다")
	}
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return nil, errors.New("JWT 형식 오류")
	}
	h, err1 := b64.DecodeString(p[0])
	c, err2 := b64.DecodeString(p[1])
	s, err3 := b64.DecodeString(p[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("JWT 인코딩 오류")
	}
	j := &JWT{SigningInput: p[0] + "." + p[1], Signature: s}
	if json.Unmarshal(h, &j.Header) != nil || json.Unmarshal(c, &j.Claims) != nil || j.Header == nil || j.Claims == nil {
		return nil, errors.New("JWT JSON 오류")
	}
	return j, nil
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// VerifyRS256은 서명을 확인한다. alg가 RS256이 아니면 실패 ("none" 등 다운그레이드 거부).
func (j *JWT) verifyRS256(keys jwkSet) error {
	if str(j.Header, "alg") != "RS256" {
		return errors.New("허용되지 않은 서명 알고리즘")
	}
	k := keys[str(j.Header, "kid")]
	if k == nil {
		return errors.New("알 수 없는 키 ID")
	}
	h := sha256.Sum256([]byte(j.SigningInput))
	if rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], j.Signature) != nil {
		return errors.New("서명 검증 실패")
	}
	return nil
}

func num(v any) (int64, bool) {
	f, ok := v.(float64)
	return int64(f), ok
}

// CheckClaims는 iss, aud(azp), exp, iat, nonce, email, email_verified를 확인한다.
func CheckClaims(c map[string]any, clientID, nonce string, now int64) (*Identity, error) {
	const skew = 120
	if iss := str(c, "iss"); iss != "https://accounts.google.com" && iss != "accounts.google.com" {
		return nil, errors.New("발급자(iss) 불일치")
	}
	audOK := false
	switch a := c["aud"].(type) {
	case string:
		audOK = a == clientID
	case []any:
		for _, x := range a {
			if s, _ := x.(string); s == clientID {
				audOK = true
			}
		}
		if str(c, "azp") != clientID {
			return nil, errors.New("azp 불일치")
		}
	}
	if !audOK || clientID == "" {
		return nil, errors.New("대상(aud) 불일치")
	}
	if exp, ok := num(c["exp"]); !ok || exp+skew < now {
		return nil, errors.New("토큰 만료")
	}
	if iat, ok := num(c["iat"]); ok && iat-skew > now {
		return nil, errors.New("발급 시각(iat)이 미래")
	}
	if nonce == "" || str(c, "nonce") != nonce {
		return nil, errors.New("nonce 불일치")
	}
	verified := false
	switch v := c["email_verified"].(type) {
	case bool:
		verified = v
	case string:
		verified = v == "true"
	}
	email := strings.ToLower(str(c, "email"))
	if email == "" || !verified {
		return nil, errors.New("인증된 이메일이 없습니다")
	}
	return &Identity{Email: email, Subject: str(c, "sub")}, nil
}

// Google은 코드 교환과 JWKS 캐시다.
type Google struct {
	cfg    *config.Config
	client *http.Client
	mu     sync.Mutex
	keys   jwkSet
	expire int64
	last   int64
}

func NewGoogle(cfg *config.Config) *Google {
	return &Google{cfg: cfg, client: &http.Client{Timeout: 15 * time.Second}}
}

var maxAgeRe = regexp.MustCompile(`max-age=(\d+)`)

// keysFor는 kid를 아는 키 집합이다. 모르는 kid면 키 교체 중일 수 있어 다시 받는다 (10초에 1회로 제한).
func (g *Google) keysFor(ctx context.Context, kid string, now int64) jwkSet {
	g.mu.Lock()
	if g.keys != nil && now < g.expire && (g.keys[kid] != nil || now-g.last < 10) {
		k := g.keys
		g.mu.Unlock()
		return k
	}
	g.last = now
	g.mu.Unlock()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.cfg.GoogleJWKSURL, nil)
	resp, err := g.client.Do(req)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		return g.keys // 실패하면 기존 키로라도
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return g.keys
	}
	if set, err := parseJWKS(body); err == nil {
		g.keys = set
		age := int64(3600)
		if m := maxAgeRe.FindStringSubmatch(resp.Header.Get("Cache-Control")); m != nil {
			age, _ = strconv.ParseInt(m[1], 10, 64)
			age = min(age, 86400)
		}
		g.expire = now + age
	}
	return g.keys
}

// CompleteLogin은 code를 ID 토큰으로 바꾸고 확인한다.
func (g *Google) CompleteLogin(ctx context.Context, code, verifier, nonce string, now int64, clientID, clientSecret string) (*Identity, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", RedirectURI(g.cfg))
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code_verifier", verifier)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.GoogleTokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("토큰 서버에 연결할 수 없습니다: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(body, &tr) != nil || tr.IDToken == "" {
		return nil, fmt.Errorf("토큰 교환 실패 (HTTP %d)", resp.StatusCode)
	}
	j, err := SplitJWT(tr.IDToken)
	if err != nil {
		return nil, err
	}
	keys := g.keysFor(ctx, str(j.Header, "kid"), now)
	if keys == nil {
		return nil, errors.New("Google 공개키를 가져올 수 없습니다")
	}
	if err := j.verifyRS256(keys); err != nil {
		return nil, err
	}
	return CheckClaims(j.Claims, clientID, nonce, now)
}
