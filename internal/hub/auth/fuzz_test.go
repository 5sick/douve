package auth

import (
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/config"
)

// browserHost는 브라우저가 이 주소에서 접속할 호스트다 (userinfo 뒤, 포트 앞, \도 경로 구분으로 본다).
func browserHost(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return ""
	}
	a := u[i+3:]
	if j := strings.IndexAny(a, "/\\?#"); j >= 0 {
		a = a[:j]
	}
	if j := strings.LastIndexByte(a, '@'); j >= 0 {
		a = a[j+1:]
	}
	if j := strings.IndexByte(a, ':'); j >= 0 {
		a = a[:j]
	}
	return strings.ToLower(a)
}

// 로그인 뒤 돌려보낼 주소는 Hub 안 경로이거나 쿠키 도메인 아래 https 주소뿐이어야 한다 (C++ fuzz_redirect와 같은 성질).
func FuzzSafeRedirect(f *testing.F) {
	cfg, err := config.Parse([]byte(`{"public_url":"https://douve.example.com","cookie_domain":"example.com"}`))
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{"/", "/x", "//evil.com", "/\\evil.com", "https://a.example.com/x", "https://evil.com@a.example.com",
		"https://a.example.com@evil.com", "https://evil.com\\@a.example.com", "javascript:alert(1)", "https://a.example.com:443/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		out := SafeRedirect(target, cfg, "/")
		if out == "/" {
			return
		}
		ok := false
		if strings.HasPrefix(out, "/") {
			ok = len(out) == 1 || out[1] != '/' && out[1] != '\\'
		} else {
			h := browserHost(out)
			ok = strings.HasPrefix(out, "https://") && (h == "example.com" || strings.HasSuffix(h, ".example.com"))
		}
		for i := 0; i < len(out); i++ {
			if c := out[i]; c < 0x21 || c == 0x7f || c == '\\' {
				ok = false
			}
		}
		if !ok {
			t.Fatalf("바깥 주소로 보낼 수 있음: %q → %q", target, out)
		}
	})
}

func FuzzJWT(f *testing.F) {
	f.Add("eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20ifQ.c2ln")
	f.Add("a.b.c")
	f.Add("..")
	f.Fuzz(func(t *testing.T, tok string) {
		j, err := SplitJWT(tok)
		if err != nil {
			return
		}
		if j.verifyRS256(jwkSet{}) == nil {
			t.Fatal("키 없이 서명 확인 통과")
		}
		_, _ = CheckClaims(j.Claims, "client.apps.googleusercontent.com", "nonce", 1700000000)
	})
}
