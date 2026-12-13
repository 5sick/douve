package store

import "testing"

// 서비스 입력 검증: 통과한 값은 입구 라우팅 표·nginx에 들어가도 안전한 모양이어야 한다.
func FuzzValidateService(f *testing.F) {
	f.Add("Kuma", "Kuma.Example.COM.", "10.0.0.1:03001", "douve", "/api/", "proxy", "", "", "/push/")
	f.Add("r", "go.example.com", "", "public", "/", "redirect", "https://x.example.com/", "", "")
	f.Fuzz(func(t *testing.T, name, host, upstream, auth, prefix, kind, redirect, hostHeader, path string) {
		s := NewService()
		s.Name, s.Host, s.Upstream, s.Auth, s.PathPrefix, s.Kind, s.RedirectTo, s.HostHeader = name, host, upstream, auth, prefix, kind, redirect, hostHeader
		s.PublicPaths = []string{path}
		if ValidateService(&s, "douve.example.com") != "" {
			return
		}
		if s.Host == "douve.example.com" || !ValidHostname(s.Host, 2) || s.PathPrefix == "" || s.PathPrefix[0] != '/' {
			t.Fatalf("잘못된 값 통과: %+v", s)
		}
		for _, v := range append([]string{s.Name, s.Upstream, s.PathPrefix, s.RedirectTo, s.HostHeader}, s.PublicPaths...) {
			for i := 0; i < len(v); i++ {
				if c := v[i]; c < 0x20 || c == ' ' || c == '"' || c == '\n' {
					t.Fatalf("제어·공백 문자 통과: %q", v)
				}
			}
		}
	})
}
