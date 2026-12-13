package i18n

import "testing"

// C++ Hub hub/tests/i18n_test.cc와 같은 사례
func TestBuiltinDictionary(t *testing.T) {
	cur = nil
	cases := map[string]string{
		"로그인이 필요합니다":                         "Sign-in required",
		"🔴 [node1] 응답 없음 (마지막 접속 5분 전)":      "🔴 [node1] Not responding (last seen 5 min ago)",
		"✅ [node3] 해소: 메모리 사용률 91% (2시간 지속)": "✅ [node3] Resolved: Memory usage 91% (lasted 2h)",
		"🛡️ [n2] 보안 이슈 2건\n• 🛡️ [n2] SSH 로그인: bob (1.2.3.4, publickey)\n확인: https://m.example.com/security": "🛡️ [n2] 2 security issues\n• 🛡️ [n2] SSH login: bob (1.2.3.4, publickey)\nReview: https://m.example.com/security",
		"사전에 없는 문장":            "사전에 없는 문장",
		"plain text":           "plain text",
		" · 서비스 3개 · 응답 없음 1개": " · 3 services · 1 not responding",
		"🛡️ [a] 보안 이슈 1건":      "🛡️ [a] 1 security issue",
		"🛡️ [a] 보안 이슈 3건":      "🛡️ [a] 3 security issues",
	}
	for in, want := range cases {
		if got := Translate(in, "en"); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	if Translate("로그인이 필요합니다", "ko") != "로그인이 필요합니다" {
		t.Fatal("ko")
	}
}

func TestNumericPlaceholder(t *testing.T) {
	LoadDictionary([]byte(`{"{n}개": "{n} items", "{a} 님": "Mr. {a}"}`))
	defer func() { cur = nil }()
	if Translate("3개", "en") != "3 items" || Translate("세개", "en") != "세개" || Translate("김 님", "en") != "Mr. 김" {
		t.Fatal(Translate("3개", "en"), Translate("세개", "en"), Translate("김 님", "en"))
	}
}
