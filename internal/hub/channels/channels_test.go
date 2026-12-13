package channels

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/store"
)

// C++ hub/tests/channels_test.cc를 옮긴 것

func ch(kind, cfg string) Channel {
	c := Channel{Kind: kind, Enabled: true}
	json.Unmarshal([]byte(cfg), &c.Config)
	return c
}

func header(p Post, k string) string {
	for _, h := range p.Headers {
		if h[0] == k {
			return h[1]
		}
	}
	return ""
}

func TestValidate(t *testing.T) {
	n := ch("ntfy", `{"topic":"douve-alerts_1","server":"https://ntfy.example.com/"}`)
	if Validate(&n) != "" || n.str("server") != "https://ntfy.example.com" || n.Name != "ntfy" {
		t.Fatal(n)
	}
	d := ch("ntfy", `{"topic":"x"}`)
	if Validate(&d) != "" || d.str("server") != "https://ntfy.sh" {
		t.Fatal(d)
	}
	for _, c := range [][2]string{
		{"ntfy", `{"topic":"bad topic"}`}, {"ntfy", `{"topic":"a","server":"ftp://x"}`},
		{"discord", `{"url":"https://evil.example/api/webhooks/123/abc"}`},
		{"webhook", `{"url":"https://user@evil.com/x"}`}, {"webhook", `{"url":"https://x.com/a\nb"}`},
		{"webhook", `{"url":"https://x.com/a","audit":true}`}, {"email", `{}`},
	} {
		x := ch(c[0], c[1])
		if Validate(&x) == "" {
			t.Error("accepted", c)
		}
	}
	for _, c := range [][2]string{
		{"discord", `{"url":"https://discord.com/api/webhooks/123/abc_DEF-1"}`},
		{"slack", `{"url":"https://hooks.slack.com/services/T0/B0/xyz"}`},
		{"webhook", `{"url":"http://192.168.0.5:8080/hook","secret":"s3"}`},
	} {
		x := ch(c[0], c[1])
		if why := Validate(&x); why != "" {
			t.Error(c, why)
		}
	}
	extra := ch("slack", `{"url":"https://hooks.slack.com/services/a","x":"y"}`)
	if Validate(&extra) != "" || extra.has("x") {
		t.Fatal("알 수 없는 키를 버리지 않음")
	}
}

func body(t *testing.T, p Post) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(p.Body), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRequests(t *testing.T) {
	n := ch("ntfy", `{"server":"https://ntfy.sh","topic":"t1","token":"tk_abc"}`)
	r := n.Request("🔴 [web-1] 응답 없음", 1000)
	if r.URL != "https://ntfy.sh/t1" || r.Body != "🔴 [web-1] 응답 없음" || header(r, "Priority") != "high" ||
		header(r, "Authorization") != "Bearer tk_abc" || header(n.Request("✅ 해소", 1000), "Priority") != "default" {
		t.Fatal(r)
	}
	d := ch("discord", `{"url":"https://discord.com/api/webhooks/1/a"}`)
	bd := body(t, d.Request("@everyone hi", 1000))
	if p, ok := bd["allowed_mentions"].(map[string]any)["parse"].([]any); bd["content"] != "@everyone hi" || !ok || len(p) != 0 {
		t.Fatal(bd)
	}
	if c := body(t, d.Request(strings.Repeat("x", 3000), 1))["content"].(string); len(c) >= 2000 {
		t.Fatal(len(c))
	}
	s := ch("slack", `{"url":"https://hooks.slack.com/services/a"}`)
	if v := body(t, s.Request("<!channel> a & b", 1))["text"]; v != "&lt;!channel&gt; a &amp; b" {
		t.Fatal(v)
	}
	w := ch("webhook", `{"url":"https://x.example/h","secret":"k"}`)
	rw := w.Request("hello", 1700000000)
	bw := body(t, rw)
	m := hmac.New(sha256.New, []byte("k"))
	m.Write([]byte("1700000000." + rw.Body))
	if bw["text"] != "hello" || bw["source"] != "douve" || bw["time"] != 1700000000.0 ||
		header(rw, "X-Douve-Timestamp") != "1700000000" ||
		header(rw, "X-Douve-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Fatal(rw)
	}
	if header(ch("webhook", `{"url":"https://x.example/h"}`).Request("x", 1), "X-Douve-Signature") != "" {
		t.Fatal("서명 비밀값 없이 서명")
	}
	// 감사 기록 묶음
	uid := int64(3)
	a := ch("webhook", `{"url":"https://x.example/h","secret":"k","audit":true}`)
	ab := body(t, a.AuditRequest([]store.AuditRow{{ID: 1, TS: 2, UserID: &uid, Event: "login", Hash: []byte{1, 2}}}, make([]byte, 32), 5))
	recs := ab["records"].([]any)
	if !a.SendsAudit() || ab["type"] != "audit" || ab["prev_hash"] != strings.Repeat("00", 32) || len(recs) != 1 ||
		recs[0].(map[string]any)["hash"] != "0102" || recs[0].(map[string]any)["user_id"] != 3.0 {
		t.Fatal(ab)
	}
}

func TestMaskAndStore(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	d := ch("discord", `{"url":"https://discord.com/api/webhooks/123/SECRETTOKENabcd"}`)
	d.Name = "내 디스코드"
	if Validate(&d) != "" {
		t.Fatal()
	}
	d.ID, _ = Create(db, d, 5)
	got, _ := Find(db, d.ID)
	if j := got.JSON(); j["target"] != "https://discord.com/…abcd" || got.Name != "내 디스코드" {
		t.Fatal(j)
	}
	n := ch("ntfy", `{"topic":"secret-topic","token":"tk"}`)
	Validate(&n)
	n.ID, _ = Create(db, n, 6)
	got, _ = Find(db, n.ID)
	if j := got.JSON(); j["target"] != "https://ntfy.sh/se…" || j["has_token"] != true {
		t.Fatal(j)
	}
	if l, _ := List(db); len(l) != 2 {
		t.Fatal(l)
	}
	store.PutSetting(db, ExportKey(d.ID), "9", 1)
	if ok, _ := SetEnabled(db, n.ID, false); !ok {
		t.Fatal()
	}
	if got, _ = Find(db, n.ID); got.Enabled {
		t.Fatal("enabled")
	}
	if ok, _ := Delete(db, d.ID); !ok {
		t.Fatal()
	}
	if _, has := store.GetSetting(db, ExportKey(d.ID)); has {
		t.Fatal("내보내기 위치가 남음")
	}
	if l, _ := List(db); len(l) != 1 {
		t.Fatal(l)
	}
}
