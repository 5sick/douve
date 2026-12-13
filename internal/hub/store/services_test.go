package store

import (
	"errors"
	"strings"
	"testing"
)

// C++ hub/tests/services_test.cc·devnet_test.cc를 옮긴 것

const hub = "douve.example.com"

func svc(host, upstream, auth string) Service {
	s := NewService()
	s.Name, s.Host, s.Upstream, s.Auth = "Kuma", host, upstream, auth
	return s
}

func TestServiceValidationNormalizes(t *testing.T) {
	s := svc("Kuma.Example.COM.", "10.200.0.3:03001", "douve")
	s.PublicPaths = []string{"/api/push/"}
	if why := ValidateService(&s, hub); why != "" || s.Host != "kuma.example.com" || s.Upstream != "10.200.0.3:3001" || s.Name != "kuma" {
		t.Fatal(why, s)
	}
	p := svc("a.example.com", "localhost:80", "public")
	p.PublicPaths = []string{"/x"}
	if ValidateService(&p, hub) != "" || len(p.PublicPaths) != 0 {
		t.Fatal(p)
	}
	m := svc("old.example.com", "10.0.0.1:80", "moat")
	if ValidateService(&m, "hub.example.com") != "" || m.Auth != "douve" {
		t.Fatal("이전 이름 moat")
	}
}

func TestServiceValidationRejects(t *testing.T) {
	bad := func(s Service) bool { return ValidateService(&s, hub) != "" }
	for _, c := range [][3]string{
		{"douve.example.com", "10.0.0.1:80", "douve"}, {"localhost", "10.0.0.1:80", "douve"},
		{"a_b.example.com", "10.0.0.1:80", "douve"}, {"-a.example.com", "10.0.0.1:80", "douve"},
		{"a.example.com", "http://10.0.0.1:80", "douve"}, {"a.example.com", "10.0.0.1", "douve"},
		{"a.example.com", "10.0.0.1:0", "douve"}, {"a.example.com", "10.0.0.1:65536", "douve"},
		{"a.example.com", "10.0.0.1:80/x", "douve"}, {"a.example.com", "10.0.0.1:8a", "douve"},
		{"a.example.com", "10.0.0.1:80", "none"},
	} {
		if !bad(svc(c[0], c[1], c[2])) {
			t.Error("accepted", c)
		}
	}
	for _, p := range []string{"/", "/../admin", "api", "/a b"} {
		s := svc("a.example.com", "10.0.0.1:80", "douve")
		s.PublicPaths = []string{p}
		if !bad(s) {
			t.Error("path accepted", p)
		}
	}
	n := svc("a.example.com", "10.0.0.1:80", "douve")
	n.Name = "한글"
	if !bad(n) {
		t.Error("한글 이름")
	}
}

func TestServiceRouteOptions(t *testing.T) {
	s := svc("app.example.com", "10.0.0.1:80", "douve")
	s.PathPrefix, s.StripPrefix = "/api/", true
	if ValidateService(&s, hub) != "" || s.PathPrefix != "/api" {
		t.Fatal(s.PathPrefix)
	}
	root := svc("app.example.com", "10.0.0.1:80", "douve")
	root.StripPrefix = true
	if ValidateService(&root, hub) != "" || root.StripPrefix {
		t.Fatal("root strip")
	}
	for _, p := range []string{"api", "/a b", "/../x", "/a?b", "/%2e"} {
		b := svc("app.example.com", "10.0.0.1:80", "douve")
		b.PathPrefix = p
		if ValidateService(&b, hub) == "" {
			t.Error("prefix accepted", p)
		}
	}
	r := svc("example.com", "", "douve")
	r.Kind, r.RedirectTo = "redirect", "https://douve.example.com/"
	if ValidateService(&r, hub) != "" || r.Auth != "public" {
		t.Fatal(r)
	}
	r.HostHeader, r.Timeout, r.Icon = " bad", 99, "ok-icon"
	if ValidateService(&r, hub) != "" || r.HostHeader != "" || r.Timeout != 0 {
		t.Fatal("리디렉션은 프록시 값을 비운다", r)
	}
	r.Icon = "../x"
	if ValidateService(&r, hub) == "" {
		t.Fatal("리디렉션 아이콘 이름 검사")
	}
	r.Icon = ""
	r.RedirectTo = "http://x.example.com/\x00"
	if ValidateService(&r, hub) == "" {
		t.Fatal("제어 문자")
	}
	r.RedirectTo = "javascript:alert(1)"
	if ValidateService(&r, hub) == "" {
		t.Fatal("javascript")
	}
	x := svc("pve.example.com", "10.0.0.5:8006", "douve")
	x.UpstreamTLS, x.Timeout, x.HostHeader = 2, 300, "pve.local"
	if ValidateService(&x, hub) != "" {
		t.Fatal(x)
	}
	x.UpstreamTLS = 3
	if ValidateService(&x, hub) == "" {
		t.Fatal("tls 3")
	}
	x.UpstreamTLS, x.Timeout = 1, 5000
	if ValidateService(&x, hub) == "" {
		t.Fatal("timeout")
	}
	k := svc("x.example.com", "10.0.0.1:80", "douve")
	k.Kind = "tcp"
	if ValidateService(&k, hub) == "" {
		t.Fatal("tcp")
	}
	in := svc("app.example.com", "10.200.0.2:8080", "douve")
	in.Internal, in.External = false, false
	if ValidateService(&in, hub) == "" {
		t.Fatal("둘 다 끔")
	}
}

func taken(err error) bool { return errors.Is(err, ErrServiceTaken) }

func TestServiceCRUDAndUniqueness(t *testing.T) {
	db := mem(t)
	a := svc("kuma.example.com", "10.200.0.3:3001", "douve")
	ValidateService(&a, hub)
	created, err := db.CreateService(a, 100)
	if err != nil {
		t.Fatal(err)
	}
	dup := a
	dup.Name = "other"
	if _, err := db.CreateService(dup, 101); !taken(err) {
		t.Fatal("도메인 중복", err)
	}
	b := svc("home.example.com", "10.200.0.2:3000", "douve")
	b.Name = "home"
	ValidateService(&b, hub)
	cb, _ := db.CreateService(b, 102)
	cb.Host = "kuma.example.com"
	if err := db.UpdateService(cb, 103); !taken(err) {
		t.Fatal("다른 서비스 도메인으로", err)
	}
	cb.Host, cb.PublicPaths = "home2.example.com", []string{"/api/"}
	if err := db.UpdateService(cb, 103); err != nil {
		t.Fatal(err)
	}
	if got, _ := FindService(db, cb.ID); got.Host != "home2.example.com" || len(got.PublicPaths) != 1 {
		t.Fatal(got)
	}
	if l, _ := ListServices(db); len(l) != 2 {
		t.Fatal(l)
	}
	DeleteService(db, created.ID)
	if l, _ := ListServices(db); len(l) != 1 {
		t.Fatal(l)
	}
	ghost := cb
	ghost.ID, ghost.Name, ghost.Host = 999, "ghost", "ghost.example.com"
	if err := db.UpdateService(ghost, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// 같은 도메인, 다른 경로는 되고 같은 경로는 안 된다
	w := svc("app.example.com", "10.0.0.1:80", "douve")
	w.Name = "web"
	ValidateService(&w, hub)
	api := svc("app.example.com", "10.0.0.2:8080", "douve")
	api.Name, api.PathPrefix = "api", "/api"
	ValidateService(&api, hub)
	d := svc("app.example.com", "10.0.0.3:1", "douve")
	d.Name, d.PathPrefix = "dup", "/api"
	ValidateService(&d, hub)
	_, e1 := db.CreateService(w, 1)
	_, e2 := db.CreateService(api, 1)
	_, e3 := db.CreateService(d, 1)
	if e1 != nil || e2 != nil || !taken(e3) {
		t.Fatal(e1, e2, e3)
	}
}

// 모든 필드가 저장·조회에서 그대로 유지되는지 (열 목록·바인딩 누락 방지)
func TestServiceAllFieldsRoundTrip(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (7, 'n7', x'01', 0)")
	seven := int64(7)
	s := svc("app.example.com", "10.0.0.9:8443", "douve")
	s.Name, s.NodeID, s.PublicPaths, s.PathPrefix, s.StripPrefix = "full", &seven, []string{"/hook/"}, "/api", true
	s.UpstreamTLS, s.HostHeader, s.Timeout, s.Group, s.Description = 2, "inner.local", 42, "그룹", "설명"
	s.Icon, s.OnHome, s.Position, s.Origin, s.Internal = "grafana", false, 3, "node", true
	if why := ValidateService(&s, hub); why != "" {
		t.Fatal(why)
	}
	c, err := db.CreateService(s, 100)
	if err != nil {
		t.Fatal(err)
	}
	want := s
	want.ID, want.CreatedAt, want.UpdatedAt = c.ID, 100, 100
	if !sameService(c, want) {
		t.Fatalf("%+v\n%+v", c, want)
	}
	c.Timeout = 43
	db.UpdateService(c, 101)
	if again, _ := FindService(db, c.ID); again.Timeout != 43 || again.Origin != "node" || again.UpdatedAt != 101 {
		t.Fatal(again) // 갱신해도 만든 곳 유지
	}
	// 기존 서비스(마이그레이션 전 행)는 외부만
	db.Exec("INSERT INTO services (name, host, upstream, created_at, updated_at) VALUES ('old', 'old.example.com', '10.0.0.1:80', 0, 0)")
	l, _ := ListServices(db)
	for _, x := range l {
		if x.Name == "old" && (!x.External || x.Internal) {
			t.Fatal(x)
		}
	}
}

func sameService(a, b Service) bool {
	return a.ID == b.ID && a.Name == b.Name && *a.NodeID == *b.NodeID && a.Upstream == b.Upstream &&
		strings.Join(a.PublicPaths, ",") == strings.Join(b.PublicPaths, ",") && a.PathPrefix == b.PathPrefix &&
		a.StripPrefix == b.StripPrefix && a.UpstreamTLS == b.UpstreamTLS && a.HostHeader == b.HostHeader &&
		a.Timeout == b.Timeout && a.Group == b.Group && a.Description == b.Description && a.Icon == b.Icon &&
		a.OnHome == b.OnHome && a.Position == b.Position && a.Origin == b.Origin && a.Internal == b.Internal &&
		a.External == b.External && a.Kind == b.Kind && a.Auth == b.Auth && a.CreatedAt == b.CreatedAt
}

func TestLoopbackUpstream(t *testing.T) {
	if !IsLoopbackUpstream("127.0.0.1:8080") || !IsLoopbackUpstream("localhost:80") ||
		IsLoopbackUpstream("10.200.0.2:8080") || IsLoopbackUpstream("1270.0.0.1:80") {
		t.Fatal()
	}
}

func TestDevnetSettingsRoundtrip(t *testing.T) {
	db := mem(t)
	s := LoadDevnet(db)
	if s.Enabled || s.Port != 51821 {
		t.Fatal(s)
	}
	s.Enabled, s.Port, s.Endpoint, s.GatewayKey, s.GatewayNode = true, 40000, "vpn.example.com", GenerateWgKeyPair().PublicKey, 3
	SaveDevnet(db, s, 1)
	if got := LoadDevnet(db); got != s || ValidateDevnet(got) != "" {
		t.Fatal(got)
	}
	s.Port = 80
	if ValidateDevnet(s) == "" {
		t.Fatal("port")
	}
	s.Port, s.Endpoint = 51821, "vpn.example.com:51821/x"
	if ValidateDevnet(s) == "" {
		t.Fatal("endpoint")
	}
	// C++ Hub가 저장한 형식도 읽는다
	PutSetting(db, "devnet", `{"enabled":true,"endpoint":"","gateway_key":"","gateway_node":0,"port":51999}`, 1)
	if got := LoadDevnet(db); !got.Enabled || got.Port != 51999 {
		t.Fatal(got)
	}
}

func TestDevnetKeys(t *testing.T) {
	a, b := GenerateWgKeyPair(), GenerateWgKeyPair()
	if !ValidWgKey(a.PublicKey) || !ValidWgKey(a.PrivateKey) || len(a.PublicKey) != 44 || a.PublicKey == b.PublicKey {
		t.Fatal(a)
	}
	if ValidWgKey("") || ValidWgKey("abc") {
		t.Fatal()
	}
	u := strings.NewReplacer("+", "-", "/", "_").Replace(a.PublicKey)
	if u != a.PublicKey && ValidWgKey(u) {
		t.Fatal("표준 base64만")
	}
}

func TestDevnetDevices(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO users (id, email, created_at) VALUES (1, 'a@x', 0), (2, 'b@x', 0)")
	k1, k2 := GenerateWgKeyPair(), GenerateWgKeyPair()
	d1, err := db.CreateDevice(1, "  아이폰 ", k1.PublicKey, 10)
	if err != nil || d1.IP != "10.201.0.2" || d1.Name != "아이폰" {
		t.Fatal(d1, err)
	}
	if d2, _ := db.CreateDevice(2, "맥북", k2.PublicKey, 11); d2.IP != "10.201.0.3" {
		t.Fatal(d2)
	}
	for _, c := range [][2]string{{"중복", k1.PublicKey}, {"", GenerateWgKeyPair().PublicKey},
		{"<script>", GenerateWgKeyPair().PublicKey}, {"x", "not-a-key"}} {
		var ue UserError
		if _, err := db.CreateDevice(1, c[0], c[1], 12); !errors.As(err, &ue) {
			t.Error("accepted", c, err)
		}
	}
	if l, _ := ListDevicesOf(db, 1); len(l) != 1 {
		t.Fatal(l)
	}
	DeleteDevice(db, d1.ID)
	if d3, _ := db.CreateDevice(2, "폰", GenerateWgKeyPair().PublicKey, 13); d3.IP != "10.201.0.2" {
		t.Fatal("지운 주소 다시 쓰기", d3)
	}
	db.Exec("DELETE FROM users WHERE id = 2")
	if l, _ := ListDevices(db); len(l) != 0 {
		t.Fatal("사용자를 지우면 기기도")
	}
}

func TestDeviceConfig(t *testing.T) {
	s := DevnetSettings{Port: 51821, GatewayKey: "GW+key/abc="}
	c := DeviceConfig(s, "douve.example.com", "PRIV=", "10.201.0.5")
	for _, want := range []string{"PrivateKey = PRIV=\n", "Address = 10.201.0.5/32\n", "DNS = 10.201.0.1\n",
		"PublicKey = GW+key/abc=\n", "Endpoint = douve.example.com:51821\n", "AllowedIPs = 10.201.0.0/24\n"} {
		if !strings.Contains(c, want) {
			t.Error(want)
		}
	}
	s.Endpoint = "2001:db8::1"
	if !strings.Contains(DeviceConfig(s, "x", "P", "10.201.0.5"), "Endpoint = [2001:db8::1]:51821") {
		t.Fatal("IPv6")
	}
}
