package server

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/hub/store"
)

// 점검 결과에서 단계 하나를 찾는다.
func diagStepOf(t *testing.T, r diagResult, key string) diagStep {
	t.Helper()
	for _, s := range r.Steps {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("단계 %s 없음: %+v", key, r.Steps)
	return diagStep{}
}

// 입구 서버 하나(공인 IP 203.0.113.10, 접속 중)와 외부 공개 서비스 하나를 만든다.
func diagSetup(t *testing.T) (*Server, store.Service, int64, *httptest.Server) {
	t.Helper()
	s, hs := testServer(t)
	id, key := enroll(t, s, "edge")
	w := dial(t, hs)
	w.auth(id, key, "v9")
	waitFor(t, func() bool { return s.connected(id) })
	if _, err := store.SetNodeEdge(s.db, id, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("INSERT INTO reach (node_id, report, at) VALUES (?, ?, ?)", id,
		`{"stun":{"ok":true,"public_ip":"203.0.113.10"}}`, s.now()); err != nil {
		t.Fatal(err)
	}
	sv := store.NewService()
	sv.Name, sv.Host, sv.Upstream, sv.NodeID = "앱", "app.example.com", "127.0.0.1:8080", &id
	sv, err := s.db.CreateService(sv, s.now())
	if err != nil {
		t.Fatal(err)
	}
	s.diag.lookup = func(context.Context, string) ([]string, error) { return []string{"203.0.113.10"}, nil }
	s.diag.certFor = func(_ context.Context, ip, host string) (*x509.Certificate, error) {
		if ip != "203.0.113.10" || host != "app.example.com" {
			t.Errorf("인증서 확인 대상 %s %s", ip, host)
		}
		return &x509.Certificate{NotAfter: time.Now().Add(60 * 24 * time.Hour),
			Issuer: pkix.Name{Organization: []string{"Let's Encrypt"}}}, nil
	}
	return s, sv, id, hs
}

func setVerify(t *testing.T, s *Server, id int64, js string) {
	t.Helper()
	if _, err := s.db.Exec("UPDATE reach SET verify = ?, verified_at = ? WHERE node_id = ?", js, s.now(), id); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnoseAllGood(t *testing.T) {
	s, sv, id, _ := diagSetup(t)
	setVerify(t, s, id, `{"tested":true,"ports":[{"port":80,"open":true},{"port":443,"open":true}]}`)
	s.health.record(sv.ID, true, 200, "", s.now(), 12)
	r := s.diagnoseService(context.Background(), sv)
	if r.State != "ok" {
		t.Fatalf("전체 %s: %+v", r.State, r.Steps)
	}
	for k, want := range map[string]string{"edge": "ok", "dns": "ok", "ports": "ok", "tls": "ok", "app": "ok", "access": "info"} {
		if got := diagStepOf(t, r, k).State; got != want {
			t.Errorf("%s: %s, 기대 %s", k, got, want)
		}
	}
	if !strings.Contains(diagStepOf(t, r, "tls").Text, "Let's Encrypt") {
		t.Error("발급자 없음")
	}
	if !strings.Contains(diagStepOf(t, r, "access").Text, "로그인한 사람만") {
		t.Error("접근 안내")
	}
}

func TestDiagnoseProblems(t *testing.T) {
	s, sv, id, _ := diagSetup(t)

	// 포트 시험 안 함 → 건너뜀, 인증서는 그래도 본다. 앱 확인 전 → 건너뜀
	r := s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "ports"); st.State != "skip" {
		t.Errorf("포트 %+v", st)
	}
	if st := diagStepOf(t, r, "app"); st.State != "skip" {
		t.Errorf("앱 %+v", st)
	}

	// DNS가 다른 곳을 가리킴 → 실패, 할 일에 입구 IP
	s.diag.lookup = func(context.Context, string) ([]string, error) { return []string{"198.51.100.7"}, nil }
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "dns"); st.State != "fail" || !strings.Contains(st.Fix, "203.0.113.10") {
		t.Errorf("DNS 다름 %+v", st)
	}
	if r.State != "fail" {
		t.Error("전체가 실패가 아님")
	}
	// DNS 없음
	s.diag.lookup = func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "dns"); st.State != "fail" || !strings.Contains(st.Fix, "app.example.com → 203.0.113.10") {
		t.Errorf("DNS 없음 %+v", st)
	}

	// 443 닫힘 → 실패, 인증서는 확인하지 않는다
	setVerify(t, s, id, `{"tested":true,"ports":[{"port":80,"open":true},{"port":443,"open":false}]}`)
	s.diag.certFor = func(context.Context, string, string) (*x509.Certificate, error) {
		t.Error("443이 닫혔는데 인증서 확인")
		return nil, errors.New("x")
	}
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "ports"); st.State != "fail" {
		t.Errorf("443 닫힘 %+v", st)
	}
	if st := diagStepOf(t, r, "tls"); st.State != "skip" {
		t.Errorf("인증서 %+v", st)
	}

	// 80만 닫힘 → 경고, 인증서 이름이 다름 → 실패
	setVerify(t, s, id, `{"tested":true,"ports":[{"port":80,"open":false},{"port":443,"open":true}]}`)
	s.diag.certFor = func(context.Context, string, string) (*x509.Certificate, error) {
		return nil, x509.HostnameError{Certificate: &x509.Certificate{}, Host: "app.example.com"}
	}
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "ports"); st.State != "warn" {
		t.Errorf("80 닫힘 %+v", st)
	}
	if st := diagStepOf(t, r, "tls"); st.State != "fail" || !strings.Contains(st.Text, "다른 인증서") {
		t.Errorf("인증서 이름 %+v", st)
	}
	// 곧 만료 → 경고
	s.diag.certFor = func(context.Context, string, string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(5 * 24 * time.Hour)}, nil
	}
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "tls"); st.State != "warn" || !strings.Contains(st.Text, "만료") {
		t.Errorf("곧 만료 %+v", st)
	}

	// 앱 응답 없음
	s.health.record(sv.ID, false, 0, "connection refused", s.now(), 0)
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "app"); st.State != "fail" || !strings.Contains(st.Fix, sv.Upstream) {
		t.Errorf("앱 %+v", st)
	}

	// 입구 지정 해제 → 입구 없음
	if _, err := store.SetNodeEdge(s.db, id, false); err != nil {
		t.Fatal(err)
	}
	r = s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "edge"); st.State != "fail" {
		t.Errorf("입구 없음 %+v", st)
	}
	if st := diagStepOf(t, r, "tls"); st.State != "skip" {
		t.Errorf("입구 없을 때 인증서 %+v", st)
	}
}

func TestDiagnoseInternalOnly(t *testing.T) {
	s, sv, _, _ := diagSetup(t)
	sv.External, sv.Internal = false, true
	s.diag.lookup = func(context.Context, string) ([]string, error) {
		t.Error("내부 전용인데 DNS 조회")
		return nil, nil
	}
	r := s.diagnoseService(context.Background(), sv)
	if st := diagStepOf(t, r, "devnet"); st.State != "fail" {
		t.Errorf("내부 길 꺼짐 %+v", st)
	}
	for _, st := range r.Steps {
		if st.Key == "dns" || st.Key == "tls" || st.Key == "ports" {
			t.Errorf("내부 전용에 %s", st.Key)
		}
	}
	if !strings.Contains(diagStepOf(t, r, "access").Text, "내 기기") {
		t.Error("접근 안내")
	}
}

func TestDiagnoseRoute(t *testing.T) {
	s, sv, _, hs := diagSetup(t)
	admin := loginAs(t, s, "a@example.com", store.RoleAdmin)
	op := loginAs(t, s, "o@example.com", store.RoleOperator) // 서버를 받지 않은 관리자
	path := "/api/services/diagnose"
	b := `{"id":` + strconv.FormatInt(sv.ID, 10) + `}`
	if code, _ := call(t, hs, op, "POST", path, b); code != 404 {
		t.Fatalf("받지 않은 서버의 서비스 점검 %d", code)
	}
	calls := 0
	s.diag.lookup = func(context.Context, string) ([]string, error) { calls++; return []string{"203.0.113.10"}, nil }
	code, m := call(t, hs, admin, "POST", path, b)
	if code != 200 || m["state"] == nil || len(m["steps"].([]any)) == 0 {
		t.Fatalf("점검 %d %v", code, m)
	}
	// 5초 안에 다시 누르면 앞 결과
	call(t, hs, admin, "POST", path, b)
	if calls != 1 {
		t.Errorf("DNS 조회 %d번", calls)
	}
	// 서비스 목록에 마지막 결과
	_, list := call(t, hs, admin, "GET", "/api/services", "")
	found := false
	for _, x := range list["services"].([]any) {
		if sm := x.(map[string]any); sm["id"] == float64(sv.ID) && sm["diag"] != nil {
			found = true
		}
	}
	if !found {
		t.Error("목록에 점검 결과 없음")
	}
	if code, _ := call(t, hs, admin, "POST", path, `{"id":9999}`); code != 404 {
		t.Errorf("없는 서비스 %d", code)
	}
}
