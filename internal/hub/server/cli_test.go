package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

func bearer(t *testing.T, hs *httptest.Server, token, path, body string) (int, map[string]any) {
	t.Helper()
	rq, _ := http.NewRequest(http.MethodPost, hs.URL+path, strings.NewReader(body))
	rq.Header.Set("Authorization", "Bearer "+token)
	rq.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return resp.StatusCode, m
}

func testSSHKey(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

func cliToken(t *testing.T, s *Server, email string, role store.Role, nodes []int64) (string, int64) {
	t.Helper()
	u, err := store.FindOrCreateUser(s.db, email, s.now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, u.ID, role, nodes, nil) }); err != nil {
		t.Fatal(err)
	}
	tok, err := store.CreateCLIToken(s.db, u.ID, "laptop", s.now())
	if err != nil {
		t.Fatal(err)
	}
	return tok, u.ID
}

func sshServer(t *testing.T) (*Server, *httptest.Server, int64, ed25519.PrivateKey, *wsClient) {
	t.Helper()
	s, hs := testServer(t)
	f := s.settings.Features()
	f.SSH = true
	if err := s.settings.SaveFeatures(s.db, f, s.now()); err != nil {
		t.Fatal(err)
	}
	id, key := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, key, "v1")
	waitWelcomed(t, s, id)
	agent.send(map[string]any{"type": "inventory", "terminal_users": []string{"ubuntu"}})
	deadline := time.Now().Add(3 * time.Second)
	for !s.terminalUserAllowed(id, "ubuntu") {
		if time.Now().After(deadline) {
			t.Fatal("인벤토리가 반영되지 않음")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s, hs, id, key, agent
}

func dialSSH(t *testing.T, hs *httptest.Server, token, id string) (*websocket.Conn, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(hs.URL, "http")+"/api/ssh/stream?id="+id,
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}}})
	if err != nil {
		if resp != nil {
			return nil, resp.StatusCode
		}
		t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	t.Cleanup(func() { c.CloseNow() })
	return c, 101
}

// 접속 요청은 만든 사람의 것이다: 남은 볼 수도, 승인할 수도, 통로를 열 수도 없다. 권한 없는 서버는 요청부터 거부한다.
func TestSSHRequestBelongsToItsUser(t *testing.T) {
	s, hs, id, _, _ := sshServer(t)
	mine, _ := cliToken(t, s, "me@example.com", store.RoleOperator, []int64{id})
	other, _ := cliToken(t, s, "other@example.com", store.RoleOperator, []int64{id})
	stranger, _ := cliToken(t, s, "stranger@example.com", store.RoleOperator, nil)
	appOnly, _ := cliToken(t, s, "app@example.com", store.RoleApp, nil)
	key := testSSHKey(t)
	req := `{"node":"web","user":"ubuntu","public_key":"` + key + `"}`

	if code, _ := bearer(t, hs, stranger, "/api/ssh/request", req); code != 404 {
		t.Errorf("권한 없는 서버: %d", code)
	}
	if code, _ := bearer(t, hs, appOnly, "/api/ssh/request", req); code != 401 {
		t.Errorf("앱 사용자: %d", code)
	}
	if code, _ := bearer(t, hs, mine, "/api/ssh/request", `{"node":"web","user":"root","public_key":"`+key+`"}`); code != 403 {
		t.Errorf("허용되지 않은 계정: %d", code)
	}
	if code, _ := bearer(t, hs, mine, "/api/ssh/request", `{"node":"web","user":"ubuntu","public_key":"ssh-rsa AAAA"}`); code != 400 {
		t.Errorf("다른 종류의 키: %d", code)
	}
	code, m := bearer(t, hs, mine, "/api/ssh/request", req)
	rid, _ := m["id"].(string)
	if code != 200 || len(rid) < 24 || m["node"] != "web" {
		t.Fatal(code, m)
	}
	// 남의 로그인으로는 보이지 않는다
	otherSess := loginAs(t, s, "other@example.com", store.RoleOperator)
	if code, _ := call(t, hs, otherSess, "GET", "/api/ssh/request?id="+rid, ""); code != 404 {
		t.Errorf("남의 요청 보기: %d", code)
	}
	mySess := loginAs(t, s, "me@example.com", store.RoleOperator)
	if code, m := call(t, hs, mySess, "GET", "/api/ssh/request?id="+rid, ""); code != 200 || m["user"] != "ubuntu" || m["approved"] != false {
		t.Errorf("내 요청 보기: %d %v", code, m)
	}
	// 남의 토큰으로는 통로를 열 수 없다
	if _, code := dialSSH(t, hs, other, rid); code != 404 {
		t.Errorf("남의 토큰으로 통로: %d", code)
	}
	if _, code := dialSSH(t, hs, "dv_nope", rid); code != 401 {
		t.Errorf("없는 토큰으로 통로: %d", code)
	}
}

// 승인 전에는 Agent에 아무것도 보내지 않고, 승인되면 서명·키를 실어 한 번만 잇는다.
func TestSSHStreamWaitsForApproval(t *testing.T) {
	s, hs, id, key, agent := sshServer(t)
	tok, userID := cliToken(t, s, "me@example.com", store.RoleAdmin, nil)
	pub := testSSHKey(t)
	_, m := bearer(t, hs, tok, "/api/ssh/request", `{"node":"web","user":"ubuntu","public_key":"`+pub+`"}`)
	rid := m["id"].(string)
	c, code := dialSSH(t, hs, tok, rid)
	if c == nil {
		t.Fatal(code)
	}
	if _, code := dialSSH(t, hs, tok, rid); code != 409 {
		t.Errorf("같은 요청으로 통로를 두 번: %d", code)
	}
	expectNoUpdate(t, s, id, agent) // 승인 전: Agent는 아무것도 받지 않았다

	// 패스키 승인을 마친 것처럼 (서명 확인은 E2E·Agent 시험)
	s.cli.mu.Lock()
	q := s.cli.reqs[rid]
	if q == nil || q.userID != userID {
		t.Fatal("요청 없음")
	}
	q.auth = &termauth.OpenAuth{TS: s.now(), Nonce: "n"}
	close(q.approved)
	s.cli.mu.Unlock()

	open := agent.readType("ssh_open")
	if open["sid"] != rid || open["user"] != "ubuntu" || open["key"] != pub || open["auth"] == nil {
		t.Fatal(open)
	}
	up, code := dialStream(t, hs, open["stream"].(string), id, key)
	if up == nil {
		t.Fatal(code)
	}
	ctx := context.Background()
	typ, data, err := c.Read(ctx)
	if err != nil || typ != websocket.MessageText || !strings.Contains(string(data), `"ready"`) {
		t.Fatalf("ready: %v %q %v", typ, data, err)
	}
	_ = up.Write(ctx, websocket.MessageBinary, []byte("SSH-2.0-test\r\n"))
	if got := readBin(t, c); string(got) != "SSH-2.0-test\r\n" {
		t.Fatalf("서버→CLI: %q", got)
	}
	_ = c.Write(ctx, websocket.MessageBinary, []byte("hello"))
	if got := readBin(t, up); string(got) != "hello" {
		t.Fatalf("CLI→서버: %q", got)
	}
}

// Agent가 서명을 거부하면 그 이유가 CLI에 간다.
func TestSSHAgentRejection(t *testing.T) {
	s, hs, _, _, agent := sshServer(t)
	tok, _ := cliToken(t, s, "me@example.com", store.RoleAdmin, nil)
	_, m := bearer(t, hs, tok, "/api/ssh/request", `{"node":"web","user":"ubuntu","public_key":"`+testSSHKey(t)+`"}`)
	rid := m["id"].(string)
	c, _ := dialSSH(t, hs, tok, rid)
	s.cli.mu.Lock()
	s.cli.reqs[rid].auth = &termauth.OpenAuth{}
	close(s.cli.reqs[rid].approved)
	s.cli.mu.Unlock()
	agent.readType("ssh_open")
	agent.send(map[string]any{"type": "ssh_error", "sid": rid, "error": "서명한 내용이 요청과 다릅니다"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := c.Read(ctx)
	if err != nil || !strings.Contains(string(data), "서명한 내용이 요청과 다릅니다") {
		t.Fatalf("%q %v", data, err)
	}
}

// 명령줄 도구 내려받기: 정해진 이름만, 목록에는 SHA-256.
func TestCLIDownloads(t *testing.T) {
	s, hs := testServer(t)
	s.cfg.AgentDir = t.TempDir()
	tok := loginAs(t, s, "app@example.com", store.RoleApp)
	if code, m := call(t, hs, tok, "GET", "/api/cli/downloads", ""); code != 200 || len(m["files"].([]any)) != 0 {
		t.Fatalf("파일 없음: %d %v", code, m)
	}
	dir := filepath.Join(s.cfg.AgentDir, "cli")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "douve-linux-amd64"), []byte("bin"), 0o644)
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("no"), 0o644)
	_, m := call(t, hs, tok, "GET", "/api/cli/downloads", "")
	files := m["files"].([]any)
	want := sha256.Sum256([]byte("bin"))
	if len(files) != 1 || files[0].(map[string]any)["sha256"] != hex.EncodeToString(want[:]) {
		t.Fatalf("목록: %v", m)
	}
	get := func(name string) (int, string) {
		resp, err := http.Get(hs.URL + "/dl/cli/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("douve-linux-amd64"); code != 200 || body != "bin" {
		t.Fatalf("내려받기: %d %q", code, body)
	}
	for _, name := range []string{"secret.txt", "douve-darwin-arm64", "..%2f..%2fhub.json"} {
		if code, _ := get(name); code != 404 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

// douve ssh는 설정에서 켜야 쓴다 (12-12부터 기본 끔): 꺼져 있으면 접속 요청부터 거부.
func TestSSHOffByDefault(t *testing.T) {
	s, hs := testServer(t)
	if s.settings.Features().SSH {
		t.Fatal("douve ssh가 기본으로 켜져 있음")
	}
	id, _ := enroll(t, s, "web")
	tok, _ := cliToken(t, s, "me@example.com", store.RoleAdmin, []int64{id})
	if code, m := bearer(t, hs, tok, "/api/ssh/request", `{"node":"web","user":"ubuntu","public_key":"`+testSSHKey(t)+`"}`); code != 403 {
		t.Fatal(code, m)
	}
}
