package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/webauthn"
)

// softKey는 시험용 패스키(ES256)다. 브라우저가 navigator.credentials.get으로 만드는 응답을 흉내 낸다.
type softKey struct {
	id    []byte
	priv  *ecdsa.PrivateKey
	count uint32
}

func newSoftKey(t *testing.T, s *Server, userID int64) *softKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: webauthn.AlgES256, -1: 1, -2: x, -3: y})
	sk := &softKey{id: []byte("soft-" + store.RandomToken(8)), priv: k}
	if _, err := s.db.InsertPasskey(store.Passkey{UserID: userID, CredentialID: sk.id, PublicKeyCOSE: cose, Name: "soft"}); err != nil {
		t.Fatal(err)
	}
	return sk
}

// sign은 publicKey 요청(challenge)에 대한 credential JSON이다.
func (k *softKey) sign(s *Server, challengeB64 string) map[string]any {
	k.count++
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challengeB64, "origin": s.cfg.Origin()})
	rp := sha256.Sum256([]byte(s.cfg.EffectiveRPID()))
	ad := append(rp[:], webauthn.FlagUP|webauthn.FlagUV)
	ad = binary.BigEndian.AppendUint32(ad, k.count)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig)}}
}

func jsonBody(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestAppActionsSignedAndOneShot(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	key := newSoftKey(t, s, u.ID)
	id, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })
	pub := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	store.SaveAppReport(s.db, id, map[string]any{"vault_pubkey": pub}, s.now())
	store.PutSecret(s.db, id, "app.token", strings.Repeat("A", 100), pub, "", "manual", nil, s.now())

	act := func(req map[string]any) (int, map[string]any) {
		code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(req))
		if code != 200 {
			return code, opt
		}
		pk := opt["publicKey"].(map[string]any)
		return call(t, hs, admin, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"],
			"credential": key.sign(s, pk["challenge"].(string))}))
	}

	// 값 보기: Agent에 서명·암호문·임시 키가 그대로 간다
	epk := "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	code, res := act(map[string]any{"node_id": id, "op": "reveal", "name": "app.token", "epk": epk})
	if code != 200 {
		t.Fatal(code, res)
	}
	m, _ := agent.read()
	auth := m["auth"].(map[string]any)
	if m["type"] != "secret_reveal" || m["name"] != "app.token" || m["epk"] != epk || m["box"] != strings.Repeat("A", 100) ||
		auth["sig"] == "" || auth["nonce"] == "" {
		t.Fatal(m)
	}
	// Agent(termauth)가 확인하는 그 문장에 서명했는지: 같은 문장으로 다시 검증
	var oa termauth.OpenAuth
	b, _ := json.Marshal(auth)
	json.Unmarshal(b, &oa)
	cd, _ := b64.DecodeString(oa.ClientData)
	var c struct{ Challenge string }
	json.Unmarshal(cd, &c)
	want := sha256Sum(termauth.ActionStatement(id, "secret-reveal:app.token:"+keyHash(epk), oa.TS, oa.Nonce))
	if c.Challenge != b64.EncodeToString(want) {
		t.Fatal("서명한 문장이 Agent가 확인할 문장과 다름")
	}
	rid := res["rid"].(string)
	if _, st := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, ""); st["done"] != false {
		t.Fatal(st)
	}
	agent.send(map[string]any{"type": "app_done", "rid": rid, "ok": true, "result": map[string]any{"box": strings.Repeat("B", 100)}})
	waitFor(t, func() bool {
		_, st := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, "")
		if st["done"] == true {
			if st["result"].(map[string]any)["box"] != strings.Repeat("B", 100) {
				t.Fatal(st)
			}
			return true
		}
		return false
	})
	if code, _ := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, ""); code != 404 {
		t.Fatal("값 보기 결과는 한 번만", code)
	}

	// Agent 지우기: 결과·감사 기록
	code, res = act(map[string]any{"node_id": id, "op": "uninstall"})
	if code != 200 {
		t.Fatal(code, res)
	}
	if m, _ = agent.read(); m["type"] != "agent_uninstall" || m["auth"] == nil {
		t.Fatal(m)
	}
	// 다른 노드가 보낸 결과는 무시
	otherID, otherKey := enroll(t, s, "other")
	impostor := dial(t, hs)
	impostor.auth(otherID, otherKey, "")
	impostor.send(map[string]any{"type": "app_done", "rid": res["rid"], "ok": true})
	time.Sleep(100 * time.Millisecond)
	if auditCount(s, "agent_uninstall") != 0 {
		t.Fatal("다른 노드의 결과를 받음")
	}
	agent.send(map[string]any{"type": "app_done", "rid": res["rid"], "ok": true})
	waitFor(t, func() bool { return auditCount(s, "agent_uninstall") == 1 })

	// 남의 패스키·서명 바꿔치기는 거부
	code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "deploy", "project": "nextcloud"}))
	if code != 200 {
		t.Fatal(code, opt)
	}
	cred := key.sign(s, b64.EncodeToString(sha256Sum("다른 문장")))
	if code, _ := call(t, hs, admin, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"], "credential": cred})); code != 401 {
		t.Fatal("다른 문장 서명", code)
	}
	if auditCount(s, "reauth_failed") != 1 {
		t.Fatal("실패 감사 기록")
	}
	// 잘못된 작업·앱 이름
	for _, req := range []map[string]any{{"node_id": id, "op": "rm"}, {"node_id": id, "op": "deploy", "project": "../x"},
		{"node_id": id, "op": "reveal", "name": "none", "epk": epk}} {
		if code, _ := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(req)); code != 400 {
			t.Error(req, code)
		}
	}
}

func keyHash(pub string) string {
	h := sha256.Sum256([]byte(pub))
	return b64.EncodeToString(h[:])
}

// 앱 화면: 앱마다 그 앱을 담는 백업 작업의 상태 (마지막 성공·실패).
func TestComposeShowsAppBackups(t *testing.T) {
	s, hs := testServer(t)
	web, _ := enroll(t, s, "web")
	other, _ := enroll(t, s, "other")
	tok := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	app := func(name string) map[string]any {
		return map[string]any{"name": name, "dir": "/srv/" + name, "services": []any{"app"}, "findings": []any{}, "running": 1, "total": 1}
	}
	if err := store.SaveAppReport(s.db, web, map[string]any{"apps": []any{app("blog"), app("wiki")}}, s.now()); err != nil {
		t.Fatal(err)
	}
	job := store.BackupJob{NodeID: web, TargetID: other, Name: "blog", Spec: store.BackupSpec{Project: "blog", Paths: []string{"/srv/blog"}},
		Every: 3600, Enabled: true}
	if err := store.SaveBackupJob(s.db, &job, nil, s.now()); err != nil {
		t.Fatal(err)
	}
	run, _ := store.StartBackupRun(s.db, job.ID, other, "schedule", s.now()-100)
	store.FinishBackupRun(s.db, run, true, "x", "", s.now()-90)
	run, _ = store.StartBackupRun(s.db, job.ID, other, "schedule", s.now()-10)
	store.FinishBackupRun(s.db, run, false, "", "디스크 부족", s.now()-5)

	code, m := call(t, hs, tok, "GET", "/api/compose", "")
	if code != 200 {
		t.Fatal(code, m)
	}
	got := map[string][]any{}
	for _, nv := range m["nodes"].([]any) {
		n := nv.(map[string]any)
		for _, av := range n["apps"].([]any) {
			a := av.(map[string]any)
			got[n["name"].(string)+"/"+a["name"].(string)] = a["backups"].([]any)
		}
	}
	if len(got["web/wiki"]) != 0 {
		t.Fatalf("백업 없는 앱: %v", got["web/wiki"])
	}
	b := got["web/blog"]
	if len(b) != 1 {
		t.Fatalf("blog 백업: %v", got)
	}
	e := b[0].(map[string]any)
	if e["name"] != "blog" || e["last_ok"] != false || e["last_success"].(float64) != float64(s.now()-100) {
		t.Fatalf("상태: %v", e)
	}
}

// 계정(rootless Podman) 앱: 서명 문장에 계정이 들어가고, Agent에 계정이 가며,
// 가져오기 결과 중 그 계정 이름이 아닌 값은 저장하지 않는다.
func TestOwnerAppActionBindsAccount(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	key := newSoftKey(t, s, u.ID)
	id, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })
	pub := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	store.SaveAppReport(s.db, id, map[string]any{"vault_pubkey": pub, "apps": []any{
		map[string]any{"name": "blog", "dir": "/home/alice/blog", "owner": "alice", "engine": "podman", "findings": []any{}},
		map[string]any{"name": "evil", "dir": "/x", "owner": "Bad Name", "findings": []any{}}}}, s.now())

	for _, bad := range []map[string]any{
		{"node_id": id, "op": "import", "project": "blog", "owner": "../root"},
		{"node_id": id, "op": "reveal", "name": "x", "epk": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "owner": "alice"},
	} {
		if code, _ := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(bad)); code != 400 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "import", "project": "blog", "owner": "alice"}))
	if code != 200 || opt["action"] != "app-import:alice/blog" {
		t.Fatalf("%d %v", code, opt)
	}
	pk := opt["publicKey"].(map[string]any)
	code, res := call(t, hs, admin, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"], "credential": key.sign(s, pk["challenge"].(string))}))
	if code != 200 {
		t.Fatal(code, res)
	}
	m, _ := agent.read()
	if m["type"] != "app_import" || m["project"] != "blog" || m["owner"] != "alice" {
		t.Fatal(m)
	}
	box := strings.Repeat("C", 100)
	agent.send(map[string]any{"type": "app_done", "rid": res["rid"], "ok": true, "result": map[string]any{"secrets": []any{
		map[string]any{"name": "alice.blog.db_password", "box": box}, map[string]any{"name": "root-app.token", "box": box}}}})
	waitFor(t, func() bool { _, err := store.FindSecretByName(s.db, id, "alice.blog.db_password"); return err == nil })
	if _, err := store.FindSecretByName(s.db, id, "root-app.token"); err == nil {
		t.Fatal("계정 앱 결과로 다른 이름의 값을 저장함")
	}
	// 화면: 계정은 규칙에 맞는 것만 남는다
	_, c := call(t, hs, admin, "GET", "/api/compose", "")
	owners := []string{}
	for _, av := range c["nodes"].([]any)[0].(map[string]any)["apps"].([]any) {
		a := av.(map[string]any)
		o, _ := a["owner"].(string)
		owners = append(owners, a["name"].(string)+":"+o)
	}
	if strings.Join(owners, ",") != "blog:alice,evil:" {
		t.Fatal(owners)
	}
}

// 보관함 값 복사(새 이름): 서명 문장에 옛·새 이름, Agent에 암호문과 새 이름, 결과는 새 이름으로 저장 (옛 값은 그대로).
func TestSecretCopyAction(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	key := newSoftKey(t, s, u.ID)
	id, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })
	pub := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	store.SaveAppReport(s.db, id, map[string]any{"vault_pubkey": pub}, s.now())
	store.PutSecret(s.db, id, "salpim-kopis-key", strings.Repeat("A", 100), pub, "", "manual", nil, s.now())
	store.PutSecret(s.db, id, "salpim.taken", strings.Repeat("A", 100), pub, "", "manual", nil, s.now())

	for _, bad := range []map[string]any{
		{"node_id": id, "op": "copy", "name": "nope", "to": "salpim.x"},
		{"node_id": id, "op": "copy", "name": "salpim-kopis-key", "to": "Bad Name"},
		{"node_id": id, "op": "copy", "name": "salpim-kopis-key", "to": "salpim-kopis-key"},
		{"node_id": id, "op": "copy", "name": "salpim-kopis-key", "to": "salpim.taken"},
	} {
		if code, _ := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(bad)); code != 400 && code != 409 {
			t.Errorf("%v: %d", bad, code)
		}
	}
	code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "copy", "name": "salpim-kopis-key", "to": "salpim.kopis_key"}))
	if code != 200 || opt["action"] != "secret-copy:salpim-kopis-key:salpim.kopis_key" {
		t.Fatalf("%d %v", code, opt)
	}
	pk := opt["publicKey"].(map[string]any)
	code, res := call(t, hs, admin, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"], "credential": key.sign(s, pk["challenge"].(string))}))
	if code != 200 {
		t.Fatal(code, res)
	}
	m, _ := agent.read()
	pairs, _ := m["pairs"].([]any)
	if m["type"] != "secret_copy" || len(pairs) != 1 || m["boxes"].(map[string]any)["salpim-kopis-key"] != strings.Repeat("A", 100) {
		t.Fatal(m)
	}
	// Agent가 요청하지 않은 이름까지 보내도 요청한 것만 저장한다
	agent.send(map[string]any{"type": "app_done", "rid": res["rid"], "ok": true, "result": map[string]any{"boxes": map[string]any{
		"salpim.kopis_key": strings.Repeat("N", 100), "evil.extra": strings.Repeat("E", 100)}}})
	waitFor(t, func() bool { _, err := store.FindSecretByName(s.db, id, "salpim.kopis_key"); return err == nil })
	n, _ := store.FindSecretByName(s.db, id, "salpim.kopis_key")
	if _, err := store.FindSecretByName(s.db, id, "evil.extra"); err == nil {
		t.Fatal("요청하지 않은 이름을 저장함")
	}
	old, err := store.FindSecretByName(s.db, id, "salpim-kopis-key")
	if n.Box != strings.Repeat("N", 100) || n.Source != "copy:salpim-kopis-key" || err != nil || old.Box != strings.Repeat("A", 100) {
		t.Fatalf("새 %+v 옛 %+v %v", n, old, err)
	}
}

// 여러 값을 한 번의 승인으로 복사 (계정 앱으로 옮길 때): 서명 문장에 모든 짝
func TestSecretCopyMany(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	id, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })
	pub := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	store.SaveAppReport(s.db, id, map[string]any{"vault_pubkey": pub}, s.now())
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	newSoftKey(t, s, u.ID)
	for _, n := range []string{"a-key", "b-key"} {
		store.PutSecret(s.db, id, n, strings.Repeat("A", 100), pub, "", "manual", nil, s.now())
	}
	pairs := []map[string]any{{"from": "a-key", "to": "salpim.a-key"}, {"from": "b-key", "to": "salpim.b-key"}}
	code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "copy", "pairs": pairs}))
	if code != 200 || opt["action"] != "secret-copy:a-key:salpim.a-key,b-key:salpim.b-key" {
		t.Fatalf("%d %v", code, opt)
	}
	dup := []map[string]any{{"from": "a-key", "to": "x.y"}, {"from": "b-key", "to": "x.y"}}
	if code, _ := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "copy", "pairs": dup})); code != 400 {
		t.Fatalf("같은 새 이름 두 번: %d", code)
	}
}

// 앱 화면: 앱마다 그 앱의 컨테이너와, 그 포트로 연결된 주소가 붙는다 (compose는 프로젝트, Quadlet은 유닛, 계정도 같아야)
func TestAttachAppLive(t *testing.T) {
	inv := map[string]any{"containers": []any{
		map[string]any{"name": "blog-web-1", "project": "blog", "state": "running", "ports": []any{float64(8080)}},
		map[string]any{"name": "blog-db-1", "project": "blog", "state": "exited", "unfilled": []any{"DB_PW"}},
		map[string]any{"name": "other-blog", "project": "blog", "owner": "alice", "state": "running", "ports": []any{float64(9090)}},
		map[string]any{"name": "systemd-meet", "unit": "meet.service", "owner": "alice", "state": "running", "ports": []any{float64(8790)}},
	}}
	node := int64(2)
	other := int64(3)
	svcs := []store.Service{
		{ID: 1, Name: "blog", Host: "blog.example.com", NodeID: &node, Upstream: "10.200.0.2:8080", Kind: "proxy"},
		{ID: 2, Name: "x", Host: "x.example.com", NodeID: &other, Upstream: "10.200.0.3:8080", Kind: "proxy"},
		{ID: 3, Name: "alice-blog", Host: "a.example.com", NodeID: &node, Upstream: "127.0.0.1:9090", Kind: "proxy"},
		{ID: 4, Name: "meet", Host: "meet.example.com", NodeID: &node, Upstream: "127.0.0.1:8790", Kind: "proxy"},
	}
	blog := map[string]any{"name": "blog"}
	attachAppLive(blog, inv, node, svcs)
	if len(blog["containers"].([]any)) != 2 || len(blog["unfilled"].([]any)) != 1 {
		t.Fatalf("%v", blog)
	}
	if ad := blog["addresses"].([]any); len(ad) != 1 || ad[0].(map[string]any)["id"] != int64(1) {
		t.Fatalf("주소 %v", ad)
	}
	meet := map[string]any{"name": "meet", "kind": "quadlet", "unit": "meet.service", "owner": "alice"}
	attachAppLive(meet, inv, node, svcs)
	if c := meet["containers"].([]any); len(c) != 1 {
		t.Fatalf("%v", meet)
	}
	if ad := meet["addresses"].([]any); len(ad) != 1 || ad[0].(map[string]any)["id"] != int64(4) {
		t.Fatalf("Quadlet 주소 %v", ad)
	}
	// 인벤토리가 없어도 빈 목록
	none := map[string]any{"name": "blog"}
	attachAppLive(none, nil, node, svcs)
	if len(none["containers"].([]any)) != 0 || len(none["addresses"].([]any)) != 0 {
		t.Fatal(none)
	}
}

// 앱 다시 시작·최근 로그: 관리자만, 패스키 서명(계정까지), 로그는 끝부분만·한 번만 내준다.
func TestAppRestartAndLogs(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	op := loginAs(t, s, "op@example.com", store.RoleOperator)
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	key := newSoftKey(t, s, u.ID)
	id, nodeKey := enroll(t, s, "web")
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })

	act := func(req map[string]any) (int, map[string]any, string) {
		code, opt := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(req))
		if code != 200 {
			return code, opt, ""
		}
		pk := opt["publicKey"].(map[string]any)
		code, res := call(t, hs, admin, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"],
			"credential": key.sign(s, pk["challenge"].(string))}))
		return code, res, opt["action"].(string)
	}
	// 이 서버 권한이 없는 운영자는 서명할 문장도 받지 못한다 (운영자 권한은 TestAppRestartLogsForOperator)
	if code, _ := call(t, hs, op, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "logs", "project": "blog"})); code != 404 {
		t.Fatal("운영자", code)
	}

	// 다시 시작 (계정 앱): 서명 문장에 계정/앱
	code, res, action := act(map[string]any{"node_id": id, "op": "restart", "project": "blog", "owner": "alice"})
	if code != 200 || action != "app-restart:alice/blog" {
		t.Fatal(code, res, action)
	}
	m, _ := agent.read()
	if m["type"] != "app_restart" || m["project"] != "blog" || m["owner"] != "alice" || m["auth"] == nil {
		t.Fatal(m)
	}
	auth := m["auth"].(map[string]any)
	var oa termauth.OpenAuth
	b, _ := json.Marshal(auth)
	json.Unmarshal(b, &oa)
	cd, _ := b64.DecodeString(oa.ClientData)
	var c struct{ Challenge string }
	json.Unmarshal(cd, &c)
	if c.Challenge != b64.EncodeToString(sha256Sum(termauth.ActionStatement(id, "app-restart:alice/blog", oa.TS, oa.Nonce))) {
		t.Fatal("서명한 문장이 Agent가 확인할 문장과 다름")
	}
	rid := res["rid"].(string)
	agent.send(map[string]any{"type": "app_done", "rid": rid, "ok": true, "result": map[string]any{"output": "restarted"}})
	waitFor(t, func() bool { return auditCount(s, "app_restart") == 1 })
	if _, st := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, ""); st["result"].(map[string]any)["output"] != "restarted" {
		t.Fatal(st)
	}

	// 최근 로그: 끝부분만, 한 번만
	code, res, action = act(map[string]any{"node_id": id, "op": "logs", "project": "blog"})
	if code != 200 || action != "app-logs:blog" {
		t.Fatal(code, res, action)
	}
	if m, _ = agent.read(); m["type"] != "app_logs" || m["project"] != "blog" || m["owner"] != nil {
		t.Fatal(m)
	}
	rid = res["rid"].(string)
	big := strings.Repeat("가", 30000) + "끝"
	agent.send(map[string]any{"type": "app_done", "rid": rid, "ok": true, "result": map[string]any{"output": big}})
	var st map[string]any
	waitFor(t, func() bool {
		_, st = call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, "")
		return st["done"] == true
	})
	r := st["result"].(map[string]any)
	out := r["output"].(string)
	if len(out) > appLogMax || !strings.HasSuffix(out, "끝") || !strings.HasPrefix(out, "가") || r["truncated"] != true {
		t.Fatal(len(out), r["truncated"])
	}
	if code, _ := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, ""); code != 404 {
		t.Fatal("로그 결과는 한 번만", code)
	}
	if auditCount(s, "app_logs") != 1 {
		t.Fatal("로그 감사 기록")
	}
	// 실패도 기록
	code, res, _ = act(map[string]any{"node_id": id, "op": "restart", "project": "blog"})
	if code != 200 {
		t.Fatal(code, res)
	}
	agent.read()
	agent.send(map[string]any{"type": "app_done", "rid": res["rid"], "ok": false, "error": "다시 시작 실패"})
	waitFor(t, func() bool { return auditCount(s, "app_restart_failed") == 1 })

	// 잘못된 앱·계정 이름
	for _, req := range []map[string]any{{"node_id": id, "op": "restart", "project": "../x"}, {"node_id": id, "op": "logs", "project": ""},
		{"node_id": id, "op": "logs", "project": "blog", "owner": "Root!"}} {
		if code, _ := call(t, hs, admin, "POST", "/api/compose/action/options", jsonBody(req)); code != 400 {
			t.Error(req, code)
		}
	}
}

// 12-13 사용자 결정: 최근 로그·다시 시작은 그 서버 권한이 있는 운영자에게도 연다 (패스키 서명·감사는 같음).
// 보관함·비밀값 작업은 계속 관리자만이고, 운영자의 앱 목록에는 찾은 비밀값·보관함이 없다.
func TestAppRestartLogsForOperator(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	id, nodeKey := enroll(t, s, "web")
	other, _ := enroll(t, s, "other")
	opTok := loginAs(t, s, "op@example.com", store.RoleOperator)
	ou, _ := store.FindUserByEmail(s.db, "op@example.com")
	if err := s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, ou.ID, store.RoleOperator, []int64{id}, nil) }); err != nil {
		t.Fatal(err)
	}
	stranger := loginAs(t, s, "stranger@example.com", store.RoleOperator)
	opKey := newSoftKey(t, s, ou.ID)
	agent := dial(t, hs)
	agent.auth(id, nodeKey, "")
	waitFor(t, func() bool { return s.connected(id) })

	finding := map[string]any{"key": "DB_PASSWORD", "name": "blog.db_password", "preview": "8자", "services": []any{"db"}}
	app := map[string]any{"name": "blog", "dir": "/srv/blog", "services": []any{"db"}, "findings": []any{finding}, "running": 1, "total": 1}
	for _, n := range []int64{id, other} {
		if err := store.SaveAppReport(s.db, n, map[string]any{"apps": []any{app}, "vault_pubkey": "pub"}, s.now()); err != nil {
			t.Fatal(err)
		}
	}

	// 앱 목록: 허락된 서버만, 비밀값 없이
	code, m := call(t, hs, opTok, "GET", "/api/compose", "")
	if code != 200 || m["manage"] != false {
		t.Fatal(code, m)
	}
	nodes := m["nodes"].([]any)
	if len(nodes) != 1 || nodes[0].(map[string]any)["name"] != "web" {
		t.Fatalf("허락된 서버만: %v", nodes)
	}
	n := nodes[0].(map[string]any)
	a := n["apps"].([]any)[0].(map[string]any)
	if len(a["findings"].([]any)) != 0 || len(n["secrets"].([]any)) != 0 || n["vault_pubkey"] != "" {
		t.Fatalf("운영자에게 비밀값이 감: %v", n)
	}
	if code, m := call(t, hs, admin, "GET", "/api/compose", ""); code != 200 || m["manage"] != true ||
		len(m["nodes"].([]any)) != 2 || len(m["nodes"].([]any)[0].(map[string]any)["apps"].([]any)[0].(map[string]any)["findings"].([]any)) != 1 {
		t.Fatal("관리자 목록", code, m)
	}
	if _, m := call(t, hs, stranger, "GET", "/api/compose", ""); len(m["nodes"].([]any)) != 0 {
		t.Fatal("서버 권한 없는 운영자", m)
	}

	// 보관함·비밀값 작업은 관리자만
	for _, op := range []string{"import", "deploy", "uninstall"} {
		if code, _ := call(t, hs, opTok, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": op, "project": "blog"})); code != 403 {
			t.Errorf("%s: %d", op, code)
		}
	}
	if code, _ := call(t, hs, opTok, "POST", "/api/compose/scan", jsonBody(map[string]any{"node_id": id})); code != 403 {
		t.Error("다시 찾기", code)
	}
	if code, _ := call(t, hs, stranger, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "restart", "project": "blog"})); code != 404 {
		t.Error("서버 권한 없는 운영자", code)
	}

	// 다시 시작: 운영자 자신의 패스키로 서명, Agent에 그대로, 감사 기록
	code, opt := call(t, hs, opTok, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "restart", "project": "blog"}))
	if code != 200 || opt["action"] != "app-restart:blog" {
		t.Fatal(code, opt)
	}
	pk := opt["publicKey"].(map[string]any)
	code, res := call(t, hs, opTok, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"],
		"credential": opKey.sign(s, pk["challenge"].(string))}))
	if code != 200 {
		t.Fatal(code, res)
	}
	if msg, _ := agent.read(); msg["type"] != "app_restart" || msg["project"] != "blog" || msg["auth"] == nil {
		t.Fatal(msg)
	}
	rid := res["rid"].(string)
	agent.send(map[string]any{"type": "app_done", "rid": rid, "ok": true, "result": map[string]any{"output": "restarted"}})
	waitFor(t, func() bool { return auditCount(s, "app_restart") == 1 })
	if code, _ := call(t, hs, admin, "GET", "/api/compose/action/status?rid="+rid, ""); code != 404 {
		t.Error("남의 결과가 보임", code)
	}
	if _, st := call(t, hs, opTok, "GET", "/api/compose/action/status?rid="+rid, ""); st["done"] != true {
		t.Fatal(st)
	}

	// 승인 사이에 서버 권한이 빠지면 거절
	code, opt = call(t, hs, opTok, "POST", "/api/compose/action/options", jsonBody(map[string]any{"node_id": id, "op": "logs", "project": "blog"}))
	if code != 200 {
		t.Fatal(code, opt)
	}
	if err := s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, ou.ID, store.RoleOperator, nil, nil) }); err != nil {
		t.Fatal(err)
	}
	pk = opt["publicKey"].(map[string]any)
	if code, _ := call(t, hs, opTok, "POST", "/api/compose/action", jsonBody(map[string]any{"pending": opt["pending"],
		"credential": opKey.sign(s, pk["challenge"].(string))})); code == 200 {
		t.Fatal("권한이 빠진 뒤 실행됨")
	}
}
