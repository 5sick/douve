package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/hub/term"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/webauthn"
)

// C++ Hub의 신뢰 목록·터미널 시험을 옮긴 것

func coseKey(t *testing.T, alg int) []byte {
	var m map[int]any
	switch alg {
	case webauthn.AlgES256:
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		x, y := make([]byte, 32), make([]byte, 32)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)
		m = map[int]any{1: 2, 3: alg, -1: 1, -2: x, -3: y}
	case webauthn.AlgEdDSA:
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		m = map[int]any{1: 1, 3: alg, -1: 6, -2: []byte(p)}
	case webauthn.AlgRS256:
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		m = map[int]any{1: 3, 3: alg, -1: k.N.Bytes(), -2: big.NewInt(int64(k.E)).Bytes()}
	}
	b, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func addKey(t *testing.T, s *Server, userID int64, alg int, name string) string {
	id := []byte(name + "-" + store.RandomToken(8))
	if _, err := s.db.InsertPasskey(store.Passkey{UserID: userID, CredentialID: id, PublicKeyCOSE: coseKey(t, alg), Name: name}); err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(id)
}

func TestTrustStatementsMatchAgent(t *testing.T) {
	if termauth.OpenStatement(3, "ubuntu", 1700000000, "nonce-1") != "douve-terminal-open:v1\n3\nubuntu\n1700000000\nnonce-1" ||
		termauth.ActionStatement(3, "fix:ssh_password", 1700000000, "n1") != "douve-server-action:v1\n3\nfix:ssh_password\n1700000000\nn1" ||
		string(termauth.TrustChallenge("{}")) != string(sha256Sum("douve-terminal-trust:v1\n{}")) {
		t.Fatal()
	}
}

func TestTrustSnapshot(t *testing.T) {
	s, _ := testServer(t)
	s.cfg.AllowedEmails = []string{"root@x"}
	for _, q := range []string{
		"INSERT INTO users (id, email, created_at, role) VALUES (1, 'admin@x', 0, 'admin')",
		"INSERT INTO users (id, email, created_at, role) VALUES (2, 'op@x', 0, 'operator')",
		"INSERT INTO users (id, email, created_at, role) VALUES (3, 'app@x', 0, 'app')",
		"INSERT INTO users (id, email, created_at, role) VALUES (4, 'root@x', 0, 'app')",
		"INSERT INTO users (id, email, created_at, role) VALUES (5, 'op2@x', 0, 'operator')",
		"INSERT INTO nodes (id, name, pubkey, created_at) VALUES (3, 'n3', x'03', 0), (7, 'n7', x'07', 0)",
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, 2, store.RoleOperator, []int64{7, 3}, nil) })
	es := addKey(t, s, 1, webauthn.AlgES256, "맥북")
	addKey(t, s, 1, webauthn.AlgRS256, "윈도우")
	ed := addKey(t, s, 2, webauthn.AlgEdDSA, "운영자 키")
	app := addKey(t, s, 3, webauthn.AlgES256, "앱 사용자 키")
	addKey(t, s, 4, webauthn.AlgES256, "allowed_emails")
	addKey(t, s, 5, webauthn.AlgES256, "서버 없음") // 허락된 서버 없음 → 빠짐

	snap := s.buildTrustSnapshot(4)
	tr, err := termauth.Parse(snap) // Agent가 그대로 읽을 수 있어야 한다
	if err != nil {
		t.Fatal(err)
	}
	if tr.V != 1 || tr.Version != 4 || tr.Origin != "http://localhost:1" || tr.RPID != "localhost" || len(tr.Keys) != 4 {
		t.Fatalf("%+v", tr)
	}
	by := map[string]termauth.Key{}
	for _, k := range tr.Keys {
		by[k.User+":"+itoa(int64(k.Alg))] = k
	}
	if k := by["admin@x:-7"]; !k.Admin || k.Nodes != nil || len(k.X) == 0 || len(k.Y) == 0 {
		t.Fatal(k)
	}
	if k := by["admin@x:-257"]; k.N == "" || k.E == "" {
		t.Fatal(k)
	}
	if k := by["op@x:-8"]; k.Admin || len(k.Nodes) != 2 || k.Nodes[0] != 3 || k.Nodes[1] != 7 {
		t.Fatal("운영자 서버 정렬", k)
	}
	if !by["root@x:-7"].Admin {
		t.Fatal("allowed_emails는 항상 관리자")
	}
	if len(trustKeyIDs(snap, true, 0)) != 3 || !trustKeyIDs(snap, false, 7)[ed] || trustKeyIDs(snap, false, 8)[ed] ||
		!trustKeyIDs(snap, false, 8)[es] || trustKeyIDs(snap, false, 0)[app] {
		t.Fatal("키 고르기")
	}
	again := s.buildTrustSnapshot(9)
	if !sameTrustContent(snap, again) || snap == again || snap != s.buildTrustSnapshot(4) {
		t.Fatal("같은 내용")
	}
	// C++ Hub가 만든 판(키 순서가 다름)과도 내용으로 비교한다
	var m map[string]any
	json.Unmarshal([]byte(snap), &m)
	cpp, _ := json.MarshalIndent(m, "", " ")
	if !sameTrustContent(snap, string(cpp)) {
		t.Fatal("형식만 다른 판")
	}
	s.db.Tx(func(tx *sqlTx) error { return store.SetAccess(tx, 2, store.RoleOperator, []int64{7}, nil) })
	if sameTrustContent(snap, s.buildTrustSnapshot(4)) {
		t.Fatal("권한 변경이 반영되지 않음")
	}
}

func TestTrustStateAndMessage(t *testing.T) {
	s, _ := testServer(t)
	// 첫 판: 서명 없이 만든다
	st := s.trustState()
	if st.version != 1 || st.pending {
		t.Fatal(st)
	}
	// 관리자 패스키가 생겨도 서명할 사람이 없던 판이라 새 판을 서명 없이 만든다
	s.db.Exec("INSERT INTO users (id, email, created_at, role) VALUES (1, 'a@x', 0, 'admin')")
	addKey(t, s, 1, webauthn.AlgES256, "첫 키")
	if st = s.trustState(); st.version != 2 || st.pending {
		t.Fatal(st)
	}
	// 그다음 변경은 승인 대기
	addKey(t, s, 1, webauthn.AlgEdDSA, "둘째 키")
	if st = s.trustState(); st.version != 2 || !st.pending {
		t.Fatal(st)
	}
	store.InsertTrust(s.db, store.TrustRecord{Version: 3, Snapshot: s.buildTrustSnapshot(3), Sig: `{"id":"x","client_data":"c","auth_data":"a","sig":"s"}`, CreatedAt: 1})
	m := s.trustMessage()
	recs := m["records"].([]termauth.Record)
	if m["type"] != "term_trust" || len(recs) != 3 || recs[0].Sig != nil || recs[2].Sig == nil || recs[2].Sig.ID != "x" {
		t.Fatal(m)
	}
	if ok, _ := store.InsertTrust(s.db, store.TrustRecord{Version: 3, Snapshot: "{}"}); ok {
		t.Fatal("같은 버전")
	}
	if l, _ := store.TrustRecords(s.db, 1); len(l) != 1 || l[0].Version != 3 {
		t.Fatal(l)
	}
}

func TestRecorder(t *testing.T) {
	var carry []byte
	han := []byte("한")
	if got := term.TakeCompleteUTF8(&carry, append([]byte("ab"), han[0])); string(got) != "ab" || len(carry) != 1 {
		t.Fatal(string(got))
	}
	if got := term.TakeCompleteUTF8(&carry, han[1:2]); len(got) != 0 {
		t.Fatal(got)
	}
	if got := term.TakeCompleteUTF8(&carry, append(han[2:], 'c')); string(got) != "한c" || len(carry) != 0 {
		t.Fatal(string(got))
	}
	emoji := []byte("😀")
	if got := term.TakeCompleteUTF8(&carry, emoji[:3]); len(got) != 0 {
		t.Fatal(got)
	}
	if got := term.TakeCompleteUTF8(&carry, emoji[3:]); string(got) != "😀" {
		t.Fatal(got)
	}
	p := filepath.Join(t.TempDir(), "x.cast")
	r := term.NewRecorder(p, 100, 30, 1700000000, "node2 ubuntu")
	r.Output([]byte("hello \xED\x95"), 0.5)
	r.Output([]byte("\x9C\r\n"), 0.75)
	r.Resize(120, 40, 1.0)
	r.Close()
	b, _ := os.ReadFile(p)
	lines := strings.Split(string(b), "\n")
	if len(lines) < 4 || !strings.Contains(lines[0], `"version":2`) || !strings.Contains(lines[0], `"width":100`) ||
		!strings.Contains(lines[1], "hello ") || !strings.Contains(lines[2], "한") || lines[3] != `[1,"r","120x40"]` {
		t.Fatal(string(b))
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatal("녹화 파일 권한", st.Mode())
	}
}
