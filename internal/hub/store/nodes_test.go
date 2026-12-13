package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

// C++ hub/tests/nodes_test.cc를 옮긴 것

func pubkey() []byte {
	p, _, _ := ed25519.GenerateKey(rand.Reader)
	return p
}

func req(token string, pub []byte, host string) EnrollRequest {
	return EnrollRequest{Token: token, Pubkey: pub, Hostname: host, OS: "linux", Arch: "arm64", IP: "10.0.0.5"}
}

func isEnrollErr(err error) bool {
	var e UserError
	return errors.As(err, &e)
}

func TestJoinTokenSingleUseAndExpiry(t *testing.T) {
	db := mem(t)
	tk, _ := CreateJoinToken(db, nil, "", 900, 1000)
	n, err := db.EnrollNode(req(tk.Token, pubkey(), "web-1"), 1100)
	if err != nil || n.Name != "web-1" {
		t.Fatal(n, err)
	}
	if _, err := db.EnrollNode(req(tk.Token, pubkey(), "web-1"), 1101); !isEnrollErr(err) {
		t.Fatal("재사용", err)
	}
	t2, _ := CreateJoinToken(db, nil, "", 900, 1000)
	if _, err := db.EnrollNode(req(t2.Token, pubkey(), "x"), 1900); !isEnrollErr(err) {
		t.Fatal("만료", err)
	}
	if _, err := db.EnrollNode(req("bogus", pubkey(), "x"), 1100); !isEnrollErr(err) {
		t.Fatal("없는 토큰", err)
	}
	var c int
	db.QueryRow("SELECT count(*) FROM join_tokens WHERE token_hash = ?", []byte(tk.Token)).Scan(&c)
	if c != 0 {
		t.Fatal("평문 토큰 저장")
	}
}

func TestEnrollRejectsBadOrDuplicatePubkey(t *testing.T) {
	db := mem(t)
	tk, _ := CreateJoinToken(db, nil, "", 900, 1000)
	if _, err := db.EnrollNode(req(tk.Token, make([]byte, 16), "a"), 1001); !isEnrollErr(err) {
		t.Fatal(err)
	}
	k := pubkey()
	if _, err := db.EnrollNode(req(tk.Token, k, "a"), 1001); err != nil {
		t.Fatal(err)
	}
	t2, _ := CreateJoinToken(db, nil, "", 900, 1000)
	if _, err := db.EnrollNode(req(t2.Token, k, "b"), 1002); !isEnrollErr(err) {
		t.Fatal("중복 키", err)
	}
	// 실패한 등록은 토큰을 소모하지 않는다
	if _, err := db.EnrollNode(req(t2.Token, pubkey(), "b"), 1003); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollNamesDedupe(t *testing.T) {
	db := mem(t)
	t1, _ := CreateJoinToken(db, nil, "My Server", 900, 0)
	if n, _ := db.EnrollNode(req(t1.Token, pubkey(), "web-1"), 1); n.Name != "my-server" {
		t.Fatal(n.Name)
	}
	t2, _ := CreateJoinToken(db, nil, "", 900, 0)
	if n, _ := db.EnrollNode(req(t2.Token, pubkey(), "My_Server"), 1); n.Name != "my-server-2" {
		t.Fatal(n.Name)
	}
	for in, want := range map[string]string{"  --Node.01--  ": "node-01", "한글": "",
		"abcdefghijklmnopqrstuvwxyz0123456789": "abcdefghijklmnopqrstuvwxyz012345", "a----b": "a-b"} {
		if got := SanitizeNodeName(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
	if ok, _ := RenameNode(db, 1, "proxy"); !ok {
		t.Fatal("rename")
	}
	if ok, _ := RenameNode(db, 2, "proxy"); ok {
		t.Fatal("중복")
	}
	if ok, _ := RenameNode(db, 2, "!!!"); ok {
		t.Fatal("빈 이름")
	}
}

func TestMetricsBucketedQueryAndPurge(t *testing.T) {
	db := mem(t)
	tk, _ := CreateJoinToken(db, nil, "", 900, 0)
	n, _ := db.EnrollNode(req(tk.Token, pubkey(), "a"), 1)
	for i := int64(0); i < 10; i++ {
		InsertMetric(db, n.ID, MetricRow{TS: 6000 + i*60, CPU: float64(i * 10), MemTotal: 100, MemUsed: i})
	}
	rows, _ := QueryMetrics(db, n.ID, 0, 300)
	if len(rows) != 2 || rows[0].CPU < 19.9 || rows[0].CPU > 20.1 {
		t.Fatal(rows)
	}
	if rows, _ := QueryMetrics(db, n.ID, 6300, 60); len(rows) != 5 {
		t.Fatal(len(rows))
	}
	PurgeMetrics(db, 6300)
	if rows, _ := QueryMetrics(db, n.ID, 0, 60); len(rows) != 5 {
		t.Fatal(len(rows))
	}
	DeleteNode(db, n.ID)
	if rows, _ := QueryMetrics(db, n.ID, 0, 60); len(rows) != 0 {
		t.Fatal("노드 삭제 시 메트릭도 삭제")
	}
}

func TestPickMeshAddress(t *testing.T) {
	cases := map[string]string{
		`{"system":{"addresses":[{"interface":"eth0","cidr":"192.168.1.5/24"},{"interface":"wg0","cidr":"10.200.0.3/24"}]}}`:       "10.200.0.3",
		`{"system":{"addresses":[{"interface":"eth0","cidr":"172.20.0.5/16"},{"interface":"tailscale0","cidr":"100.64.0.2/32"}]}}`: "100.64.0.2",
		`{"system":{"addresses":[{"interface":"eth0","cidr":"172.40.0.5/16"},{"interface":"eth1","cidr":"172.16.0.5/16"}]}}`:       "172.16.0.5",
		`{"system":{"addresses":[{"interface":"wg0","cidr":"fd00::1/64"}]}}`:                                                       "",
		`not json`: "",
	}
	for in, want := range cases {
		if got := PickMeshAddress([]byte(in)); got != want {
			t.Errorf("%s → %q, want %q", in, got, want)
		}
	}
}

func TestAlertMutes(t *testing.T) {
	db := mem(t)
	tk, _ := CreateJoinToken(db, nil, "", 900, 0)
	n, _ := db.EnrollNode(req(tk.Token, pubkey(), "a"), 1)
	until := int64(200)
	PutAlertMute(db, AlertMute{NodeID: n.ID, Rule: "mem", Mode: "muted", Until: &until, CreatedAt: 100}, nil)
	PutAlertMute(db, AlertMute{NodeID: n.ID, Rule: "disk:/", Mode: "paused", CreatedAt: 100}, nil)
	if l, _ := ListAlertMutes(db, 150); len(l) != 2 {
		t.Fatal(l)
	}
	if l, _ := ListAlertMutes(db, 200); len(l) != 1 || l[0].Rule != "disk:/" {
		t.Fatal("기한 지난 것 정리", l)
	}
	if ok, _ := DeleteAlertMute(db, n.ID, "disk:/"); !ok {
		t.Fatal("delete")
	}
	id, _ := InsertAlert(db, &n.ID, "mem", "메모리", 10)
	if a, _ := OpenAlerts(db); len(a) != 1 || a[0].ID != id {
		t.Fatal(a)
	}
	ResolveAlert(db, id, 20)
	if a, _ := OpenAlerts(db); len(a) != 0 {
		t.Fatal(a)
	}
}
