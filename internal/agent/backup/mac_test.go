package backup

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestCopyMAC(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sha := "ab12"
	mac := CopyMAC(k, 2, "salpim", sha, 1700000000)
	if len(mac) != 64 {
		t.Fatal(mac)
	}
	if !CheckCopyMAC(k, 2, "salpim", sha, 1700000000, mac) {
		t.Fatal("같은 값인데 거부")
	}
	// 서버·이름·내용·시각·키가 하나라도 다르면 거부
	cases := []struct {
		k       *ecdh.PrivateKey
		node    int64
		name    string
		sha     string
		created int64
	}{
		{other, 2, "salpim", sha, 1700000000},
		{k, 3, "salpim", sha, 1700000000},
		{k, 2, "salpim2", sha, 1700000000},
		{k, 2, "salpim", "ab13", 1700000000},
		{k, 2, "salpim", sha, 1700000001},
		// 구분자 밀어 넣기: 이름에 줄바꿈을 넣어 다른 필드처럼 보이게 해도 다른 값
		{k, 2, "salpim\nab12", "", 1700000000},
	}
	for i, c := range cases {
		if CheckCopyMAC(c.k, c.node, c.name, c.sha, c.created, mac) {
			t.Errorf("%d: 다른 사본인데 통과", i)
		}
	}
	if CheckCopyMAC(k, 2, "salpim", sha, 1700000000, "") || CheckCopyMAC(k, 2, "salpim", sha, 1700000000, mac[:63]) {
		t.Error("빈·잘린 표시 통과")
	}
}

func TestLabelHintRestore(t *testing.T) {
	h := labelHint(map[string]string{Label + ".exec": "/salpim backup /data/x.db", Label + ".paths": "/data/x.db",
		Label + ".restore": "/salpim restore /data/x.db"})
	if h == nil || len(h.Restore) != 3 || h.Restore[1] != "restore" {
		t.Fatalf("%+v", h)
	}
	if h := labelHint(map[string]string{Label + ".exec": "/a"}); h == nil || len(h.Restore) != 0 {
		t.Fatalf("%+v", h)
	}
}
