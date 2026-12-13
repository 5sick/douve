package server

import (
	"testing"

	"github.com/5sick/douve/internal/hub/store"
)

// 공유기 포트 자동 열기는 "켜는 기능"(기본 끔)이 켜져 있고, 노드가 입구이고, 그 노드에서 켰을 때만 80/443을 보낸다.
func TestPortmapNeedsFeature(t *testing.T) {
	s, _ := testServer(t)
	id, _ := enroll(t, s, "home")
	store.SetNodeEdge(s.db, id, true)
	store.SetNodePortForward(s.db, id, true)
	n, _ := store.FindNode(s.db, id)
	count := func() int { return len(s.portmapFor(n)["mappings"].([]any)) }
	if s.settings.Features().PortForward || count() != 0 {
		t.Fatal("기본으로 켜져 있음")
	}
	f := s.settings.Features()
	f.PortForward = true
	if err := s.settings.SaveFeatures(s.db, f, s.now()); err != nil {
		t.Fatal(err)
	}
	if count() != 2 {
		t.Fatal("켜는 기능을 켜도 80/443 없음")
	}
	n.Edge = false
	if count() != 0 {
		t.Fatal("입구가 아닌데 포트를 엶")
	}
}

// 켜는 기능이 생기기 전에 서버에서 켜 둔 곳은 업그레이드 뒤에도 켜진 채로 (features에 port_forward 키가 없을 때만)
func TestPortmapFeatureUpgrade(t *testing.T) {
	s, _ := testServer(t)
	id, _ := enroll(t, s, "home")
	store.PutSetting(s.db, "features", `{"monitoring":true}`, s.now())
	if s.settings.Load(s.cfg, s.db); s.settings.Features().PortForward {
		t.Fatal("켠 서버가 없는데 켜짐")
	}
	store.SetNodePortForward(s.db, id, true)
	if s.settings.Load(s.cfg, s.db); !s.settings.Features().PortForward {
		t.Fatal("예전에 켜 둔 서버가 있는데 꺼짐")
	}
	store.PutSetting(s.db, "features", `{"monitoring":true,"port_forward":false}`, s.now())
	if s.settings.Load(s.cfg, s.db); s.settings.Features().PortForward {
		t.Fatal("일부러 끈 값을 무시함")
	}
}
