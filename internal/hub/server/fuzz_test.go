package server

import (
	"encoding/json"
	"testing"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
)

// Agent가 보내는 메시지(인증 뒤에도 믿지 않는다)의 파서들이 어떤 입력에도 멈추거나 죽지 않아야 한다.
func FuzzAgentMessages(f *testing.F) {
	f.Add([]byte(`{"type":"metrics","cpu":12.5,"mem":{"used":1,"total":2},"disks":[{"mount":"/","used":1,"total":2}],"load":[1,2,3]}`))
	f.Add([]byte(`{"type":"inventory","failed_units":["a"],"timer_units":["a"],"timer_runs":{"a":1},"containers":[{"name":"c","state":"exited","exit_code":1,"unfilled":["K"]}],"ports":[{"port":80,"address":"0.0.0.0"}],"system":{"addresses":[{"interface":"wg0","cidr":"10.0.0.1/24"}]}}`))
	f.Add([]byte(`{"type":"security","events":[{"kind":"sudo","summary":"s","ts":1,"fields":{"user":"u","command":"/bin/ls"}}]}`))
	f.Add([]byte(`[[[[`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, ok := parseAgentMsg(raw)
		if !ok {
			return
		}
		if s, ok := live.ParseSample(msg, 100); ok && (s.CPU < 0 || s.CPU > 100 || len(s.Disks) > 16) {
			t.Fatalf("범위 밖 샘플: %+v", s)
		}
		inv := cluster.ParseInventory(json.RawMessage(raw))
		units := cluster.UnitTracker{}
		cluster.TrackFailedUnits(units, inv, 100, 300)
		cluster.EvaluateNode(cluster.NodeView{ID: 1, Connected: true, Inventory: inv, Units: units}, 100, cluster.DefaultThresholds)
		cluster.DiscoverApps(store.Node{ID: 1, MeshAddress: "10.0.0.1"}, map[string]any(msg), nil)
		if evs := store.ParseSecurityEvents(cluster.A(msg["events"])); len(evs) > 500 {
			t.Fatal("사건 수 제한")
		}
		_ = store.PickMeshAddress(raw)
	})
}
