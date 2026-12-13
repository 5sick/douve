package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
)

// C++ hub/tests/cluster_test.cc를 옮긴 것

func metrics(cpu float64, memUsed, diskUsed int64) map[string]any {
	var m map[string]any
	b, _ := json.Marshal(map[string]any{"type": "metrics", "cpu": cpu, "mem": map[string]any{"used": memUsed, "total": 1000},
		"disks": []any{map[string]any{"mount": "/", "used": diskUsed, "total": 1000}},
		"net":   map[string]any{"rx": 10.0, "tx": 20.0}, "load": []any{0.5, 0.4, 0.3}})
	json.Unmarshal(b, &m)
	return m
}

func sample(t *testing.T, cpu float64, mem, disk, ts int64) live.Sample {
	s, ok := live.ParseSample(metrics(cpu, mem, disk), ts)
	if !ok {
		t.Fatal("parse")
	}
	return s
}

func TestParseSampleValidatesAndClamps(t *testing.T) {
	s := sample(t, 150, 100, 200, 42)
	if s.TS != 42 || s.CPU != 100 || len(s.Disks) != 1 || s.Load[1] != 0.4 {
		t.Fatalf("%+v", s)
	}
	if _, ok := live.ParseSample(map[string]any{"cpu": "x"}, 1); ok {
		t.Fatal("bad accepted")
	}
	if sample(t, 10, -5, 0, 1).Mem.Used != 0 {
		t.Fatal("negative")
	}
}

func TestLiveMinuteAverageAndRecentCap(t *testing.T) {
	st := live.New()
	st.AddSample(1, sample(t, 10, 100, 500, 1))
	st.AddSample(1, sample(t, 30, 300, 500, 2))
	rows := st.DrainMinute(60)
	if len(rows) != 1 || rows[0].Row.CPU != 20 || rows[0].Row.MemUsed != 200 || rows[0].Row.DiskTotal != 1000 {
		t.Fatalf("%+v", rows)
	}
	if len(st.DrainMinute(120)) != 0 {
		t.Fatal("not drained")
	}
	for i := int64(0); i < 300; i++ {
		st.AddSample(2, sample(t, 1, 1, 1, i))
	}
	if len(st.RecentSamples(2)) != live.Recent || st.Latest(2).TS != 299 {
		t.Fatal("recent cap")
	}
}

func i(v int64) *int64 { return &v }

func inv(t *testing.T, v any) *Inventory {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return ParseInventory(b)
}

func eval(n NodeView, now int64) Conditions { return EvaluateNode(n, now, DefaultThresholds) }

func has(c Conditions, r string) bool { _, ok := c.Rules[r]; return ok }

func TestOfflineAfterGrace(t *testing.T) {
	n := NodeView{ID: 1, LastSeenAt: i(1000)}
	if len(eval(n, 1100).Rules) != 0 {
		t.Fatal("too early")
	}
	c := eval(n, 1200)
	if !has(c, "offline") || !c.Stale {
		t.Fatal(c)
	}
}

func TestThresholdsUnitsContainers(t *testing.T) {
	s := sample(t, 50, 960, 950, 1)
	n := NodeView{ID: 1, Connected: true, Latest: &s, Inventory: inv(t, map[string]any{
		"failed_units": []string{"nginx.service"},
		"containers": []any{
			map[string]any{"name": "web", "state": "running"},
			map[string]any{"name": "db", "state": "running", "health": "unhealthy"},
			map[string]any{"name": "job", "state": "exited", "exit_code": 0},
			map[string]any{"name": "crash", "state": "exited", "exit_code": 137},
		}})}
	c := eval(n, 10)
	for _, r := range []string{"disk:/", "mem", "unit:nginx.service", "container:db", "container:crash"} {
		if !has(c, r) {
			t.Error("missing", r)
		}
	}
	if has(c, "container:web") || has(c, "container:job") || c.Stale {
		t.Error(c)
	}
	if c.Rules["disk:/"] != "디스크 / 사용률 95%" {
		t.Error(c.Rules["disk:/"])
	}
}

func timerInv(t *testing.T, run uint64) *Inventory {
	return inv(t, map[string]any{"failed_units": []string{"fwupd-refresh.service"},
		"timer_units": []string{"fwupd-refresh.service"}, "timer_runs": map[string]any{"fwupd-refresh.service": run}})
}

func TestTimerUnitCountsConsecutiveRuns(t *testing.T) {
	n := NodeView{ID: 1, Connected: true, Units: UnitTracker{}}
	// 12시간 주기 타이머: 첫 실패 뒤 12시간이 지나도 다시 실행되기 전에는 알리지 않는다
	for ts := int64(0); ts <= 12*3600; ts += 60 {
		n.Inventory = timerInv(t, 1000)
		TrackFailedUnits(n.Units, n.Inventory, ts, 300)
	}
	if len(eval(n, 12*3600).Rules) != 0 {
		t.Fatal("too early")
	}
	n.Inventory = timerInv(t, 2000)
	TrackFailedUnits(n.Units, n.Inventory, 12*3600+60, 300)
	if n.Units["fwupd-refresh.service"].Fails != 2 || !has(eval(n, 12*3600+60), "unit:fwupd-refresh.service") {
		t.Fatal("2 fails")
	}
	stuck := UnitTracker{}
	one := timerInv(t, 5000)
	for ts := int64(0); ts <= 25*3600; ts += 300 {
		TrackFailedUnits(stuck, one, ts, 300)
	}
	m := n
	m.Units, m.Inventory = stuck, one
	if !has(eval(m, 25*3600), "unit:fwupd-refresh.service") {
		t.Fatal("stuck")
	}
}

func TestNormalStopIsNotAnAlert(t *testing.T) {
	var cs []any
	for _, code := range []int{143, 130, 0, 137, 1} {
		cs = append(cs, map[string]any{"name": "c" + itoa(code), "state": "exited", "exit_code": code})
	}
	c := eval(NodeView{ID: 1, Connected: true, Inventory: inv(t, map[string]any{"containers": cs})}, 10)
	if has(c, "container:c143") || has(c, "container:c130") || has(c, "container:c0") ||
		!has(c, "container:c137") || !has(c, "container:c1") {
		t.Fatal(c)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestUnfilledVaultRefs(t *testing.T) {
	c := eval(NodeView{ID: 1, Connected: true, Inventory: inv(t, map[string]any{"containers": []any{
		map[string]any{"name": "nextcloud_db", "state": "running", "unfilled": []string{"MYSQL_PASSWORD", "MYSQL_ROOT_PASSWORD"}},
		map[string]any{"name": "web", "state": "running"}}})}, 10)
	if !strings.Contains(c.Rules["unfilled:nextcloud_db"], "MYSQL_PASSWORD, MYSQL_ROOT_PASSWORD") || has(c, "unfilled:web") {
		t.Fatal(c)
	}
}

func TestTimerUnitWaitsForGrace(t *testing.T) {
	full := inv(t, map[string]any{"failed_units": []string{"dnf-makecache.service", "nginx.service"},
		"timer_units": []string{"dnf-makecache.service"}})
	n := NodeView{ID: 1, Connected: true, Inventory: full, Units: UnitTracker{}}
	TrackFailedUnits(n.Units, full, 1000, 300)
	c := eval(n, 1000)
	if !has(c, "unit:nginx.service") || has(c, "unit:dnf-makecache.service") {
		t.Fatal(c)
	}
	running := inv(t, map[string]any{"failed_units": []string{"nginx.service"}})
	for ts := int64(1060); ts <= 4540; ts += 60 {
		TrackFailedUnits(n.Units, full, ts, 300)
	}
	TrackFailedUnits(n.Units, running, 4600, 300)
	TrackFailedUnits(n.Units, full, 4660, 300)
	if n.Units["dnf-makecache.service"].Since != 1000 {
		t.Fatal("since reset")
	}
	for ts := int64(4720); ts <= 8200; ts += 60 {
		TrackFailedUnits(n.Units, full, ts, 300)
	}
	if has(eval(n, 8100), "unit:dnf-makecache.service") || !has(eval(n, 8200), "unit:dnf-makecache.service") {
		t.Fatal("grace")
	}
	TrackFailedUnits(n.Units, running, 9000, 300)
	if n.Units["dnf-makecache.service"] != nil {
		t.Fatal("not forgotten")
	}
	TrackFailedUnits(n.Units, full, 9100, 300)
	if has(eval(n, 9100), "unit:dnf-makecache.service") {
		t.Fatal("restart wait")
	}
	n.Inventory = inv(t, map[string]any{"failed_units": []string{"dnf-makecache.service"}})
	if !has(eval(n, 9100), "unit:dnf-makecache.service") {
		t.Fatal("old agent")
	}
}

func TestReconcile(t *testing.T) {
	desired := map[int64]Conditions{1: {Rules: map[string]string{"disk:/": "디스크"}}}
	a := Reconcile(nil, desired)
	if len(a.Open) != 1 || len(a.Resolve) != 0 {
		t.Fatal(a)
	}
	open := store.OpenAlert{ID: 10, NodeID: i(1), Rule: "disk:/", Message: "디스크", StartedAt: 100}
	if a = Reconcile([]store.OpenAlert{open}, desired); len(a.Open)+len(a.Resolve) != 0 {
		t.Fatal("repeat")
	}
	if a = Reconcile([]store.OpenAlert{open}, map[int64]Conditions{1: {}}); len(a.Resolve) != 1 {
		t.Fatal("resolve")
	}
	stale := Conditions{Stale: true, Rules: map[string]string{"offline": "응답 없음"}}
	a = Reconcile([]store.OpenAlert{open}, map[int64]Conditions{1: stale})
	if len(a.Resolve) != 0 || len(a.Open) != 1 || a.Open[0].Rule != "offline" {
		t.Fatal(a)
	}
	off := store.OpenAlert{ID: 11, NodeID: i(1), Rule: "offline", Message: "응답 없음", StartedAt: 200}
	if a = Reconcile([]store.OpenAlert{open, off}, desired); len(a.Resolve) != 1 || a.Resolve[0].Rule != "offline" {
		t.Fatal(a)
	}
	if a = Reconcile([]store.OpenAlert{{ID: 12, NodeID: i(2), Rule: "mem"}}, desired); len(a.Resolve) != 0 {
		t.Fatal(a)
	}
}

func TestReleaseLoadsSignature(t *testing.T) {
	dir := t.TempDir()
	sums := strings.Repeat("a", 64) + "  douve-agent-linux-amd64\n" + strings.Repeat("b", 64) + "  douve-hub-linux-amd64\n"
	os.WriteFile(filepath.Join(dir, "VERSION"), []byte("v0.3.0\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums), 0o644)
	r := LoadRelease(dir)
	if r == nil || r.Version != "v0.3.0" || r.SHA256["amd64"] != strings.Repeat("a", 64) || r.Sums != sums || r.Signature != "" {
		t.Fatalf("%+v", r)
	}
	os.WriteFile(filepath.Join(dir, "SHA256SUMS.minisig"), []byte("untrusted comment: x\nSIG\n"), 0o644)
	if r = LoadRelease(dir); r == nil || r.Signature != "untrusted comment: x\nSIG\n" {
		t.Fatal(r)
	}
}
