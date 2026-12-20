// Package live는 노드 실시간 상태(메모리)다. Agent가 10초마다 보내는 샘플을 보관하고 1분 평균을 만든다.
// 모든 메서드는 여러 고루틴에서 불러도 된다. (C++ cluster/live와 같은 동작)
package live

import (
	"encoding/json"
	"math"
	"strings"
	"sync"

	"github.com/5sick/douve/internal/hub/store"
)

type Disk struct {
	Mount string `json:"mount"`
	Used  int64  `json:"used"`
	Total int64  `json:"total"`
}

type pair struct {
	Used  int64 `json:"used"`
	Total int64 `json:"total"`
}

type net struct {
	Rx float64 `json:"rx"`
	Tx float64 `json:"tx"`
}

// Sample은 메트릭 하나다. JSON 형식은 C++ sampleToJson과 같다.
type Sample struct {
	TS     int64       `json:"ts"`
	CPU    float64     `json:"cpu"`
	Mem    pair        `json:"mem"`
	Swap   pair        `json:"swap"`
	Disks  []Disk      `json:"disks"` // 첫 번째가 루트(/)
	Net    net         `json:"net"`
	Load   [3]float64  `json:"load"`
	Uptime int64       `json:"uptime"`
	Agent  *AgentStats `json:"agent,omitempty"`
}

// AgentStats는 Douve Agent 자신의 자원이다 (누수 감시).
type AgentStats struct {
	RSS        int64 `json:"rss"`
	Swap       int64 `json:"swap"`
	FDs        int64 `json:"fds"`
	Goroutines int64 `json:"goroutines"`
	EdgeConns  int64 `json:"edge_conns,omitempty"` // 입구로 열린 사용자 연결 (누수 기준을 이만큼 늘린다)
	// Edge는 입구 상태다 (입구 역할인 서버만). Mode가 edge면 입구는 따로 도는 douve-edge이고 자원도 따로다.
	Edge *EdgeStats `json:"edge,omitempty"`
}

// EdgeStats는 입구 프로세스의 상태·자원이다.
type EdgeStats struct {
	Mode          string `json:"mode"` // edge | agent
	Rev           int64  `json:"rev,omitempty"`
	Version       string `json:"version,omitempty"`
	RSS           int64  `json:"rss,omitempty"`
	Swap          int64  `json:"swap,omitempty"`
	FDs           int64  `json:"fds,omitempty"`
	Goroutines    int64  `json:"goroutines,omitempty"`
	Conns         int64  `json:"conns,omitempty"`
	Upgraded      int64  `json:"upgraded,omitempty"`
	UpdateWaiting bool   `json:"update_waiting,omitempty"`
	Error         string `json:"error,omitempty"`
}

func str(v any, limit int) string {
	s, _ := v.(string)
	if len(s) > limit {
		// 한글이 중간에서 잘리지 않게 글자 경계에서 자른다
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok && !math.IsInf(f, 0) && !math.IsNaN(f)
}

func i64(v any) int64 {
	f, ok := num(v)
	if !ok || f <= 0 {
		return 0
	}
	if f >= math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(f)
}

func sub(m map[string]any, k string) map[string]any {
	v, _ := m[k].(map[string]any)
	return v
}

// ParseSample은 Agent metrics 메시지를 읽는다. 형식이 틀리면 false. 시각은 Agent 시계를 믿지 않고 now.
func ParseSample(m map[string]any, now int64) (Sample, bool) {
	cpu, ok := num(m["cpu"])
	mem := sub(m, "mem")
	if !ok || mem == nil {
		return Sample{}, false
	}
	s := Sample{TS: now, CPU: math.Min(100, math.Max(0, cpu)), Disks: []Disk{}}
	s.Mem = pair{i64(mem["used"]), i64(mem["total"])}
	sw := sub(m, "swap")
	s.Swap = pair{i64(sw["used"]), i64(sw["total"])}
	if ds, ok := m["disks"].([]any); ok {
		for _, d := range ds {
			dm, _ := d.(map[string]any)
			mount, ok := dm["mount"].(string)
			if !ok {
				continue
			}
			s.Disks = append(s.Disks, Disk{store.Clip(mount, 128), i64(dm["used"]), i64(dm["total"])})
			if len(s.Disks) >= 16 {
				break
			}
		}
	}
	n := sub(m, "net")
	if v, ok := num(n["rx"]); ok {
		s.Net.Rx = math.Max(0, v)
	}
	if v, ok := num(n["tx"]); ok {
		s.Net.Tx = math.Max(0, v)
	}
	if l, ok := m["load"].([]any); ok && len(l) == 3 {
		for i := range l {
			s.Load[i], _ = num(l[i])
		}
	}
	s.Uptime = i64(m["uptime"])
	if a := sub(m, "agent"); a != nil {
		s.Agent = &AgentStats{RSS: max(0, i64(a["rss"])), Swap: max(0, i64(a["swap"])), FDs: max(0, i64(a["fds"])), Goroutines: max(0, i64(a["goroutines"])),
			EdgeConns: max(0, i64(a["edge_conns"]))}
		if e := sub(a, "edge"); e != nil {
			wait, _ := e["update_waiting"].(bool)
			s.Agent.Edge = &EdgeStats{Mode: str(e["mode"], 16), Rev: i64(e["rev"]), Version: str(e["version"], 64),
				RSS: i64(e["rss"]), Swap: i64(e["swap"]), FDs: i64(e["fds"]), Goroutines: i64(e["goroutines"]),
				Conns: i64(e["conns"]), Upgraded: i64(e["upgraded"]), UpdateWaiting: wait, Error: str(e["error"], 500)}
		}
	}
	return s, true
}

// Recent는 보관하는 최근 샘플 수다 (10초 × 180 = 30분).
const Recent = 180

type entry struct {
	connected bool
	changedAt int64
	recent    []Sample
	pending   []Sample // 1분 평균용
	inventory json.RawMessage
}

// State는 노드별 실시간 상태다.
type State struct {
	mu    sync.Mutex
	nodes map[int64]*entry
}

func New() *State { return &State{nodes: map[int64]*entry{}} }

func (s *State) get(id int64) *entry {
	e := s.nodes[id]
	if e == nil {
		e = &entry{}
		s.nodes[id] = e
	}
	return e
}

func (s *State) SetConnected(id int64, connected bool, now int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(id)
	if e.connected != connected {
		e.changedAt = now
	}
	e.connected = connected
}

func (s *State) Connected(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.nodes[id]
	return e != nil && e.connected
}

func (s *State) AddSample(id int64, x Sample) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(id)
	e.recent = append(e.recent, x)
	if len(e.recent) > Recent {
		e.recent = append(e.recent[:0:0], e.recent[len(e.recent)-Recent:]...)
	}
	if len(e.pending) < 64 { // 비정상적으로 많이 보내도 메모리 제한
		e.pending = append(e.pending, x)
	}
}

func (s *State) SetInventory(id int64, inv json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.get(id).inventory = inv
}

func (s *State) Forget(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, id)
}

func (s *State) Latest(id int64) *Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.nodes[id]
	if e == nil || len(e.recent) == 0 {
		return nil
	}
	x := e.recent[len(e.recent)-1]
	return &x
}

func (s *State) RecentSamples(id int64) []Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.nodes[id]
	if e == nil {
		return []Sample{}
	}
	return append([]Sample{}, e.recent...)
}

// Inventory는 Agent가 마지막으로 보낸 인벤토리다 (없으면 nil).
func (s *State) Inventory(id int64) json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.nodes[id]; e != nil {
		return e.inventory
	}
	return nil
}

// ChangedAt은 마지막으로 접속이 바뀐 시각이다 (없으면 0).
func (s *State) ChangedAt(id int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.nodes[id]; e != nil {
		return e.changedAt
	}
	return 0
}

// MinuteRow는 노드 하나의 1분 평균이다.
type MinuteRow struct {
	NodeID int64
	Row    store.MetricRow
}

// DrainMinute는 지난번 이후 샘플을 노드별 평균으로 만들어 돌려주고 비운다.
func (s *State) DrainMinute(minuteTS int64) []MinuteRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []MinuteRow
	for id, e := range s.nodes {
		if len(e.pending) == 0 {
			continue
		}
		n := float64(len(e.pending))
		r := store.MetricRow{TS: minuteTS}
		var memUsed, swapUsed, diskUsed float64
		for _, x := range e.pending {
			r.CPU += x.CPU / n
			memUsed += float64(x.Mem.Used) / n
			swapUsed += float64(x.Swap.Used) / n
			if len(x.Disks) > 0 {
				diskUsed += float64(x.Disks[0].Used) / n
			}
			r.NetRx += x.Net.Rx / n
			r.NetTx += x.Net.Tx / n
			r.Load1 += x.Load[0] / n
		}
		last := e.pending[len(e.pending)-1]
		r.MemUsed, r.SwapUsed, r.DiskUsed = int64(memUsed), int64(swapUsed), int64(diskUsed)
		r.MemTotal, r.SwapTotal = last.Mem.Total, last.Swap.Total
		if len(last.Disks) > 0 {
			r.DiskTotal = last.Disks[0].Total
		}
		out = append(out, MinuteRow{id, r})
		e.pending = nil
	}
	return out
}
