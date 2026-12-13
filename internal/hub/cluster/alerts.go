// Package cluster는 노드 상태 판단 로직이다 (DB·네트워크 없음, C++ cluster/alerts·release와 같다).
//
//	EvaluateNode: 노드 하나의 현재 상태 → 지금 성립하는 조건(rule → 메시지)
//	Reconcile:    열린 알림 vs 지금 조건 → 새로 열 것 / 해소할 것
//
// 상태가 바뀔 때만 알림이 나가므로 같은 문제로 반복 알림이 오지 않는다.
package cluster

import (
	"encoding/json"
	"math"
	"strconv"

	"github.com/5sick/douve/internal/hub/live"
	"github.com/5sick/douve/internal/hub/store"
)

type Thresholds struct {
	OfflineSeconds int64
	DiskPercent    float64
	MemPercent     float64
	// 타이머 유닛(dnf-makecache 등)은 한 번 실패해도 다음 실행에서 풀리는 일이 많다. Agent가 실행
	// 시각(timer_runs)을 보내면 2회 연속 실패일 때, 아니면(이전 Agent) 이 시간 넘게 계속 실패일 때 알린다.
	TimerUnitGraceSeconds int64
	// 다시 실행되지 않은 채 실패 상태로 남은 타이머 유닛 (타이머가 멈춘 경우 등)
	TimerUnitStuckSeconds int64
}

var DefaultThresholds = Thresholds{120, 90, 95, 7200, 25 * 3600}

// UnitSeen은 유닛이 언제부터 계속 실패 상태인지다.
type UnitSeen struct {
	Since    int64  // 연속 실패가 시작된 시각
	LastSeen int64  // 마지막으로 실패 목록에서 본 시각
	LastRun  uint64 // 타이머 유닛의 마지막 실행 시각 (Agent timer_runs)
	Fails    int    // 연속 실패 중 본 서로 다른 실행 수
}

// UnitTracker는 노드 하나 분량이다 (키는 유닛 이름).
type UnitTracker map[string]*UnitSeen

// Inventory는 알림 판단에 쓰는 인벤토리 부분이다. 형식이 틀린 값은 없는 것으로 본다.
type Inventory struct {
	FailedUnits []any
	TimerUnits  []any
	TimerRuns   map[string]any
	Containers  []map[string]any
	ok          bool
}

// ParseInventory는 Agent 인벤토리 JSON을 읽는다.
func ParseInventory(raw json.RawMessage) *Inventory {
	if raw == nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return &Inventory{}
	}
	inv := &Inventory{ok: true}
	inv.FailedUnits, _ = m["failed_units"].([]any)
	inv.TimerUnits, _ = m["timer_units"].([]any)
	inv.TimerRuns, _ = m["timer_runs"].(map[string]any)
	if cs, ok := m["containers"].([]any); ok {
		for _, c := range cs {
			if cm, ok := c.(map[string]any); ok {
				inv.Containers = append(inv.Containers, cm)
			} else {
				inv.Containers = append(inv.Containers, map[string]any{})
			}
		}
	}
	return inv
}

func (inv *Inventory) run(name string) (uint64, bool) {
	v, has := inv.TimerRuns[name]
	f, ok := v.(float64)
	if !ok || f < 0 {
		return 0, has
	}
	return uint64(f), has
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// TrackFailedUnits는 failed_units로 tracker를 갱신한다. 타이머가 다시 돌면서 잠깐 activating이 되어
// 목록에서 빠지는 것은 연속 실패로 본다 (forgetSeconds 동안 안 보여야 풀린 것으로 본다).
func TrackFailedUnits(t UnitTracker, inv *Inventory, now, forgetSeconds int64) {
	if inv != nil && inv.ok {
		for _, u := range inv.FailedUnits {
			name, ok := u.(string)
			if !ok {
				continue
			}
			run, _ := inv.run(name)
			s := t[name]
			switch {
			case s == nil:
				s = &UnitSeen{now, now, run, 1}
				t[name] = s
			case now-s.LastSeen > forgetSeconds:
				*s = UnitSeen{now, now, run, 1} // 한동안 정상이었다가 다시 실패
			case run != 0 && run != s.LastRun:
				s.Fails++ // 다시 실행됐는데 또 실패
				s.LastRun = run
			}
			s.LastSeen = now
		}
	}
	for k, s := range t {
		if now-s.LastSeen > forgetSeconds {
			delete(t, k)
		}
	}
}

// NodeView는 판단에 필요한 노드 상태다.
type NodeView struct {
	ID         int64
	Name       string
	Connected  bool
	LastSeenAt *int64 // 마지막으로 살아 있던 시각
	Latest     *live.Sample
	Inventory  *Inventory
	Units      UnitTracker // 비어 있으면 타이머 유닛도 바로 알린다
}

type Conditions struct {
	Rules map[string]string // rule → 메시지
	// 응답 없는 노드는 메트릭·인벤토리 조건을 판단할 수 없으므로 기존 알림을 유지한다.
	Stale bool
}

func pct(v float64) string { return strconv.Itoa(int(math.Round(v))) + "%" }

// Duration은 사람이 읽는 기간이다 ("90초", "5분", "3시간", "2일").
func Duration(sec int64) string {
	switch {
	case sec < 120:
		return strconv.FormatInt(sec, 10) + "초"
	case sec < 7200:
		return strconv.FormatInt(sec/60, 10) + "분"
	case sec < 172800:
		return strconv.FormatInt(sec/3600, 10) + "시간"
	}
	return strconv.FormatInt(sec/86400, 10) + "일"
}

func EvaluateNode(n NodeView, now int64, th Thresholds) Conditions {
	c := Conditions{Rules: map[string]string{}}
	if !n.Connected {
		c.Stale = true
		if n.LastSeenAt != nil && now-*n.LastSeenAt >= th.OfflineSeconds {
			c.Rules["offline"] = "응답 없음 (마지막 접속 " + Duration(now-*n.LastSeenAt) + " 전)"
		}
		return c
	}
	if s := n.Latest; s != nil {
		for _, d := range s.Disks {
			if d.Total <= 0 {
				continue
			}
			if p := 100 * float64(d.Used) / float64(d.Total); p >= th.DiskPercent {
				c.Rules["disk:"+d.Mount] = "디스크 " + d.Mount + " 사용률 " + pct(p)
			}
		}
		if s.Mem.Total > 0 {
			if p := 100 * float64(s.Mem.Used) / float64(s.Mem.Total); p >= th.MemPercent {
				c.Rules["mem"] = "메모리 사용률 " + pct(p)
			}
		}
	}
	if inv := n.Inventory; inv != nil && inv.ok {
		timers := map[string]bool{}
		for _, u := range inv.TimerUnits {
			if s, ok := u.(string); ok {
				timers[s] = true
			}
		}
		for _, u := range inv.FailedUnits {
			name, ok := u.(string)
			if !ok {
				continue
			}
			if timers[name] {
				if s := n.Units[name]; s != nil {
					_, runsKnown := inv.run(name)
					wait := now-s.Since < th.TimerUnitGraceSeconds
					if runsKnown {
						wait = s.Fails < 2 && now-s.Since < th.TimerUnitStuckSeconds
					}
					if wait {
						continue // 다음 실행에서 풀릴 수 있으니 기다린다
					}
				}
			}
			c.Rules["unit:"+name] = "systemd 유닛 실패: " + name
		}
		for _, ct := range inv.Containers {
			name := str(ct, "name")
			if name == "" {
				continue
			}
			state, health := str(ct, "state"), str(ct, "health")
			code := 0
			if f, ok := ct["exit_code"].(float64); ok {
				code = int(f)
			}
			switch {
			case state == "restarting":
				c.Rules["container:"+name] = "컨테이너 재시작 반복: " + name
			case health == "unhealthy":
				c.Rules["container:"+name] = "컨테이너 비정상(unhealthy): " + name
			// 143(SIGTERM)·130(SIGINT)은 docker stop·compose stop 같은 정상 정지
			case state == "exited" && code != 0 && code != 143 && code != 130:
				c.Rules["container:"+name] = "컨테이너 종료: " + name + " (코드 " + strconv.Itoa(code) + ")"
			}
			// Douve 없이 docker compose up → 값 대신 douve:<이름>이 들어간 채 실행 중
			if uf, ok := ct["unfilled"].([]any); ok && len(uf) > 0 {
				keys := ""
				for _, k := range uf {
					if s, ok := k.(string); ok && len(keys) < 200 {
						if keys != "" {
							keys += ", "
						}
						keys += s
					}
				}
				c.Rules["unfilled:"+name] = "보관함 값 없이 실행 중: " + name + " (" + keys + ") — Douve에서 다시 배포하세요"
			}
		}
	}
	return c
}

type AlertOpen struct {
	NodeID        int64
	Rule, Message string
}

type Actions struct {
	Open    []AlertOpen
	Resolve []store.OpenAlert
}

type nodeRule struct {
	node int64
	rule string
}

// Reconcile은 열린 알림과 지금 조건을 비교한다. 평가하지 않은 노드(desired에 없음)는 건드리지 않는다.
func Reconcile(current []store.OpenAlert, desired map[int64]Conditions) Actions {
	var out Actions
	open := map[nodeRule]bool{}
	for _, a := range current {
		if a.NodeID == nil {
			continue
		}
		open[nodeRule{*a.NodeID, a.Rule}] = true
		cond, ok := desired[*a.NodeID]
		if !ok {
			continue
		}
		if _, still := cond.Rules[a.Rule]; still {
			continue
		}
		if cond.Stale && a.Rule != "offline" {
			continue // 응답 없는 동안은 판단 보류
		}
		out.Resolve = append(out.Resolve, a)
	}
	for _, id := range sortedKeys(desired) {
		cond := desired[id]
		for _, rule := range sortedKeys(cond.Rules) {
			if !open[nodeRule{id, rule}] {
				out.Open = append(out.Open, AlertOpen{id, rule, cond.Rules[rule]})
			}
		}
	}
	return out
}

func OpenText(nodeName, message string) string { return "🔴 [" + nodeName + "] " + message }

func ResolvedText(nodeName string, a store.OpenAlert, now int64) string {
	return "✅ [" + nodeName + "] 해소: " + a.Message + " (" + Duration(now-a.StartedAt) + " 지속)"
}
