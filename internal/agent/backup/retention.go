package backup

import (
	"fmt"
	"sort"
	"time"
)

// 보존: 받는 노드가 스스로 정한다 (Hub가 "다 지워"라고 시킬 수 없게). 최신 하나는 늘 남긴다.
const (
	KeepHourly = 24
	KeepDaily  = 7
	KeepWeekly = 4
)

// Keep은 남길 사본(시각)의 번호다: 가장 최근부터 시간·날·주마다 하나씩, 정해진 개수까지 (UTC 기준).
func Keep(times []time.Time) map[int]bool {
	idx := make([]int, len(times))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return times[idx[a]].After(times[idx[b]]) })
	keep := map[int]bool{}
	if len(idx) > 0 {
		keep[idx[0]] = true
	}
	bucket := func(n int, key func(time.Time) string) {
		seen := map[string]bool{}
		for _, i := range idx {
			k := key(times[i].UTC())
			if seen[k] {
				continue
			}
			if len(seen) == n {
				return
			}
			seen[k] = true
			keep[i] = true
		}
	}
	bucket(KeepHourly, func(t time.Time) string { return t.Format("2006010215") })
	bucket(KeepDaily, func(t time.Time) string { return t.Format("20060102") })
	bucket(KeepWeekly, func(t time.Time) string {
		y, w := t.ISOWeek()
		return fmt.Sprintf("%d-%02d", y, w)
	})
	return keep
}
