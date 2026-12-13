package server

import (
	"path/filepath"

	"context"
	"database/sql"
	"github.com/5sick/douve/internal/version"
	"strings"
	"time"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
)

// RunBackground는 주기 작업이다: 1분 메트릭 저장·보관 기간 정리, 30초 알림 판단·감사 기록 내보내기,
// 10분 만료 정리, 하루 한 번 감사 기록 체인 확인.
func (s *Server) RunBackground(ctx context.Context) {
	// 시작할 때 있던 Agent 판을 바로 기록한다. 첫 1분 점검까지 미루면, 그 사이에 들어온 새 판을
	// 시작할 때 있던 판으로 잘못 알아 이미 접속한 Agent에 업데이트를 지시하지 못한다.
	s.checkRelease()
	every := func(d time.Duration, name string, f func(now int64)) {
		go func() {
			t := time.NewTicker(d)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				func() {
					defer func() {
						if v := recover(); v != nil {
							s.log.Error(name+" 실패", "panic", v)
						}
					}()
					f(s.now())
				}()
			}
		}()
	}
	purge := func(now int64) {
		_ = s.db.PurgeExpiredSessions(now)
		_ = store.PurgeExpiredPending(s.db, now)
	}
	purge(s.now())
	every(10*time.Minute, "만료 정리", purge)
	every(time.Minute, "메트릭 저장", s.tickMinute)
	every(time.Minute, "서비스 확인", s.tickServices)
	every(time.Minute, "데이터 백업", s.tickBackups)
	every(30*time.Second, "알림 평가", s.tickAlerts)
	every(30*time.Second, "감사 기록 내보내기", s.tickAuditExport)
	every(24*time.Hour, "감사 기록 확인", s.checkAuditChain)
	every(time.Hour, "외부 접속 검증", s.tickReach)
	// 자동 백업: 하루 하나(<상태 디렉터리>/backups/auto-YYYYMMDD.db), 7개 보관. 시작 2분 뒤부터 한 시간마다 확인.
	if s.cfg.DatabasePath != ":memory:" {
		backup := func(now int64) {
			dir := filepath.Join(filepath.Dir(s.cfg.DatabasePath), "backups")
			if made, err := s.db.DailyBackup(s.cfg.SourcePath, dir, version.Version, now, 7); err != nil {
				s.log.Error(err.Error())
			} else if made != "" {
				s.log.Info("자동 백업: " + made)
			}
		}
		time.AfterFunc(2*time.Minute, func() {
			if ctx.Err() == nil {
				backup(s.now())
			}
		})
		every(time.Hour, "자동 백업", backup)
	}
	time.AfterFunc(5*time.Minute, func() {
		if ctx.Err() == nil {
			s.checkAuditChain(s.now())
		}
	})
	<-ctx.Done()
}

func (s *Server) tickMinute(t int64) {
	s.checkRelease()
	// CLI 등 웹 밖에서 서비스가 바뀌었으면 입구에 다시 보낸다 (첫 확인 때도 보낸다: 중복 전송은 무해)
	if fp := s.routesFingerprint(); fp != s.lastRoutes {
		s.pushRoutes()
		s.lastRoutes = fp
	}
	minute := t / 60 * 60
	if rows := s.live.DrainMinute(minute); len(rows) > 0 {
		err := s.db.Tx(func(tx *sql.Tx) error {
			for _, r := range rows {
				if err := store.InsertMetric(tx, r.NodeID, r.Row); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			s.log.Error("메트릭 저장 실패", "err", err)
		}
	}
	if minute%3600 == 0 {
		_ = store.PurgeMetrics(s.db, t-int64(s.cfg.MetricsRetentionDays)*86400)
		s.purgeRecordings(t - 30*86400)
		_ = store.PurgeSecurityEvents(s.db, t-30*86400)
	}
}

func (s *Server) tickAlerts(t int64) {
	// 시작 직후에는 Agent들이 다시 붙을 시간을 준다
	if t-s.startedAt < 120 {
		return
	}
	current, err := store.OpenAlerts(s.db)
	if err != nil {
		s.log.Error("알림 평가 실패", "err", err)
		return
	}
	nodes, err := store.ListNodes(s.db)
	if err != nil {
		s.log.Error("알림 평가 실패", "err", err)
		return
	}
	desired := map[int64]cluster.Conditions{}
	names := map[int64]string{}
	monitoring := s.settings.Features().Monitoring
	seen := map[int64]bool{}
	for _, n := range nodes {
		seen[n.ID] = true
		v := cluster.NodeView{ID: n.ID, Name: n.Name, Connected: s.live.Connected(n.ID), LastSeenAt: n.LastSeenAt}
		if c := s.live.ChangedAt(n.ID); c != 0 && !v.Connected {
			last := c
			if v.LastSeenAt != nil && *v.LastSeenAt > c {
				last = *v.LastSeenAt
			}
			v.LastSeenAt = &last
		}
		if monitoring {
			v.Latest = s.live.Latest(n.ID) // 끄면 디스크·메모리 알림도 없음
		}
		v.Inventory = cluster.ParseInventory(s.live.Inventory(n.ID))
		units := s.unitSeen[n.ID]
		if units == nil {
			units = cluster.UnitTracker{}
			s.unitSeen[n.ID] = units
		}
		// 이미 열린 유닛 알림은 (Hub 재시작 뒤에도) 유예 없이 유지한다
		for _, a := range current {
			if a.NodeID != nil && *a.NodeID == n.ID && strings.HasPrefix(a.Rule, "unit:") {
				if name := a.Rule[5:]; units[name] == nil {
					units[name] = &cluster.UnitSeen{LastSeen: t}
				}
			}
		}
		if v.Inventory != nil {
			cluster.TrackFailedUnits(units, v.Inventory, t, 300)
		}
		v.Units = units
		names[n.ID] = n.Name
		// 한 번도 접속한 적 없는 노드는 평가하지 않음
		if !v.Connected && v.LastSeenAt == nil {
			continue
		}
		desired[n.ID] = cluster.EvaluateNode(v, t, cluster.DefaultThresholds)
	}
	for id := range s.unitSeen {
		if !seen[id] {
			delete(s.unitSeen, id)
		}
	}
	for _, f := range s.alertSources { // 서비스 상태 등 (3단계)
		f(desired)
	}
	// 일부러 한 일로 꺼 둔 알림
	type key struct {
		node int64
		rule string
	}
	muted := map[key]bool{}
	mutes, _ := store.ListAlertMutes(s.db, t)
	for _, m := range mutes {
		c, ok := desired[m.NodeID]
		if !ok {
			continue
		}
		if _, firing := c.Rules[m.Rule]; m.Mode == "paused" && !c.Stale && !firing {
			_, _ = store.DeleteAlertMute(s.db, m.NodeID, m.Rule) // 정상으로 돌아옴 → 다음부터 다시 알림
			continue
		}
		delete(c.Rules, m.Rule)
		muted[key{m.NodeID, m.Rule}] = true
	}
	actions := cluster.Reconcile(current, desired)
	for _, o := range actions.Open {
		id := o.NodeID
		if _, err := store.InsertAlert(s.db, &id, o.Rule, o.Message, t); err != nil {
			s.log.Error("알림 저장 실패", "err", err)
			continue
		}
		s.notify(cluster.OpenText(names[o.NodeID], o.Message))
	}
	for _, r := range actions.Resolve {
		_ = store.ResolveAlert(s.db, r.ID, t)
		if !muted[key{*r.NodeID, r.Rule}] { // 꺼서 닫힌 것은 "해소" 알림도 보내지 않는다
			s.notify(cluster.ResolvedText(names[*r.NodeID], r, t))
		}
	}
}
