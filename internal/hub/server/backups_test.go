package server

import (
	"testing"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
)

// readType은 typ 메시지가 올 때까지 다른 것을 건너뛴다.
func (w *wsClient) readType(typ string) map[string]any {
	w.t.Helper()
	for i := 0; i < 20; i++ {
		m, _ := w.read()
		if m == nil {
			break
		}
		if m["type"] == typ {
			return m
		}
	}
	w.t.Fatalf("%s 메시지가 오지 않음", typ)
	return nil
}

func TestBackupRelay(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	srcID, srcKey := enroll(t, s, "app")
	dstID, dstKey := enroll(t, s, "keep")
	src, dst := dial(t, hs), dial(t, hs)
	src.auth(srcID, srcKey, "")
	dst.auth(dstID, dstKey, "")
	waitFor(t, func() bool { return s.connected(srcID) && s.connected(dstID) })

	// 보고 → 화면에서 고를 수 있다
	src.send(map[string]any{"type": "backup_report", "has_recovery_key": false, "stored": []any{},
		"apps": []any{map[string]any{"project": "salpim", "services": []any{map[string]any{"service": "app", "container": "salpim-app-1",
			"state": "running", "mounts": []any{map[string]any{"type": "volume", "source": "/v", "destination": "/data"}}}}}}})
	waitFor(t, func() bool { m, _ := store.ListBackupReports(s.db); return len(m[srcID].Apps) == 1 })

	// 잘못된 작업은 거부
	if code, _ := call(t, hs, admin, "POST", "/api/backups/jobs", jsonBody(map[string]any{"node_id": srcID, "target_id": dstID,
		"name": "salpim", "every": 3600, "spec": map[string]any{"paths": []string{"/proc/1"}}})); code != 400 {
		t.Fatal(code)
	}
	code, res := call(t, hs, admin, "POST", "/api/backups/jobs", jsonBody(map[string]any{"node_id": srcID, "target_id": dstID,
		"name": "salpim", "every": 3600, "enabled": false, "spec": map[string]any{"project": "salpim",
			"services": []any{map[string]any{"service": "app", "label": true}}, "paths": []string{"/etc/nginx"}}}))
	if code != 200 {
		t.Fatal(code, res)
	}
	jobID := int64(res["job"].(map[string]any)["id"].(float64))

	// 지금 백업 → 앱 서버에 작업 내용
	if code, res := call(t, hs, admin, "POST", "/api/backups/run", jsonBody(map[string]any{"id": jobID})); code != 200 {
		t.Fatal(code, res)
	}
	mk := src.readType("backup_make")
	rid := mk["rid"].(string)
	job := mk["job"].(map[string]any)
	if job["name"] != "salpim" || job["project"] != "salpim" || len(job["paths"].([]any)) != 1 {
		t.Fatal(mk)
	}
	// 진행 중에는 다시 시작하지 않는다
	if code, _ := call(t, hs, admin, "POST", "/api/backups/run", jsonBody(map[string]any{"id": jobID})); code != 409 {
		t.Fatal(code)
	}
	src.send(map[string]any{"type": "backup_made", "rid": rid, "ok": true, "size": 10, "sha256": "ab", "files": 2, "bytes": 30, "recovery_key": true})
	src.send(map[string]any{"type": "backup_data", "rid": rid, "seq": 0, "data": "AAAA", "last": false})
	st := dst.readType("backup_store")
	if st["rid"] != rid || st["name"] != "salpim" || int64(st["src_node"].(float64)) != srcID || st["data"] != "AAAA" {
		t.Fatal(st)
	}
	// 다른 노드가 보낸 조각·확인은 무시 (받는 노드가 앱 서버인 척)
	dst.send(map[string]any{"type": "backup_data", "rid": rid, "seq": 1, "data": "BBBB", "last": true})
	dst.send(map[string]any{"type": "backup_ack", "rid": rid, "seq": 0})
	if a := src.readType("backup_ack"); a["type"] != "backup_ack" || a["rid"] != rid || a["seq"] != nil { // seq 0은 빠진다 (omitempty)
		t.Fatal(a)
	}
	src.send(map[string]any{"type": "backup_data", "rid": rid, "seq": 1, "data": "CCCC", "last": true, "size": 10, "sha256": "ab"})
	st = dst.readType("backup_store")
	if st["data"] != "CCCC" || st["last"] != true || st["sha256"] != "ab" {
		t.Fatal(st)
	}
	src.send(map[string]any{"type": "backup_stored", "rid": rid, "ok": true, "name": "x.dbk"}) // 앱 서버가 보낸 것은 무시
	dst.send(map[string]any{"type": "backup_stored", "rid": rid, "ok": true, "name": "20261104T000000Z.dbk", "size": 10})
	waitFor(t, func() bool { r, _ := store.ListBackupRuns(s.db, jobID, 1); return len(r) == 1 && r[0].OK != nil })
	runs, _ := store.ListBackupRuns(s.db, jobID, 1)
	if r := runs[0]; !*r.OK || r.StoredName != "20261104T000000Z.dbk" || r.Size != 10 || !r.RecoveryKey || r.Trigger != "manual" {
		t.Fatalf("%+v", r)
	}

	// 실패: 받는 노드가 거부하면 앱 서버에 그만두라고
	call(t, hs, admin, "POST", "/api/backups/run", jsonBody(map[string]any{"id": jobID}))
	rid = src.readType("backup_make")["rid"].(string)
	src.send(map[string]any{"type": "backup_made", "rid": rid, "ok": true, "size": 10})
	src.send(map[string]any{"type": "backup_data", "rid": rid, "seq": 0, "data": "AAAA"})
	dst.readType("backup_store")
	dst.send(map[string]any{"type": "backup_stored", "rid": rid, "ok": false, "error": "디스크 여유가 부족합니다"})
	if a := src.readType("backup_abort"); a["rid"] != rid {
		t.Fatal(a)
	}
	runs, _ = store.ListBackupRuns(s.db, jobID, 1)
	if r := runs[0]; r.OK == nil || *r.OK || r.Error == "" {
		t.Fatalf("%+v", r)
	}

	// 연결이 끊기면 실패로 끝내고 다른 쪽에 알린다
	call(t, hs, admin, "POST", "/api/backups/run", jsonBody(map[string]any{"id": jobID}))
	rid = src.readType("backup_make")["rid"].(string)
	src.c.CloseNow()
	a := dst.readType("backup_abort")
	if a["rid"] != rid { // 앞선 실패의 알림
		a = dst.readType("backup_abort")
	}
	if a["rid"] != rid {
		t.Fatal(a)
	}
	runs, _ = store.ListBackupRuns(s.db, jobID, 1)
	if r := runs[0]; r.OK == nil || *r.OK {
		t.Fatalf("%+v", r)
	}
	if auditCount(s, "backup_job_created") != 1 || auditCount(s, "backup_run") != 3 {
		t.Fatal("감사 기록")
	}
}

func TestBackupScheduleAndAlert(t *testing.T) {
	s, hs := testServer(t)
	srcID, srcKey := enroll(t, s, "app")
	dstID, dstKey := enroll(t, s, "keep")
	src, dst := dial(t, hs), dial(t, hs)
	src.auth(srcID, srcKey, "")
	dst.auth(dstID, dstKey, "")
	waitFor(t, func() bool { return s.connected(srcID) && s.connected(dstID) })
	now := s.now()
	j := store.BackupJob{NodeID: srcID, TargetID: dstID, Name: "web", Every: 3600, Enabled: true, Spec: store.BackupSpec{Paths: []string{"/etc"}}}
	store.SaveBackupJob(s.db, &j, nil, now-10*3600)
	s.tickBackups(now)
	rid := src.readType("backup_make")["rid"].(string)
	s.tickBackups(now) // 진행 중이면 다시 시작하지 않는다
	src.send(map[string]any{"type": "backup_made", "rid": rid, "ok": false, "error": "docker 없음"})
	waitFor(t, func() bool { r, _ := store.ListBackupRuns(s.db, j.ID, 5); return len(r) == 1 && r[0].OK != nil })

	// 성공한 적 없이 주기 두 배 + 1시간이 지났다 → 알림
	alerts := func() string {
		d := map[int64]cluster.Conditions{srcID: {Rules: map[string]string{}}}
		s.backupAlerts(d)
		return d[srcID].Rules["backup:web"]
	}
	if alerts() == "" {
		t.Fatal("알림 없음")
	}
	r, _ := store.StartBackupRun(s.db, j.ID, dstID, "schedule", now)
	store.FinishBackupRun(s.db, r, true, "x.dbk", "", now)
	if alerts() != "" {
		t.Fatal("성공 뒤에도 알림")
	}
}
