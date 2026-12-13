package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/termauth"
)

func TestBackupRestoreFlow(t *testing.T) {
	s, hs := testServer(t)
	admin := loginAs(t, s, "admin@example.com", store.RoleAdmin)
	u, _ := store.FindUserByEmail(s.db, "admin@example.com")
	key := newSoftKey(t, s, u.ID)
	srcID, srcKey := enroll(t, s, "app")
	dstID, dstKey := enroll(t, s, "keep")
	src, dst := dial(t, hs), dial(t, hs)
	src.auth(srcID, srcKey, "")
	dst.auth(dstID, dstKey, "")
	waitFor(t, func() bool { return s.connected(srcID) && s.connected(dstID) })
	j := store.BackupJob{NodeID: srcID, TargetID: dstID, Name: "salpim", Every: 3600, Enabled: false,
		Spec: store.BackupSpec{Project: "salpim", Services: []store.BackupService{{Service: "app", Label: true}}, Paths: []string{"/etc/app"}}}
	if err := store.SaveBackupJob(s.db, &j, nil, s.now()); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("ab", 32)
	dst.send(map[string]any{"type": "backup_report", "apps": []any{}, "stored": []any{map[string]any{"src_node": srcID, "name": "salpim",
		"count": 2, "copies": []any{
			map[string]any{"file": "20261105T010000Z.dbk", "created": 1793840400, "size": 10, "sha256": sha, "marked": true},
			map[string]any{"file": "20261104T010000Z.dbk", "size": 10, "marked": false}}}}})
	waitFor(t, func() bool {
		_, ok := store.FindBackupCopy(s.db, dstID, srcID, "salpim", "20261105T010000Z.dbk")
		return ok
	})

	options := func(req map[string]any) (int, map[string]any) {
		return call(t, hs, admin, "POST", "/api/backups/restore/options", jsonBody(req))
	}
	start := func(req map[string]any) (int, map[string]any) {
		code, opt := options(req)
		if code != 200 {
			return code, opt
		}
		pk := opt["publicKey"].(map[string]any)
		return call(t, hs, admin, "POST", "/api/backups/restore", jsonBody(map[string]any{"pending": opt["pending"],
			"credential": key.sign(s, pk["challenge"].(string))}))
	}
	good := map[string]any{"job_id": j.ID, "file": "20261105T010000Z.dbk", "services": []string{"app"}, "host": true, "safety": false}
	for _, c := range []struct {
		req  map[string]any
		code int
	}{
		{map[string]any{"job_id": j.ID, "file": "20261104T010000Z.dbk", "host": true}, 409}, // 표시 없는 사본
		{map[string]any{"job_id": j.ID, "file": "../x.dbk", "host": true}, 404},
		{map[string]any{"job_id": j.ID, "file": "20261105T010000Z.dbk"}, 400}, // 고른 것 없음
		{map[string]any{"job_id": j.ID, "file": "20261105T010000Z.dbk", "services": []string{"a/b"}}, 400},
		{map[string]any{"job_id": 999, "file": "20261105T010000Z.dbk", "host": true}, 404},
	} {
		if code, res := options(c.req); code != c.code {
			t.Errorf("%v: %d %v", c.req, code, res)
		}
	}
	// 운영자는 되돌릴 수 없다
	oper := loginAs(t, s, "op@example.com", store.RoleOperator)
	if code, _ := call(t, hs, oper, "POST", "/api/backups/restore/options", jsonBody(good)); code != 403 {
		t.Fatal("운영자", code)
	}

	code, res := start(good)
	if code != 200 {
		t.Fatal(code, res)
	}
	rid := res["rid"].(string)
	m := src.readType("backup_restore")
	sel := m["selection"].(map[string]any)
	if m["rid"] != rid || m["name"] != "salpim" || m["sha256"] != sha || int64(m["created"].(float64)) != 1793840400 ||
		sel["host"] != true || len(sel["services"].([]any)) != 1 {
		t.Fatal(m)
	}
	// Agent가 확인할 문장(서버·백업·사본·되돌릴 것)에 서명했는지
	var oa termauth.OpenAuth
	b, _ := json.Marshal(m["auth"])
	json.Unmarshal(b, &oa)
	cd, _ := b64.DecodeString(oa.ClientData)
	var c struct{ Challenge string }
	json.Unmarshal(cd, &c)
	want := sha256Sum(termauth.ActionStatement(srcID, s.restoreAction("salpim", 1793840400, sha, []string{"app"}, true), oa.TS, oa.Nonce))
	if c.Challenge != b64.EncodeToString(want) {
		t.Fatal("서명 문장이 다름")
	}
	// 진행 중에는 백업·다른 되돌리기를 시작하지 않는다
	if code, _ := call(t, hs, admin, "POST", "/api/backups/run", jsonBody(map[string]any{"id": j.ID})); code != 409 {
		t.Fatal("되돌리는 중 백업", code)
	}
	if code, _ := options(good); code != 409 {
		t.Fatal("되돌리는 중 다시", code)
	}
	// 받는 노드가 앱 서버인 척해도 무시
	dst.send(map[string]any{"type": "backup_restore_ready", "rid": rid, "ok": true})
	src.send(map[string]any{"type": "backup_restore_ready", "rid": rid, "ok": true})
	f := dst.readType("backup_fetch")
	if f["rid"] != rid || f["file"] != "20261105T010000Z.dbk" || int64(f["src_node"].(float64)) != srcID || f["name"] != "salpim" {
		t.Fatal(f)
	}
	src.send(map[string]any{"type": "backup_fetch_data", "rid": rid, "seq": 0, "data": "XXXX"}) // 앱 서버가 보낸 조각은 무시
	dst.send(map[string]any{"type": "backup_fetch_data", "rid": rid, "seq": 0, "data": "AAAA", "last": false})
	if d := src.readType("backup_restore_data"); d["data"] != "AAAA" || d["seq"].(float64) != 0 {
		t.Fatal(d)
	}
	src.send(map[string]any{"type": "backup_restore_ack", "rid": rid, "seq": 0})
	if a := dst.readType("backup_ack"); a["rid"] != rid {
		t.Fatal(a)
	}
	dst.send(map[string]any{"type": "backup_fetch_data", "rid": rid, "seq": 1, "data": "BBBB", "last": true, "size": 6,
		"sha256": sha, "created": 1793840400, "mac": "m"})
	if d := src.readType("backup_restore_data"); d["last"] != true || d["mac"] != "m" || d["sha256"] != sha {
		t.Fatal(d)
	}
	dst.send(map[string]any{"type": "backup_fetch_done", "rid": rid, "ok": true})
	dst.send(map[string]any{"type": "backup_restored", "rid": rid, "ok": true}) // 받는 노드가 보낸 결과는 무시
	time.Sleep(50 * time.Millisecond)
	if _, st := call(t, hs, admin, "GET", "/api/backups/restore/status?rid="+rid, ""); st["status"].(map[string]any)["done"] != false {
		t.Fatal(st)
	}
	src.send(map[string]any{"type": "backup_restored", "rid": rid, "ok": true, "result": map[string]any{"services": []string{"app"}, "files": 3,
		"notes": []string{"메모"}}})
	waitFor(t, func() bool {
		_, st := call(t, hs, admin, "GET", "/api/backups/restore/status?rid="+rid, "")
		return st["status"].(map[string]any)["done"] == true
	})
	_, st := call(t, hs, admin, "GET", "/api/backups/restore/status?rid="+rid, "")
	if v := st["status"].(map[string]any); v["ok"] != true || v["result"].(map[string]any)["files"].(float64) != 3 {
		t.Fatal(st)
	}
	if auditCount(s, "backup_restore_requested") != 1 || auditCount(s, "backup_restore") != 1 {
		t.Fatal("감사 기록")
	}

	// 먼저 지금 상태 백업: 백업이 끝나야 되돌리기 시작
	good["safety"] = true
	code, res = start(good)
	if code != 200 {
		t.Fatal(code, res)
	}
	rid = res["rid"].(string)
	mk := src.readType("backup_make")
	brid := mk["rid"].(string)
	src.send(map[string]any{"type": "backup_made", "rid": brid, "ok": true, "size": 4, "sha256": sha, "created": 1793840500, "mac": "mm"})
	src.send(map[string]any{"type": "backup_data", "rid": brid, "seq": 0, "data": "AAAA", "last": true, "size": 4, "sha256": sha})
	if st := dst.readType("backup_store"); st["mac"] != "mm" || int64(st["created"].(float64)) != 1793840500 ||
		st["pin"] != "20261105T010000Z.dbk" || st["reason"] != "pre-restore" || st["keep_until"] == nil {
		t.Fatal("표시가 받는 노드로 가지 않음", st)
	}
	dst.send(map[string]any{"type": "backup_stored", "rid": brid, "ok": true, "name": "20261105T020000Z.dbk", "size": 4})
	if m := src.readType("backup_restore"); m["rid"] != rid {
		t.Fatal(m)
	}
	runs, _ := store.ListBackupRuns(s.db, j.ID, 1)
	if runs[0].Trigger != "pre-restore" || runs[0].OK == nil || !*runs[0].OK {
		t.Fatalf("%+v", runs[0])
	}
	// 서명 확인 실패는 그대로 실패로
	src.send(map[string]any{"type": "backup_restore_ready", "rid": rid, "ok": false, "error": "서명 확인 실패"})
	waitFor(t, func() bool {
		_, st := call(t, hs, admin, "GET", "/api/backups/restore/status?rid="+rid, "")
		v := st["status"].(map[string]any)
		return v["done"] == true && v["ok"] == false && strings.Contains(v["error"].(string), "서명")
	})

	// 되돌리기 전 백업이 실패하면 되돌리지 않는다
	code, res = start(good)
	if code != 200 {
		t.Fatal(code, res)
	}
	rid = res["rid"].(string)
	brid = src.readType("backup_make")["rid"].(string)
	src.send(map[string]any{"type": "backup_made", "rid": brid, "ok": false, "error": "docker 없음"})
	waitFor(t, func() bool {
		_, st := call(t, hs, admin, "GET", "/api/backups/restore/status?rid="+rid, "")
		v := st["status"].(map[string]any)
		return v["done"] == true && v["ok"] == false && strings.Contains(v["error"].(string), "되돌리기 전 백업")
	})
	if auditCount(s, "backup_restore_failed") != 2 {
		t.Fatal("실패 감사", auditCount(s, "backup_restore_failed"))
	}
}
