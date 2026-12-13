package store

import (
	"strings"
	"testing"
)

func TestValidateBackupJob(t *testing.T) {
	j := BackupJob{NodeID: 2, TargetID: 3, Name: "salpim", Every: 3600, Spec: BackupSpec{Project: "salpim",
		Services: []BackupService{{Service: "app", Label: true}, {Service: "db", Paths: []string{" /var/lib/mysql/ ", "/var/lib/mysql"}}},
		Paths:    []string{"/etc/nginx", ""}}}
	if err := ValidateBackupJob(&j); err != nil {
		t.Fatal(err)
	}
	if strings.Join(j.Spec.Services[1].Paths, "|") != "/var/lib/mysql" || len(j.Spec.Paths) != 1 {
		t.Fatalf("%+v", j.Spec)
	}
	bad := map[string]func(j *BackupJob){
		"이름":    func(j *BackupJob) { j.Name = "../x" },
		"주기 짧음": func(j *BackupJob) { j.Every = 60 },
		"주기 김":  func(j *BackupJob) { j.Every = 8 * 86400 },
		"받는 노드": func(j *BackupJob) { j.TargetID = 0 },
		"상대 경로": func(j *BackupJob) { j.Spec.Paths = []string{"etc"} },
		"..":    func(j *BackupJob) { j.Spec.Paths = []string{"/srv/../etc"} },
		"proc":  func(j *BackupJob) { j.Spec.Paths = []string{"/proc"} },
		"agent": func(j *BackupJob) { j.Spec.Paths = []string{"/var/lib/douve-agent/x"} },
		"경로 없음": func(j *BackupJob) { j.Spec.Services = []BackupService{{Service: "db"}} },
		"서비스 중복": func(j *BackupJob) {
			j.Spec.Services = append(j.Spec.Services, BackupService{Service: "app", Label: true})
		},
		"앱 이름": func(j *BackupJob) { j.Spec.Project = "A B" },
		"빈 백업": func(j *BackupJob) { j.Spec = BackupSpec{} },
	}
	for name, f := range bad {
		c := j
		c.Spec.Services = append([]BackupService{}, j.Spec.Services...)
		f(&c)
		if ValidateBackupJob(&c) == nil {
			t.Errorf("%s: 오류 없음", name)
		}
	}
}

func TestBackupJobsAndRuns(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (2, 'n2', x'01', 0), (3, 'n3', x'02', 0)")
	j := BackupJob{NodeID: 2, TargetID: 3, Name: "web", Every: 3600, Enabled: true, Spec: BackupSpec{Paths: []string{"/etc/nginx"}}}
	if err := SaveBackupJob(db, &j, nil, 10); err != nil || j.ID == 0 {
		t.Fatal(err)
	}
	dup := BackupJob{NodeID: 2, TargetID: 3, Name: "web", Every: 3600, Spec: j.Spec}
	if err := SaveBackupJob(db, &dup, nil, 10); err != ErrBackupNameTaken {
		t.Fatal(err)
	}
	j.Every = 7200
	if err := SaveBackupJob(db, &j, nil, 20); err != nil {
		t.Fatal(err)
	}
	got, err := FindBackupJob(db, j.ID)
	if err != nil || got.Every != 7200 || got.Spec.Paths[0] != "/etc/nginx" || !got.Enabled || got.UpdatedAt != 20 {
		t.Fatalf("%+v %v", got, err)
	}

	r1, _ := StartBackupRun(db, j.ID, 3, "schedule", 100)
	MarkBackupMade(db, r1, 500, 3, 900, true)
	if ok, _ := FinishBackupRun(db, r1, true, "20261104T000000Z.dbk", "", 110); !ok {
		t.Fatal("finish")
	}
	if ok, _ := FinishBackupRun(db, r1, false, "", "늦은 실패", 120); ok {
		t.Fatal("끝난 기록을 바꿈")
	}
	r2, _ := StartBackupRun(db, j.ID, 3, "manual", 200)
	FinishBackupRun(db, r2, false, "", "디스크 부족", 210)
	StartBackupRun(db, j.ID, 3, "schedule", 300)
	st, _ := BackupJobStates(db)
	if s := st[j.ID]; s.LastStart != 300 || s.LastSuccess != 100 || s.LastOK != nil {
		t.Fatalf("%+v", s)
	}
	FailUnfinishedBackupRuns(db, 400)
	runs, _ := ListBackupRuns(db, j.ID, 10)
	if len(runs) != 3 || runs[0].OK == nil || *runs[0].OK || runs[2].Size != 500 || !runs[2].RecoveryKey || runs[2].StoredName == "" {
		t.Fatalf("%+v", runs)
	}
	PruneBackupRuns(db, 2)
	if runs, _ := ListBackupRuns(db, j.ID, 10); len(runs) != 2 || runs[1].ID != r2 {
		t.Fatalf("%+v", runs)
	}
	// 노드를 지우면 작업·기록도
	db.Exec("DELETE FROM nodes WHERE id = 3")
	if list, _ := ListBackupJobs(db); len(list) != 0 {
		t.Fatal(list)
	}
}

func TestBackupReport(t *testing.T) {
	db := mem(t)
	db.Exec("INSERT INTO nodes (id, name, pubkey, created_at) VALUES (2, 'n2', x'01', 0)")
	raw := `{"type":"backup_report","has_recovery_key":true,"apps":[{"project":"salpim","services":[{"service":"app","container":"salpim-app-1",
	"state":"running","mounts":[{"type":"volume","name":"salpim_data","source":"/v","destination":"/data"}],
	"label":{"exec":["/salpim","backup","/data/x.db"],"paths":["/data/x.db"],"every":1800}}]}],
	"stored":[{"src_node":2,"name":"salpim","count":3,"bytes":100,"latest":5},{"src_node":2,"name":"../x"}]}`
	if err := SaveBackupReport(db, 2, []byte(raw), 9); err != nil {
		t.Fatal(err)
	}
	m, _ := ListBackupReports(db)
	r := m[2]
	if !r.HasRecoveryKey || len(r.Apps) != 1 || r.Apps[0].Services[0].Label.Every != 1800 || len(r.Stored) != 1 || r.At != 9 {
		t.Fatalf("%+v", r)
	}
}

// 계정(rootless Podman) 앱 백업: 계정 이름 규칙, 서버 경로 금지, 서비스 필수.
func TestValidateOwnerBackupJob(t *testing.T) {
	base := func(spec BackupSpec) *BackupJob {
		return &BackupJob{NodeID: 1, TargetID: 2, Name: "blog", Every: 3600, Spec: spec}
	}
	svc := []BackupService{{Service: "db", Paths: []string{"/data"}}}
	if err := ValidateBackupJob(base(BackupSpec{Project: "blog", Owner: "alice", Services: svc})); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]BackupSpec{
		"서버 경로":  {Project: "blog", Owner: "alice", Services: svc, Paths: []string{"/home/alice"}},
		"잘못된 계정": {Project: "blog", Owner: "../root", Services: svc},
		"대문자 계정": {Project: "blog", Owner: "Alice", Services: svc},
	} {
		if err := ValidateBackupJob(base(spec)); err == nil {
			t.Errorf("%s: 받음", name)
		}
	}
	j := base(BackupSpec{Owner: "alice", Paths: []string{"/etc"}})
	if err := ValidateBackupJob(j); err == nil {
		t.Error("서비스 없는 계정 작업(서버 경로만)을 받음")
	}
}
