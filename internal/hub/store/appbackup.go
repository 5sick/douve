package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// 앱·서버 데이터 백업 (Hub DB 자동 백업 backup.go와는 다르다).
//
//	backup_jobs:    관리자가 정한 백업 — 어느 서버의 무엇을(앱 서비스·경로, 서버 경로), 얼마마다, 어느 노드에 맡길지
//	backup_runs:    실행 기록 (ok NULL = 진행 중)
//	backup_reports: Agent 보고 — 고를 수 있는 앱·서비스·볼륨·라벨 권장값, 맡아 둔 사본 요약
//
// 사본 내용은 Hub를 거치지만 암호화돼 있어 Hub는 풀 수 없다 (Agent internal/agent/backup).

const (
	BackupMinEvery = 15 * 60
	BackupMaxEvery = 7 * 24 * 3600
	backupMaxPaths = 20
	backupMaxSvcs  = 20
)

var backupNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidBackupName: 백업·앱·서비스 이름 (Agent backup.ValidName과 같다)
func ValidBackupName(s string) bool { return backupNameRe.MatchString(s) }

// BackupService는 앱의 서비스 하나에서 가져갈 것이다 (Agent backup.Service와 같은 JSON).
type BackupService struct {
	Service string   `json:"service"`
	Label   bool     `json:"label,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// BackupSpec은 무엇을 백업할지다 (Agent backup.Job에서 이름을 뺀 것).
type BackupSpec struct {
	Project  string          `json:"project,omitempty"`
	Owner    string          `json:"owner,omitempty"` // 계정(rootless Podman) 앱의 계정
	Services []BackupService `json:"services,omitempty"`
	Paths    []string        `json:"paths,omitempty"`
}

type BackupJob struct {
	ID        int64      `json:"id"`
	NodeID    int64      `json:"node_id"`
	TargetID  int64      `json:"target_id"`
	Name      string     `json:"name"`
	Spec      BackupSpec `json:"spec"`
	Every     int64      `json:"every"`
	Enabled   bool       `json:"enabled"`
	CreatedAt int64      `json:"created_at"`
	UpdatedAt int64      `json:"updated_at"`
}

func cleanBackupPaths(in []string) ([]string, error) {
	out := []string{}
	for _, raw := range in {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || len(p) > 1024 || strings.ContainsAny(p, "\x00\n\r") {
			return nil, fmt.Errorf("경로 %q: 절대 경로여야 하고 ..를 쓸 수 없습니다", p)
		}
		p = path.Clean(p)
		dup := false
		for _, o := range out {
			dup = dup || o == p
		}
		if !dup {
			out = append(out, p)
		}
	}
	if len(out) > backupMaxPaths {
		return nil, fmt.Errorf("경로는 %d개까지", backupMaxPaths)
	}
	return out, nil
}

// ValidateBackupJob은 저장 전에 고친다 (경로 정리). 문제가 있으면 사용자에게 보일 오류.
// 막힌 서버 경로(/proc 등)·라벨 확인은 Agent가 실행할 때 다시 한다.
func ValidateBackupJob(j *BackupJob) error {
	if !ValidBackupName(j.Name) {
		return errors.New("이름은 영문 소문자·숫자·_ - (63자까지)만 쓸 수 있습니다")
	}
	if j.Every < BackupMinEvery || j.Every > BackupMaxEvery {
		return errors.New("주기는 15분~7일입니다")
	}
	if j.NodeID <= 0 || j.TargetID <= 0 {
		return errors.New("서버와 맡길 노드를 고르세요")
	}
	var err error
	if j.Spec.Paths, err = cleanBackupPaths(j.Spec.Paths); err != nil {
		return err
	}
	for _, p := range j.Spec.Paths {
		for _, d := range []string{"/proc", "/sys", "/dev", "/run", "/var/lib/douve-agent"} {
			if p == d || strings.HasPrefix(p, d+"/") {
				return fmt.Errorf("%s: 이 경로는 백업할 수 없습니다", p)
			}
		}
	}
	if len(j.Spec.Services) > backupMaxSvcs {
		return fmt.Errorf("서비스는 %d개까지", backupMaxSvcs)
	}
	if len(j.Spec.Services) > 0 && !ValidBackupName(j.Spec.Project) {
		return errors.New("잘못된 앱 이름")
	}
	if j.Spec.Owner != "" {
		if !appOwnerRe.MatchString(j.Spec.Owner) {
			return errors.New("잘못된 계정 이름")
		}
		// 계정 폴더에 root로 되돌려 쓰면 그 계정이 심어 둔 링크로 시스템 파일을 덮을 수 있다 (Agent도 거부)
		if len(j.Spec.Paths) > 0 {
			return errors.New("계정 앱 백업에는 서버 경로를 넣을 수 없습니다 (앱 서비스만)")
		}
		if len(j.Spec.Services) == 0 {
			return errors.New("계정 앱의 서비스를 고르세요")
		}
	}
	seen := map[string]bool{}
	svcs := []BackupService{}
	for _, sv := range j.Spec.Services {
		if len(sv.Service) == 0 || len(sv.Service) > 100 || strings.ContainsAny(sv.Service, "/\x00\n ") || seen[sv.Service] {
			return fmt.Errorf("서비스 이름 %q 오류", sv.Service)
		}
		seen[sv.Service] = true
		if sv.Paths, err = cleanBackupPaths(sv.Paths); err != nil {
			return fmt.Errorf("%s: %w", sv.Service, err)
		}
		if !sv.Label && len(sv.Paths) == 0 {
			return fmt.Errorf("%s: 가져갈 경로를 고르세요", sv.Service)
		}
		svcs = append(svcs, sv)
	}
	j.Spec.Services = svcs
	if len(j.Spec.Services) == 0 {
		j.Spec.Project, j.Spec.Owner = "", ""
	}
	if len(j.Spec.Services) == 0 && len(j.Spec.Paths) == 0 {
		return errors.New("백업할 서비스나 경로를 고르세요")
	}
	return nil
}

const backupJobCols = "id, node_id, target_id, name, spec, every, enabled, created_at, updated_at"

func scanBackupJob(sc interface{ Scan(...any) error }) (BackupJob, error) {
	var j BackupJob
	var spec string
	if err := sc.Scan(&j.ID, &j.NodeID, &j.TargetID, &j.Name, &spec, &j.Every, &j.Enabled, &j.CreatedAt, &j.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return j, ErrNotFound
		}
		return j, err
	}
	_ = json.Unmarshal([]byte(spec), &j.Spec)
	return j, nil
}

var ErrBackupNameTaken = errors.New("이 서버에 같은 이름의 백업이 있습니다")

// SaveBackupJob: ID가 0이면 새로 만든다. 검사(ValidateBackupJob)는 부르는 쪽에서.
func SaveBackupJob(q Q, j *BackupJob, userID *int64, now int64) error {
	spec, _ := json.Marshal(j.Spec)
	var err error
	if j.ID == 0 {
		var res sql.Result
		res, err = q.ExecContext(bg, "INSERT INTO backup_jobs (node_id, target_id, name, spec, every, enabled, created_by, created_at, updated_at) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", j.NodeID, j.TargetID, j.Name, string(spec), j.Every, j.Enabled, nullInt(userID), now, now)
		if err == nil {
			j.ID, _ = res.LastInsertId()
			j.CreatedAt = now
		}
	} else {
		var res sql.Result
		res, err = q.ExecContext(bg, "UPDATE backup_jobs SET node_id = ?, target_id = ?, name = ?, spec = ?, every = ?, enabled = ?, updated_at = ? WHERE id = ?",
			j.NodeID, j.TargetID, j.Name, string(spec), j.Every, j.Enabled, now, j.ID)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
	}
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrBackupNameTaken
	}
	j.UpdatedAt = now
	return err
}

func FindBackupJob(q Q, id int64) (BackupJob, error) {
	return scanBackupJob(q.QueryRowContext(bg, "SELECT "+backupJobCols+" FROM backup_jobs WHERE id = ?", id))
}

func ListBackupJobs(q Q) ([]BackupJob, error) {
	rows, err := q.QueryContext(bg, "SELECT "+backupJobCols+" FROM backup_jobs ORDER BY node_id, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupJob{}
	for rows.Next() {
		j, err := scanBackupJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func DeleteBackupJob(q Q, id int64) (bool, error) {
	res, err := q.ExecContext(bg, "DELETE FROM backup_jobs WHERE id = ?", id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ---- 실행 기록 ----

type BackupRun struct {
	ID          int64  `json:"id"`
	JobID       int64  `json:"job_id"`
	Trigger     string `json:"trigger"` // schedule, manual
	TargetID    int64  `json:"target_id"`
	StartedAt   int64  `json:"started_at"`
	FinishedAt  *int64 `json:"finished_at"`
	OK          *bool  `json:"ok"` // nil = 진행 중
	Size        int64  `json:"size"`
	Files       int64  `json:"files"`
	Bytes       int64  `json:"bytes"`
	RecoveryKey bool   `json:"recovery_key"`
	StoredName  string `json:"stored_name"`
	Error       string `json:"error"`
}

const backupRunCols = "id, job_id, trigger, target_id, started_at, finished_at, ok, size, files, bytes, recovery_key, stored_name, error"

func scanBackupRun(sc interface{ Scan(...any) error }) (BackupRun, error) {
	var r BackupRun
	var fin sql.NullInt64
	var ok sql.NullBool
	if err := sc.Scan(&r.ID, &r.JobID, &r.Trigger, &r.TargetID, &r.StartedAt, &fin, &ok, &r.Size, &r.Files, &r.Bytes,
		&r.RecoveryKey, &r.StoredName, &r.Error); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, err
	}
	if fin.Valid {
		r.FinishedAt = &fin.Int64
	}
	if ok.Valid {
		r.OK = &ok.Bool
	}
	return r, nil
}

func StartBackupRun(q Q, jobID, targetID int64, trigger string, now int64) (int64, error) {
	res, err := q.ExecContext(bg, "INSERT INTO backup_runs (job_id, trigger, target_id, started_at) VALUES (?, ?, ?, ?)",
		jobID, trigger, targetID, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// MarkBackupMade: 앱 서버가 사본을 만들었다 (보내는 중)
func MarkBackupMade(q Q, runID, size, files, bytes int64, recoveryKey bool) error {
	_, err := q.ExecContext(bg, "UPDATE backup_runs SET size = ?, files = ?, bytes = ?, recovery_key = ? WHERE id = ? AND ok IS NULL",
		size, files, bytes, recoveryKey, runID)
	return err
}

// FinishBackupRun: 끝난 기록은 바꾸지 않는다. 바꿨으면 true.
func FinishBackupRun(q Q, runID int64, ok bool, storedName, errText string, now int64) (bool, error) {
	res, err := q.ExecContext(bg, "UPDATE backup_runs SET ok = ?, finished_at = ?, stored_name = ?, error = ? WHERE id = ? AND ok IS NULL",
		ok, now, Clip(storedName, 64), Clip(errText, 300), runID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// FailUnfinishedBackupRuns: Hub가 다시 시작하면 진행 중이던 실행은 이어갈 수 없다.
func FailUnfinishedBackupRuns(q Q, now int64) error {
	_, err := q.ExecContext(bg, "UPDATE backup_runs SET ok = 0, finished_at = ?, error = 'Hub가 다시 시작돼 중단됨' WHERE ok IS NULL", now)
	return err
}

func ListBackupRuns(q Q, jobID int64, limit int) ([]BackupRun, error) {
	rows, err := q.QueryContext(bg, "SELECT "+backupRunCols+" FROM backup_runs WHERE job_id = ? ORDER BY started_at DESC, id DESC LIMIT ?", jobID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupRun{}
	for rows.Next() {
		r, err := scanBackupRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// BackupJobState는 작업별 마지막 시도·마지막 성공이다 (일정·알림용).
type BackupJobState struct {
	LastStart   int64
	LastOK      *bool
	LastSuccess int64
}

func BackupJobStates(q Q) (map[int64]BackupJobState, error) {
	out := map[int64]BackupJobState{}
	rows, err := q.QueryContext(bg, "SELECT job_id, MAX(started_at), MAX(CASE WHEN ok = 1 THEN started_at ELSE 0 END) FROM backup_runs GROUP BY job_id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var st BackupJobState
		if err := rows.Scan(&id, &st.LastStart, &st.LastSuccess); err != nil {
			rows.Close()
			return nil, err
		}
		out[id] = st
	}
	rows.Close()
	for id, st := range out {
		var ok sql.NullBool
		if q.QueryRowContext(bg, "SELECT ok FROM backup_runs WHERE job_id = ? ORDER BY started_at DESC, id DESC LIMIT 1", id).Scan(&ok) == nil && ok.Valid {
			st.LastOK = &ok.Bool
			out[id] = st
		}
	}
	return out, rows.Err()
}

// PruneBackupRuns: 작업마다 최근 keep개만 남긴다.
func PruneBackupRuns(q Q, keep int) error {
	_, err := q.ExecContext(bg, "DELETE FROM backup_runs WHERE id IN (SELECT id FROM (SELECT id, ROW_NUMBER() OVER "+
		"(PARTITION BY job_id ORDER BY started_at DESC, id DESC) AS n FROM backup_runs) WHERE n > ?)", keep)
	return err
}

// ---- Agent 보고 ----

type BackupLabel struct {
	Exec  []string `json:"exec,omitempty"`
	Pre   []string `json:"pre,omitempty"`
	Post  []string `json:"post,omitempty"`
	Paths []string `json:"paths,omitempty"`
	Every int64    `json:"every,omitempty"`
	Error string   `json:"error,omitempty"`
}

type BackupMount struct {
	Type        string `json:"type"`
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type BackupAppService struct {
	Service   string        `json:"service"`
	Container string        `json:"container"`
	State     string        `json:"state"`
	Mounts    []BackupMount `json:"mounts"`
	Label     *BackupLabel  `json:"label,omitempty"`
}

type BackupApp struct {
	Project  string             `json:"project"`
	Owner    string             `json:"owner,omitempty"`
	Services []BackupAppService `json:"services"`
}

type BackupStored struct {
	SrcNode int64        `json:"src_node"`
	Name    string       `json:"name"`
	Count   int64        `json:"count"`
	Bytes   int64        `json:"bytes"`
	Latest  int64        `json:"latest"`
	Copies  []BackupCopy `json:"copies"` // 최근 것부터
}

// BackupCopy는 맡은 사본 하나다. Marked(앱 서버가 단 표시가 있음)인 것만 화면에서 되돌릴 수 있다.
type BackupCopy struct {
	File      string `json:"file"`
	Created   int64  `json:"created,omitempty"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	Marked    bool   `json:"marked"`
	Reason    string `json:"reason,omitempty"`     // pre-restore: 되돌리기 전 백업
	KeepUntil int64  `json:"keep_until,omitempty"` // 이때까지 보존 규칙으로 지우지 않음
}

var copyFileRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z\.dbk$`)
var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidCopyFile은 맡은 사본 파일 이름 형식이다 (<UTC 시각>.dbk).
func ValidCopyFile(f string) bool { return copyFileRe.MatchString(f) }

// FindBackupCopy는 받는 노드 보고에서 (서버, 백업 이름, 파일)의 사본을 찾는다.
func FindBackupCopy(q Q, target, src int64, name, file string) (BackupCopy, bool) {
	reports, err := ListBackupReports(q)
	if err != nil {
		return BackupCopy{}, false
	}
	for _, st := range reports[target].Stored {
		if st.SrcNode != src || st.Name != name {
			continue
		}
		for _, c := range st.Copies {
			if c.File == file {
				return c, true
			}
		}
	}
	return BackupCopy{}, false
}

type BackupReport struct {
	NodeID         int64          `json:"node_id"`
	Apps           []BackupApp    `json:"apps"`
	Stored         []BackupStored `json:"stored"`
	HasRecoveryKey bool           `json:"has_recovery_key"`
	At             int64          `json:"at"`
}

func clipList(xs []string, n, l int) []string {
	out := []string{}
	for _, x := range xs {
		if len(out) < n {
			out = append(out, Clip(x, l))
		}
	}
	return out
}

// cleanBackupReport는 Agent 보고를 크기·개수를 줄여 다시 만든다.
func cleanBackupReport(r *BackupReport) {
	apps := []BackupApp{}
	for _, a := range r.Apps {
		if len(apps) >= 50 {
			break
		}
		na := BackupApp{Project: Clip(a.Project, 64), Services: []BackupAppService{}}
		if appOwnerRe.MatchString(a.Owner) {
			na.Owner = a.Owner
		}
		for _, s := range a.Services {
			if len(na.Services) >= 30 {
				break
			}
			ns := BackupAppService{Service: Clip(s.Service, 100), Container: Clip(s.Container, 128), State: Clip(s.State, 20), Mounts: []BackupMount{}}
			for _, m := range s.Mounts {
				if len(ns.Mounts) < 30 {
					ns.Mounts = append(ns.Mounts, BackupMount{Clip(m.Type, 16), Clip(m.Name, 128), Clip(m.Source, 512), Clip(m.Destination, 512)})
				}
			}
			if l := s.Label; l != nil {
				ns.Label = &BackupLabel{clipList(l.Exec, 30, 200), clipList(l.Pre, 30, 200), clipList(l.Post, 30, 200),
					clipList(l.Paths, 20, 512), l.Every, Clip(l.Error, 300)}
			}
			na.Services = append(na.Services, ns)
		}
		apps = append(apps, na)
	}
	r.Apps = apps
	stored := []BackupStored{}
	for _, s := range r.Stored {
		if len(stored) < 500 && ValidBackupName(s.Name) {
			copies := []BackupCopy{}
			for _, c := range s.Copies {
				if len(copies) >= 100 || !ValidCopyFile(c.File) {
					continue
				}
				if !sha256Re.MatchString(c.SHA256) {
					c.SHA256, c.Marked = "", false
				}
				if c.Reason != "pre-restore" {
					c.Reason = ""
				}
				copies = append(copies, c)
			}
			s.Copies = copies
			stored = append(stored, s)
		}
	}
	r.Stored = stored
}

func SaveBackupReport(q Q, nodeID int64, raw []byte, now int64) error {
	var r BackupReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	cleanBackupReport(&r)
	apps, _ := json.Marshal(r.Apps)
	stored, _ := json.Marshal(r.Stored)
	_, err := q.ExecContext(bg, "INSERT INTO backup_reports (node_id, apps, stored, has_recovery_key, at) VALUES (?, ?, ?, ?, ?) "+
		"ON CONFLICT(node_id) DO UPDATE SET apps = excluded.apps, stored = excluded.stored, has_recovery_key = excluded.has_recovery_key, at = excluded.at",
		nodeID, string(apps), string(stored), r.HasRecoveryKey, now)
	return err
}

func ListBackupReports(q Q) (map[int64]BackupReport, error) {
	rows, err := q.QueryContext(bg, "SELECT node_id, apps, stored, has_recovery_key, at FROM backup_reports")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]BackupReport{}
	for rows.Next() {
		var r BackupReport
		var apps, stored string
		if err := rows.Scan(&r.NodeID, &apps, &stored, &r.HasRecoveryKey, &r.At); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(apps), &r.Apps)
		_ = json.Unmarshal([]byte(stored), &r.Stored)
		if r.Apps == nil {
			r.Apps = []BackupApp{}
		}
		if r.Stored == nil {
			r.Stored = []BackupStored{}
		}
		out[r.NodeID] = r
	}
	return out, rows.Err()
}
