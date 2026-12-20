package proto

import (
	"encoding/json"

	"github.com/5sick/douve/internal/termauth"
)

// 앱 백업·되돌리기 (docs/backup.md). Hub는 조각 내용을 보지 않고 앱 서버 ⇄ 맡는 노드 사이에 넘긴다.
//
//	만들기:   Hub → 앱 서버 backup_make → backup_made, backup_data(조각) … → Hub가 backup_store로 맡는 노드에
//	          → 맡는 노드 backup_ack(조각마다) → Hub가 앱 서버에 backup_ack → 맡는 노드 backup_stored
//	되돌리기: Hub → 앱 서버 backup_restore(서명) → backup_restore_ready → Hub → 맡는 노드 backup_fetch
//	          → backup_fetch_data(조각) … → Hub가 backup_restore_data로 앱 서버에 → backup_restore_ack
//	          → Hub가 맡는 노드에 backup_ack → 맡는 노드 backup_fetch_done, 앱 서버 backup_restored
const (
	// Hub → Agent
	BackupScan        = "backup_scan"         // (없음)
	BackupMake        = "backup_make"         // rid job
	BackupStore       = "backup_store"        // rid src_node name seq data last (마지막: size sha256 created mac, 되돌리기 전 백업이면 reason pin keep_until)
	BackupFetch       = "backup_fetch"        // rid src_node name file
	BackupRestore     = "backup_restore"      // rid name created sha256 selection auth
	BackupRestoreData = "backup_restore_data" // rid seq data last (마지막: size sha256 created mac)
	BackupAbort       = "backup_abort"        // rid
	BackupAck         = "backup_ack"          // rid seq (양쪽 방향: 받는 쪽 → Hub → 보내는 쪽)
	// Agent → Hub
	BackupReport       = "backup_report"        // apps has_recovery_key stored
	BackupData         = "backup_data"          // rid seq data last (마지막: size sha256)
	BackupFetchData    = "backup_fetch_data"    // rid seq data last (마지막: size sha256 created mac)
	BackupRestoreAck   = "backup_restore_ack"   // rid seq
	BackupMade         = "backup_made"          // rid ok (error | size sha256 files bytes recovery_key created mac)
	BackupSent         = "backup_sent"          // rid ok(false) error — 보내기 실패만. 옛 Hub는 ok가 없으면 성공으로 본다
	BackupStored       = "backup_stored"        // rid ok (error | name size pruned)
	BackupFetchDone    = "backup_fetch_done"    // rid ok error
	BackupRestoreReady = "backup_restore_ready" // rid ok error
	BackupRestored     = "backup_restored"      // rid ok (error | result)
)

// RestoreSel은 되돌릴 범위다 (internal/agent/backup.RestoreSel과 같은 모양).
type RestoreSel struct {
	Services []string `json:"services,omitempty"`
	Host     bool     `json:"host,omitempty"` // 서버 경로 전부
}

// Backup은 ok가 없는 백업 메시지(요청·조각·확인)다.
type Backup struct {
	Type      string             `json:"type"`
	RID       string             `json:"rid,omitempty"`
	Job       json.RawMessage    `json:"job,omitempty"` // internal/agent/backup.Job
	SrcNode   int64              `json:"src_node,omitempty"`
	Name      string             `json:"name,omitempty"`
	File      string             `json:"file,omitempty"`
	Seq       int64              `json:"seq,omitempty"`
	Data      string             `json:"data,omitempty"` // 표준 base64
	Last      bool               `json:"last,omitempty"`
	Size      int64              `json:"size,omitempty"`
	SHA256    string             `json:"sha256,omitempty"`
	Created   int64              `json:"created,omitempty"`
	MAC       string             `json:"mac,omitempty"` // 이 서버만 만들 수 있는 사본 표시
	Reason    string             `json:"reason,omitempty"`
	Pin       string             `json:"pin,omitempty"`
	KeepUntil int64              `json:"keep_until,omitempty"`
	Selection *RestoreSel        `json:"selection,omitempty"`
	Auth      *termauth.OpenAuth `json:"auth,omitempty"`
}

// BackupResult는 ok를 늘 싣는 백업 답이다.
type BackupResult struct {
	Type        string `json:"type"`
	RID         string `json:"rid"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	Name        string `json:"name,omitempty"` // 맡은 사본 파일 이름
	Size        int64  `json:"size,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Files       int64  `json:"files,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
	RecoveryKey bool   `json:"recovery_key,omitempty"`
	Created     int64  `json:"created,omitempty"`
	MAC         string `json:"mac,omitempty"`
	Pruned      int64  `json:"pruned,omitempty"`
	Result      any    `json:"result,omitempty"` // 되돌린 결과 (services files bytes notes)
}

// BackupReportMsg는 이 서버의 앱과 맡아 둔 사본 목록이다 (Hub store.BackupReport가 읽는다).
type BackupReportMsg struct {
	Type           string `json:"type"`
	Apps           any    `json:"apps"`
	HasRecoveryKey bool   `json:"has_recovery_key"`
	Stored         any    `json:"stored"`
}

func (m *Backup) MsgType() string          { return m.Type }
func (m *BackupResult) MsgType() string    { return m.Type }
func (m *BackupReportMsg) MsgType() string { return m.Type }
