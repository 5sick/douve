package proto

import "github.com/5sick/douve/internal/termauth"

// 앱·비밀값 보관함 (docs/apps.md). 작업 결과는 모두 app_done 하나로 돌아온다.
const (
	// Hub → Agent
	AppsScan     = "apps_scan"       // (없음)
	AppImport    = "app_import"      // rid project owner keys auth
	AppDeploy    = "app_deploy"      // rid project owner boxes auth
	AppRestart   = "app_restart"     // rid project owner auth
	AppLogs      = "app_logs"        // rid project owner auth
	SecretReveal = "secret_reveal"   // rid name box epk auth
	SecretCopy   = "secret_copy"     // rid pairs boxes auth
	Uninstall    = "agent_uninstall" // rid auth (답은 app_done, op "agent_uninstall")
	// Agent → Hub
	AppsReport = "apps_report" // vault_pubkey at (apps | error)
	AppDoneMsg = "app_done"    // rid op project owner name vault_pubkey ok (result | error)
)

// App은 Hub가 보내는 앱 작업 요청이다.
type App struct {
	Type    string             `json:"type"`
	RID     string             `json:"rid,omitempty"`
	Project string             `json:"project,omitempty"`
	Owner   string             `json:"owner,omitempty"` // 계정(rootless Podman) 앱의 계정
	Keys    []string           `json:"keys,omitempty"`  // 가져오기: 보관함에 넣을 변수 이름
	Boxes   map[string]string  `json:"boxes,omitempty"` // 배포: 이름 → 암호문, 복사: 옛 이름 → 암호문
	Name    string             `json:"name,omitempty"`
	Box     string             `json:"box,omitempty"`
	EPK     string             `json:"epk,omitempty"` // 값 보기: 브라우저의 임시 공개키
	Pairs   [][2]string        `json:"pairs,omitempty"`
	Auth    *termauth.OpenAuth `json:"auth,omitempty"`
}

// AppReport는 Agent가 찾은 앱 목록이다. Apps는 Agent의 앱 목록 그대로 (Hub는 항목마다 걸러 저장한다).
type AppReport struct {
	Type        string `json:"type"`
	VaultPubkey string `json:"vault_pubkey,omitempty"`
	At          int64  `json:"at,omitempty"`
	Error       string `json:"error,omitempty"`
	Apps        any    `json:"apps,omitempty"`
}

// AppDone은 앱 작업의 답이다. ok는 늘 싣는다.
type AppDone struct {
	Type        string `json:"type"`
	RID         string `json:"rid"`
	Op          string `json:"op,omitempty"`
	Project     string `json:"project,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Name        string `json:"name,omitempty"`
	VaultPubkey string `json:"vault_pubkey,omitempty"` // 앱 보고보다 먼저 도착해도 Hub가 기록할 수 있게
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	Result      any    `json:"result,omitempty"` // 작업마다 다름 (가져오기: secrets·files·copies, 값 보기: box 등)
}

func (m *App) MsgType() string       { return m.Type }
func (m *AppReport) MsgType() string { return m.Type }
func (m *AppDone) MsgType() string   { return m.Type }
