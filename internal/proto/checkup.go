package proto

import "github.com/5sick/douve/internal/termauth"

// 보안 점검표 (docs/checkup.md)
const (
	// Hub → Agent
	CheckupRun = "checkup_run" // (없음)
	CheckupFix = "checkup_fix" // rid check auth
	// Agent → Hub
	CheckupResults = "checkup"       // results at
	CheckupFixed   = "checkup_fixed" // rid check ok (message | error)
)

// Checkup은 점검 요청과 결과다. Results는 internal/agent/checkup.Result 목록 그대로 (Hub는 항목마다 걸러 저장한다).
type Checkup struct {
	Type    string             `json:"type"`
	RID     string             `json:"rid,omitempty"`
	Check   string             `json:"check,omitempty"`
	Results any                `json:"results,omitempty"`
	At      int64              `json:"at,omitempty"`
	Auth    *termauth.OpenAuth `json:"auth,omitempty"`
}

// CheckupFixReply는 고치기의 답이다. ok는 늘 싣는다.
type CheckupFixReply struct {
	Type    string `json:"type"`
	RID     string `json:"rid"`
	Check   string `json:"check,omitempty"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (m *Checkup) MsgType() string         { return m.Type }
func (m *CheckupFixReply) MsgType() string { return m.Type }
