package proto

import "github.com/5sick/douve/internal/termauth"

// 터미널 신뢰 목록·보안 감시 (docs/terminal.md, docs/security.md)
const (
	TermTrust   = "term_trust"   // Hub → Agent: records
	TrustStatus = "trust_status" // Agent → Hub: version error
	Security    = "security"     // Agent → Hub: events
)

// TrustRecords는 관리자가 서명한 신뢰 목록이다 (Agent가 서명을 확인하고 적용한다).
type TrustRecords struct {
	Type    string            `json:"type"`
	Records []termauth.Record `json:"records"`
}

// TrustState는 Agent가 적용한 신뢰 목록 판이다.
type TrustState struct {
	Type    string `json:"type"`
	Version int64  `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// SecurityEvents는 보안 사건 묶음이다. Events는 internal/agent/security.Event 목록 그대로.
type SecurityEvents struct {
	Type   string `json:"type"`
	Events any    `json:"events"`
}

func (m *TrustRecords) MsgType() string   { return m.Type }
func (m *TrustState) MsgType() string     { return m.Type }
func (m *SecurityEvents) MsgType() string { return m.Type }
