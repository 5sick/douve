package proto

import "github.com/5sick/douve/internal/termauth"

// 원격 화면 (docs/desktop.md): 서명을 먼저 확인해 세션을 준비하고, 확인해 둔 접속만 통로(stream)에 한 번 잇는다.
const (
	// Hub → Agent
	DeskPrepare = "desk_prepare" // sid user geometry auth
	DeskConnect = "desk_connect" // sid stream
	DeskStop    = "desk_stop"    // user
	// Agent → Hub
	DeskReady = "desk_ready" // sid warning
	DeskError = "desk_error" // sid error
)

// Desk는 원격 화면 메시지다.
type Desk struct {
	Type     string             `json:"type"`
	SID      string             `json:"sid,omitempty"`
	User     string             `json:"user,omitempty"`
	Geometry string             `json:"geometry,omitempty"` // "가로x세로"
	Stream   string             `json:"stream,omitempty"`
	Warning  string             `json:"warning,omitempty"`
	Error    string             `json:"error,omitempty"`
	Auth     *termauth.OpenAuth `json:"auth,omitempty"`
}

// douve ssh (docs/douve-ssh.md): 서명 확인 → 이 접속 전용 sshd -i를 통로에 잇는다.
const (
	SSHOpen  = "ssh_open"  // Hub → Agent: sid user key stream auth
	SSHError = "ssh_error" // Agent → Hub: sid error
)

// SSH는 douve ssh 메시지다.
type SSH struct {
	Type   string             `json:"type"`
	SID    string             `json:"sid,omitempty"`
	User   string             `json:"user,omitempty"`
	Key    string             `json:"key,omitempty"` // 이 접속의 임시 공개키
	Stream string             `json:"stream,omitempty"`
	Error  string             `json:"error,omitempty"`
	Auth   *termauth.OpenAuth `json:"auth,omitempty"`
}

func (m *Desk) MsgType() string { return m.Type }
func (m *SSH) MsgType() string  { return m.Type }
