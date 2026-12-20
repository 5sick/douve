package proto

// 앱에 닿는 길·연결 진단·공유기 포트·내부 길 (docs/architecture.md, docs/reach.md)
const (
	// Hub → Agent
	Tunnel     = "tunnel"      // url allow checks (url이 비면 터널을 닫는다)
	Portmap    = "portmap"     // mappings (빈 목록이면 연 포트를 닫는다)
	ReachRun   = "reach_run"   // (없음)
	ReachProbe = "reach_probe" // rid host ports (다른 서버의 공인 주소로 접속해 보기)
	// Agent → Hub
	PortmapStatus    = "portmap_status"     // status
	Reach            = "reach"              // outbound_ip stun router at (입구면 tunnels)
	ReachProbeResult = "reach_probe_result" // rid (results | error)
	ServiceHealth    = "service_health"     // results
	DevnetStatus     = "devnet_status"      // pubkey running peers
)

// HealthCheck는 서비스 상태 확인 하나다 (internal/agent/health.Check와 같은 모양).
type HealthCheck struct {
	Upstream string `json:"upstream"`
	TLS      int    `json:"tls"` // 0 http, 1 https, 2 https(검증 안 함)
	Path     string `json:"path"`
}

// TunnelConfig는 이 서버의 터널 설정이다: 입구가 이 서버의 앱에 닿는 길과, 서비스 상태 확인 목록.
type TunnelConfig struct {
	Type   string        `json:"type"`
	URL    string        `json:"url,omitempty"`
	Allow  []string      `json:"allow,omitempty"` // 터널로 닿아도 되는 업스트림
	Checks []HealthCheck `json:"checks,omitempty"`
}

// PortMapping은 공유기에 열어 둘 포트 하나다 (internal/agent/portmap.Mapping과 같은 모양).
type PortMapping struct {
	Proto string `json:"proto"` // tcp | udp
	Port  int    `json:"port"`
}

// PortmapConfig는 공유기에 열어 둘 포트 목록이다. 빈 목록도 뜻이 있어(모두 닫기) 늘 싣는다.
type PortmapConfig struct {
	Type     string        `json:"type"`
	Mappings []PortMapping `json:"mappings"`
}

// Status는 Agent 쪽 상태를 그대로 싣는 보고다 (portmap_status: status, service_health: results).
type Status struct {
	Type    string `json:"type"`
	Status  any    `json:"status,omitempty"`  // internal/agent/portmap.Status
	Results any    `json:"results,omitempty"` // internal/agent/health.Result 목록
}

// ReachReport는 연결 진단 결과다.
type ReachReport struct {
	Type       string `json:"type"`
	OutboundIP string `json:"outbound_ip,omitempty"`
	STUN       any    `json:"stun,omitempty"`   // internal/agent/reach.STUNResult
	Router     any    `json:"router,omitempty"` // kind external_ip error
	At         int64  `json:"at,omitempty"`
	Tunnels    any    `json:"tunnels,omitempty"` // 입구만: 터널로 붙어 있는 서버 번호 목록 (빈 목록도 뜻이 있다)
}

// Probe는 외부 접속 검증의 "밖" 쪽 요청과 답이다.
type Probe struct {
	Type    string `json:"type"`
	RID     string `json:"rid,omitempty"`
	Host    string `json:"host,omitempty"`
	Ports   []int  `json:"ports,omitempty"`
	Results any    `json:"results,omitempty"` // internal/agent/reach.PortResult 목록
	Error   string `json:"error,omitempty"`
}

// Devnet은 내부 길 입구의 상태다.
type Devnet struct {
	Type    string `json:"type"`
	Pubkey  string `json:"pubkey,omitempty"`
	Running bool   `json:"running,omitempty"`
	Peers   any    `json:"peers,omitempty"`
}

func (m *TunnelConfig) MsgType() string  { return m.Type }
func (m *PortmapConfig) MsgType() string { return m.Type }
func (m *Status) MsgType() string        { return m.Type }
func (m *ReachReport) MsgType() string   { return m.Type }
func (m *Probe) MsgType() string         { return m.Type }
func (m *Devnet) MsgType() string        { return m.Type }
