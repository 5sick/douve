package edgeproc

import (
	"crypto/tls"
	"log/slog"

	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
)

// Role은 Agent가 입구 역할을 다루는 방법이다: Agent 안(Inline) 또는 따로 도는 douve-edge(Remote).
type Role interface {
	// Start는 저장된 경로표로 입구를 시작한다 (Hub 접속 전에도).
	Start()
	// Apply는 Hub가 보낸 경로표를 적용한다.
	Apply(t *edge.Table) error
	// Conns는 Agent 자기 상태에 넣는 입구 연결 수다 (입구가 따로 돌면 0: 연결은 입구 프로세스의 것).
	Conns() int
	// Tunnels는 입구 역할이면 터널이 붙은 노드, 아니면 nil.
	Tunnels() []int64
	// Serving은 입구 역할이 아니거나, 입구 역할이고 포트를 잡고 있으면 true (업데이트한 판의 확인용).
	Serving() bool
	// Devnet은 Hub에 보낼 devnet_status 내용이다 (nil = 보낼 것 없음).
	Devnet() *DevnetStatus
	// OnDevnet은 내부 길 설정이 바뀌면 부를 함수를 정한다 (Start 전에).
	OnDevnet(func())
	// Stats는 입구 상태·자원이다 (입구 역할이 아니면 nil).
	Stats() *collect.EdgeStats
	// Close는 Agent가 끝날 때 부른다 (Agent 안이면 입구도 멈추고, 따로 돌면 입구는 그대로 둔다).
	Close()
}

// Inline은 예전처럼 Agent 프로세스 안에서 도는 입구다 (edge.json "process": "agent", systemd 밖, 따로 띄우지 못했을 때).
type Inline struct {
	mgr   *edge.Manager
	gw    *devnet.Gateway
	onDev func()
	err   string // 따로 띄우지 못해 Agent 안에서 도는 이유
}

// NewInline은 Agent 안 입구를 만든다. 내부 길은 상태 디렉터리를 못 쓰면 없이 간다.
func NewInline(cfg *edge.Config, stateDir string, log *slog.Logger) *Inline {
	in := &Inline{mgr: edge.NewManager(cfg, stateDir, log.With("part", "edge"))}
	gw, err := devnet.New(stateDir, in.mgr.Handler(), in.mgr.GetCertificate, log.With("part", "devnet"))
	if err != nil {
		log.Warn("내부 길을 쓸 수 없음 (상태 디렉터리)", "err", err)
	} else {
		in.mgr.OnDevnet(gw.Apply)
		gw.OnChange = func() {
			if in.onDev != nil {
				in.onDev()
			}
		}
		in.gw = gw
	}
	return in
}

// SetReason은 따로 띄우지 못해 Agent 안에서 도는 이유다 (Hub 알림).
func (in *Inline) SetReason(r string) { in.err = r }

func (in *Inline) Start()                    { in.mgr.Start() }
func (in *Inline) Apply(t *edge.Table) error { return in.mgr.Apply(t) }
func (in *Inline) Conns() int                { return in.mgr.Conns() }
func (in *Inline) Serving() bool             { return in.mgr.Serving() }
func (in *Inline) OnDevnet(f func())         { in.onDev = f }
func (in *Inline) GetCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return in.mgr.GetCertificate(h)
}

func (in *Inline) active() bool {
	t := in.mgr.Handler().Table()
	return t != nil && !t.Disabled
}

func (in *Inline) Tunnels() []int64 {
	if !in.active() {
		return nil
	}
	return in.mgr.Handler().Tunnels().ConnectedNodes()
}

func (in *Inline) Devnet() *DevnetStatus {
	if in.gw == nil {
		return nil
	}
	return &DevnetStatus{PubKey: in.gw.PublicKey(), Running: in.gw.Running(), Peers: in.gw.Status()}
}

func (in *Inline) Stats() *collect.EdgeStats {
	if !in.active() && in.err == "" {
		return nil
	}
	return &collect.EdgeStats{Mode: "agent", Rev: edge.Rev, Conns: in.mgr.Conns(), Upgraded: in.mgr.Upgraded(), Error: in.err}
}

func (in *Inline) Close() {
	in.mgr.Close()
	if in.gw != nil {
		in.gw.Close()
	}
}
