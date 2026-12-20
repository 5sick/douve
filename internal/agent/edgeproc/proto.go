// Package edgeproc는 입구(edge)를 Agent 밖의 별도 프로세스(douve-edge 유닛)로 돌리는 부분이다.
//
// 입구 프로세스(같은 실행 파일의 `edge` 모드)는 80/443·인증서·경로표·터널 받는 쪽·기기용 내부 길을 맡고,
// Agent는 Hub에서 받은 경로표와 설정·대체 인증서를 유닉스 소켓(/run/douve-edge/control.sock)으로 넘긴다.
// Agent를 업데이트하거나 다시 시작해도 입구는 그대로라 열려 있던 웹소켓이 끊기지 않는다.
// 입구 프로세스는 root가 아닌 임시 계정으로 돌며 80/443을 여는 권한 하나만 가진다 (service.EdgeUnit).
//
// 파일 나눔:
//   - proto.go, process.go: 입구 프로세스 쪽 (edge.Rev 해시에 들어간다 — 바뀌면 입구를 새로 띄운다)
//   - client.go, role.go, remote.go, systemd.go: Agent 쪽
package edgeproc

import (
	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
)

const (
	DefaultSocket = "/run/douve-edge/control.sock"
	DefaultState  = "/var/lib/douve-edge"

	configFile = "config.json" // 입구 상태 디렉터리 안: Agent가 넘긴 설정·대체 인증서
)

// Status는 입구 프로세스의 상태다 (GET /status).
type Status struct {
	Rev     int    `json:"rev"`
	Version string `json:"version"`
	PID     int    `json:"pid"`
	// Built: 경로표를 받아 입구가 돌고 있음 (Fresh면 아직 아무것도 없음)
	Built bool `json:"built"`
	// Fresh: 상태 디렉터리가 비어 있어 옛 Agent의 파일(인증서·기기 키·경로표)을 넘겨받을 수 있음
	Fresh     bool    `json:"fresh"`
	Active    bool    `json:"active"` // 경로표가 있고 꺼짐이 아님
	Listening bool    `json:"listening"`
	Conns     int     `json:"conns"`
	Upgraded  int     `json:"upgraded"`
	Tunnels   []int64 `json:"tunnels,omitempty"`
	// 기기용 내부 길 (devnet_status 메시지 그대로)
	Devnet    *DevnetStatus       `json:"devnet,omitempty"`
	DevnetGen int64               `json:"devnet_gen"` // 내부 길 설정이 바뀔 때마다 늘어난다 (Hub에 바로 알리게)
	Self      *collect.AgentStats `json:"self,omitempty"`
}

// DevnetStatus는 Hub의 devnet_status 메시지 내용이다.
type DevnetStatus struct {
	PubKey  string              `json:"pubkey"`
	Running bool                `json:"running"`
	Peers   []devnet.PeerStatus `json:"peers"`
}

// ConfigMsg는 PUT /config 내용이다.
type ConfigMsg struct {
	Config   edge.Config    `json:"config"`   // 포트·인증서 발급 설정 (Listen)
	Fallback []edge.CertPEM `json:"fallback"` // 대체 인증서 내용 (Agent가 edge.json의 파일을 읽어서)
}

// SeedMsg는 PUT /seed 내용이다: 예전에 Agent 안에서 돌던 입구의 상태 파일 (처음 한 번, 입구가 비어 있을 때만).
// 이름은 routes.json, devnet.key, acme/<파일>.
type SeedMsg struct {
	Files map[string][]byte `json:"files"`
}

// ConfigReply는 PUT /config 답이다.
type ConfigReply struct {
	// Restart: 포트·인증서 발급 설정이 바뀌어 입구가 곧 끝나고 systemd가 다시 띄운다
	Restart bool `json:"restart"`
}
