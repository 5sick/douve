// Package service는 Agent의 systemd 유닛을 설치한다.
package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	UnitPath = "/etc/systemd/system/douve-agent.service"
	StateDir = "/var/lib/douve-agent"

	// 따로 도는 입구 (docs/architecture.md "입구 프로세스")
	EdgeUnitName = "douve-edge"
	EdgeUnitPath = "/etc/systemd/system/douve-edge.service"
	// 입구 업데이트 기록 (Agent 상태 디렉터리 안): 확정 전 판, 시작에 거듭 실패해 되돌린 판
	EdgePendingFile = "edge-update-pending.json"
	EdgeBadFile     = "edge-update-bad.json"
)

// EdgeBinary는 Agent 실행 파일 옆의 입구 실행 파일 경로다 (같은 실행 파일의 복사본, edge 모드로 돈다).
func EdgeBinary(agentBinary string) string {
	return filepath.Join(filepath.Dir(agentBinary), "douve-edge")
}

// guardScript는 업데이트 뒤 새 판이 시작하자마자 죽는 경우의 되돌리기다. 죽는 판의 코드는 자기를 고칠 수 없으므로
// systemd가 시작하기 전에 도는 셸에서 한다. 확정 전(update-pending.json) 시작이 3번을 넘으면 이전 판으로 바꾸고,
// 기록을 update-bad.json으로 옮겨 다음 시작 때 그 판을 다시 받지 않게 한다 (update.Startup).
// 작은따옴표를 쓰지 않는다 (유닛의 sh -c 인자).
func guardScript(binary, stateDir string) string {
	return guardScriptFor(binary, stateDir, "update-pending.json", "update-bad.json")
}

func guardScriptFor(binary, stateDir, pending, bad string) string {
	return fmt.Sprintf(`p=%[2]s/%[3]s; s=$p.starts; b=%[1]s; [ -f "$p" ] || exit 0; `+
		`n=$(($(cat "$s" 2>/dev/null || echo 0)+1)); `+
		`if [ "$n" -gt 3 ] && [ -f "$b.prev" ]; then mv -f "$b.prev" "$b" && mv -f "$p" %[2]s/%[4]s && rm -f "$s"; else echo "$n" > "$s"; fi`,
		binary, stateDir, pending, bad)
}

// Unit은 systemd 유닛 내용이다. 상태 수집에 root가 필요하므로(/proc/*/fd, Docker 소켓, wg)
// root로 돌되 쓰기 가능한 경로를 막는다.
func Unit(binary string) string {
	return fmt.Sprintf(`[Unit]
Description=Douve Agent (서버 상태 수집 · Hub 연결)
Documentation=https://github.com/5sick/douve
Wants=network-online.target
After=network-online.target

[Service]
# 업데이트한 판이 시작에 거듭 실패하면 이전 판으로 되돌린다
ExecStartPre=-/bin/sh -c '%s'
ExecStart=%s run
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
# 자동 업데이트(실행 파일 교체)와 상태 저장(라우팅 표·인증서)만 쓰기 허용
ReadWritePaths=/usr/local/bin
StateDirectory=douve-agent
StateDirectoryMode=0700
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
# 입구 역할이면 사용자 연결마다 메모리를 쓴다 (실시간 연결 1500개 상한 ≈ 150MB, edge/upgrade.go).
# 넘으면 스왑으로 밀려 느려진다. 누수는 Hub가 RSS+스왑으로 따로 알린다
MemoryMax=256M

[Install]
WantedBy=multi-user.target
`, strings.ReplaceAll(guardScript(binary, StateDir), "$", "$$"), binary)
}

// EdgeUnit은 따로 도는 입구의 systemd 유닛이다. 인터넷에 닿는 프로세스라 root가 아닌 임시 계정(DynamicUser)으로,
// 80/443을 여는 권한 하나만 가지고 돈다. 파일은 자기 상태 디렉터리(/var/lib/douve-edge)만 쓴다.
// 설정·대체 인증서(certbot 파일)·경로표는 Agent가 제어 소켓(/run/douve-edge/control.sock)으로 넘긴다.
// Agent가 죽거나 업데이트해도 입구는 마지막 경로표로 계속 돈다.
func EdgeUnit(edgeBinary string) string {
	guard := strings.ReplaceAll(guardScriptFor(edgeBinary, StateDir, EdgePendingFile, EdgeBadFile), "$", "$$")
	return fmt.Sprintf(`[Unit]
Description=Douve 입구 (공개 사이트 연결 · 인증서)
Documentation=https://github.com/5sick/douve
Wants=network-online.target
After=network-online.target
# 입구가 멈추면 공개 사이트가 모두 멈추므로 시작 횟수 제한 없이 계속 다시 띄운다
StartLimitIntervalSec=0

[Service]
# 새 입구 판이 시작에 거듭 실패하면 이전 판으로 되돌린다 (root로, 기록은 Agent 상태 디렉터리)
ExecStartPre=+-/bin/sh -c '%s'
ExecStart=%s edge
Restart=always
RestartSec=2
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
StateDirectory=douve-edge
StateDirectoryMode=0700
RuntimeDirectory=douve-edge
RuntimeDirectoryMode=0700
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# 사용자 연결마다 메모리를 쓴다 (실시간 연결 1500개 상한 ≈ 150MB, edge/upgrade.go). 넘으면 스왑으로 밀려 느려진다
MemoryMax=256M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, guard, edgeBinary)
}

// Installed는 설치된 유닛(Agent·입구)이 지금 버전의 내용과 같은지 확인한다.
func Installed(binary string) bool {
	b, err := os.ReadFile(UnitPath)
	e, eerr := os.ReadFile(EdgeUnitPath)
	return err == nil && string(b) == Unit(binary) && eerr == nil && string(e) == EdgeUnit(EdgeBinary(binary))
}

// Install은 유닛 파일(Agent, 입구)을 쓴다 (daemon-reload·enable은 호출자가 한다).
// 입구 유닛은 입구 역할인 서버에서 Agent가 켤 때만 쓰인다.
func Install(binary string) error {
	if err := os.WriteFile(UnitPath, []byte(Unit(binary)), 0o644); err != nil {
		return err
	}
	return os.WriteFile(EdgeUnitPath, []byte(EdgeUnit(EdgeBinary(binary))), 0o644)
}
