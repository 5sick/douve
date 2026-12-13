// Package service는 Agent의 systemd 유닛을 설치한다.
package service

import (
	"fmt"
	"os"
	"strings"
)

const (
	UnitPath = "/etc/systemd/system/douve-agent.service"
	StateDir = "/var/lib/douve-agent"
)

// guardScript는 업데이트 뒤 새 판이 시작하자마자 죽는 경우의 되돌리기다. 죽는 판의 코드는 자기를 고칠 수 없으므로
// systemd가 시작하기 전에 도는 셸에서 한다. 확정 전(update-pending.json) 시작이 3번을 넘으면 이전 판으로 바꾸고,
// 기록을 update-bad.json으로 옮겨 다음 시작 때 그 판을 다시 받지 않게 한다 (update.Startup).
// 작은따옴표를 쓰지 않는다 (유닛의 sh -c 인자).
func guardScript(binary, stateDir string) string {
	return fmt.Sprintf(`p=%[2]s/update-pending.json; s=$p.starts; b=%[1]s; [ -f "$p" ] || exit 0; `+
		`n=$(($(cat "$s" 2>/dev/null || echo 0)+1)); `+
		`if [ "$n" -gt 3 ] && [ -f "$b.prev" ]; then mv -f "$b.prev" "$b" && mv -f "$p" %[2]s/update-bad.json && rm -f "$s"; else echo "$n" > "$s"; fi`,
		binary, stateDir)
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

// Installed는 설치된 유닛이 지금 버전의 내용과 같은지 확인한다.
func Installed(binary string) bool {
	b, err := os.ReadFile(UnitPath)
	return err == nil && string(b) == Unit(binary)
}

// Install은 유닛 파일을 쓴다 (daemon-reload·enable은 호출자가 한다).
func Install(binary string) error {
	return os.WriteFile(UnitPath, []byte(Unit(binary)), 0o644)
}
