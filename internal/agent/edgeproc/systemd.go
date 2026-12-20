package edgeproc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/5sick/douve/internal/agent/edge"
	"github.com/5sick/douve/internal/agent/sockexec"
)

// Mode는 입구를 어디서 돌릴지다: "agent"(Agent 안), "edge"(따로 도는 douve-edge 유닛), "external"(시험: 다른 누군가가 띄운 입구).
func Mode(cfg *edge.Config) string {
	if os.Getenv("DOUVE_TEST_EDGE_SOCKET") != "" {
		return "external"
	}
	switch cfg.Process {
	case "agent":
		return "agent"
	case "edge":
		return "edge"
	}
	// auto: systemd가 root로 띄운 Agent면 따로 (INVOCATION_ID는 systemd가 서비스에 넣는다)
	if os.Geteuid() == 0 && os.Getenv("INVOCATION_ID") != "" {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			return "edge"
		}
	}
	return "agent"
}

// SystemdUnit은 진짜 systemd로 douve-edge 유닛을 다룬다.
type SystemdUnit struct {
	Exe  string // Agent 실행 파일 (install-service)
	Name string // douve-edge
}

func (s *SystemdUnit) systemctl(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Install은 유닛 파일을 쓴다. Agent 샌드박스(ProtectSystem=strict)에서는 /etc를 쓸 수 없어 systemd-run으로 밖에서.
func (s *SystemdUnit) Install(ctx context.Context) error {
	args := []string{"--wait", "--pipe", "--quiet", "--collect", "--", s.Exe, "install-service"}
	if out, err := sockexec.Output(ctx, nil, "systemd-run", args...); err != nil {
		return fmt.Errorf("install-service: %v %s", err, strings.TrimSpace(out))
	}
	return s.systemctl(ctx, "daemon-reload")
}

func (s *SystemdUnit) Enable(ctx context.Context) error {
	return s.systemctl(ctx, "enable", "--now", s.Name)
}
func (s *SystemdUnit) Disable(ctx context.Context) error {
	return s.systemctl(ctx, "disable", "--now", s.Name)
}
func (s *SystemdUnit) Restart(ctx context.Context) error { return s.systemctl(ctx, "restart", s.Name) }
func (s *SystemdUnit) Active(ctx context.Context) bool {
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", s.Name).Run() == nil
}
