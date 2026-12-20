package install

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/5sick/douve/internal/agent/i18n"
)

// UninstallOptions는 `douve-agent uninstall`의 선택이다.
type UninstallOptions struct {
	Hub      bool // 이 서버의 Hub까지 지운다 (지우기 전에 마지막 백업을 남긴다)
	KeepData bool // 설정·상태(키, DB)는 남긴다 (다시 설치할 때 이어서 쓰기)
	Yes      bool // 묻지 않는다
	// 시험용: 파일 경로 앞에 붙는 루트, 명령 실행
	Root string
	Run  func(name string, args ...string) (string, error)
	Now  func() time.Time
}

type uninstaller struct {
	o   UninstallOptions
	out io.Writer
	in  *bufio.Reader
}

func (u *uninstaller) p(path string) string { return filepath.Join(u.o.Root, path) }

func (u *uninstaller) say(format string, a ...any) { fmt.Fprintf(u.out, i18n.T(format)+"\n", a...) }

func (u *uninstaller) exists(path string) bool {
	_, err := os.Lstat(u.p(path))
	return err == nil
}

func (u *uninstaller) remove(paths ...string) {
	for _, path := range paths {
		if !u.exists(path) {
			continue
		}
		if err := os.RemoveAll(u.p(path)); err != nil {
			u.say("  지우지 못함: %s (%v)", path, err)
		} else {
			u.say("  지움: %s", path)
		}
	}
}

func (u *uninstaller) stopService(name string) {
	unit := "/etc/systemd/system/" + name + ".service"
	if !u.exists(unit) {
		return
	}
	_, _ = u.o.Run("systemctl", "disable", "--now", name)
	u.remove(unit)
	_, _ = u.o.Run("systemctl", "daemon-reload")
	u.say("  서비스 중지·삭제: %s", name)
}

// Uninstall은 이 서버의 Douve Agent(와 선택하면 Hub)를 지운다. root로 실행한다.
func Uninstall(o UninstallOptions, in io.Reader, out io.Writer) error {
	if o.Run == nil {
		o.Run = run
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	u := &uninstaller{o: o, out: out, in: bufio.NewReader(in)}
	if o.Root == "" && os.Geteuid() != 0 {
		return errors.New(i18n.T("root 권한이 필요합니다 (sudo로 실행하세요)"))
	}
	hubHere := u.exists("/usr/local/bin/douve-hub") || u.exists("/etc/systemd/system/douve-hub.service")
	agentHere := u.exists("/usr/local/bin/douve-agent") || u.exists("/etc/systemd/system/douve-agent.service")
	if !hubHere && !agentHere {
		u.say("이 서버에는 Douve가 설치되어 있지 않습니다.")
		return nil
	}
	if hubHere && !o.Hub {
		u.say("이 서버에는 Hub도 있습니다. Agent만 지우고 Hub는 남깁니다 (Hub까지 지우려면 --hub).")
	}

	u.say("지울 것:")
	if agentHere {
		u.say("  Agent: 서비스, /usr/local/bin/douve-agent (입구 역할이면 douve-edge 서비스·실행 파일도)")
		if !o.KeepData {
			u.say("         /etc/douve-agent (등록 정보·키), /var/lib/douve-agent (터미널 신뢰 목록, 보관함 키)")
			u.say("  ⚠ 보관함 키를 지우면 이 서버의 보관함 값을 다시 풀 수 없습니다. 앱 파일의 douve:이름은 그대로라,")
			u.say("    다시 배포하려면 값을 다시 넣어야 합니다. 남기려면 --keep-data.")
		}
	}
	if hubHere && o.Hub {
		u.say("  Hub: 서비스, /usr/local/bin/douve-hub, /usr/local/share/douve")
		if !o.KeepData {
			u.say("       /etc/douve (설정), /var/lib/douve (DB·백업·녹화) — 지우기 전에 마지막 백업을 /root에 남깁니다")
		}
		u.say("  다른 서버의 Agent는 Hub에 접속하지 못하게 됩니다. 그 서버에서도 douve-agent uninstall을 실행하세요.")
	}
	if !o.Yes {
		fmt.Fprint(out, i18n.T("계속할까요? [y/N] "))
		line, _ := u.in.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			u.say("취소했습니다.")
			return nil
		}
	}

	var finalBackup string
	if hubHere && o.Hub {
		if !o.KeepData && u.exists("/usr/local/bin/douve-hub") && u.exists("/var/lib/douve") {
			finalBackup = "/root/douve-hub-final-" + o.Now().UTC().Format("20060102-150405") + ".db"
			_ = os.MkdirAll(filepath.Dir(u.p(finalBackup)), 0o700)
			if _, err := o.Run(u.p("/usr/local/bin/douve-hub"), "backup", "--output", u.p(finalBackup)); err != nil {
				return fmt.Errorf(i18n.T("마지막 백업을 만들지 못해 멈췄습니다 (--keep-data로 데이터를 남기고 지울 수 있습니다): %w"), err)
			}
			u.say("  마지막 백업: %s", finalBackup)
		}
		if u.tailscaleMode() {
			_, _ = o.Run("tailscale", "serve", "--https=443", "off")
		}
		u.stopService("douve-hub")
		u.remove("/usr/local/share/douve")
		u.removeBinaries("douve-hub")
		if !o.KeepData {
			u.remove("/etc/douve", "/var/lib/douve", "/var/lib/private/douve")
		}
	}
	if agentHere {
		u.stopService("douve-edge") // 따로 도는 입구 (입구 역할인 서버)
		u.stopService("douve-agent")
		u.removeBinaries("douve-edge")
		u.removeBinaries("douve-agent")
		u.remove("/run/douve-agent", "/run/douve-edge")
		if !o.KeepData {
			u.remove("/etc/douve-agent", "/var/lib/douve-agent", "/var/lib/private/douve-agent",
				"/var/lib/douve-edge", "/var/lib/private/douve-edge")
		}
	}
	u.say("\n완료.")
	if u.exists("/etc/ssh/sshd_config.d/00-douve.conf") {
		u.say("남긴 것: /etc/ssh/sshd_config.d/00-douve.conf — 보안 점검표 \"고치기\"로 바꾼 SSH 설정 (보안을 위해 남깁니다. 되돌리려면 직접 지우고 sshd를 다시 읽게 하세요).")
	}
	if finalBackup != "" {
		u.say("Hub 마지막 백업: %s (Douve를 다시 설치하면 douve-hub restore로 되살릴 수 있습니다. 비밀값이 들어 있으니 안전한 곳으로 옮기세요).", finalBackup)
	}
	if o.KeepData {
		u.say("설정·상태는 남겼습니다 (다시 설치하면 이어서 씁니다).")
	}
	return nil
}

// removeBinaries는 실행 파일과 자동 업데이트·배포가 남긴 옛 사본(douve-hub.<버전> 등)을 지운다.
func (u *uninstaller) removeBinaries(name string) {
	matches, _ := filepath.Glob(u.p("/usr/local/bin/" + name + "*"))
	for _, m := range matches {
		base := filepath.Base(m)
		if base == name || strings.HasPrefix(base, name+".") {
			u.remove("/usr/local/bin/" + base)
		}
	}
}

func (u *uninstaller) tailscaleMode() bool {
	b, err := os.ReadFile(u.p("/etc/douve/hub.json"))
	if err != nil {
		return false
	}
	var c struct {
		TailscaleAuth bool `json:"tailscale_auth"`
	}
	return json.Unmarshal(b, &c) == nil && c.TailscaleAuth
}
