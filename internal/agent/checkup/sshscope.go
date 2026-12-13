package checkup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SSH 접속 범위 (ssh_scope): 이 서버의 SSH를 "내부망에서만" 받을지 "어디서나" 받을지.
//
// sshd 설정(ListenAddress)을 바꾸지 않고, Douve 전용 nftables 표(inet douve_ssh)로 SSH 포트를 내부망
// (WireGuard·Tailscale 인터페이스의 네트워크, 자기 자신) 밖에서 오는 연결만 막는다. ListenAddress로 묶으면
// 부팅 때 sshd가 WireGuard보다 먼저 떠서 아예 시작하지 못할 수 있다.
// 규칙 파일은 작은 systemd 유닛이 부팅 때마다 다시 적용한다 (Agent가 멈춰 있어도). sshd는 건드리지 않으므로
// 되돌리면(어디서나) 표만 지운다. SSH가 막혀도 Douve 웹 터미널은 Agent 연결로 들어간다.

const (
	ScopeFile  = "/etc/douve-agent/ssh-scope.nft"
	ScopeUnit  = "douve-ssh-scope.service"
	scopeTable = "douve_ssh"
)

// internalNets는 내부망 네트워크다: wg*·tailscale* 인터페이스 주소의 네트워크 (같은 메시 안의 다른 서버).
func internalNets() []netip.Prefix {
	ifs, _ := net.Interfaces()
	var out []netip.Prefix
	for _, i := range ifs {
		if !strings.HasPrefix(i.Name, "wg") && !strings.HasPrefix(i.Name, "tailscale") {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// sshPorts는 sshd가 받는 포트다 (sshd -T의 port, 여러 개일 수 있다). 모르면 22.
func (c *Checker) sshPorts(ctx context.Context) []string {
	var ports []string
	if bin := c.sshdPath(); bin != "" {
		if out, err := c.sshd(ctx, bin, "-T"); err == nil {
			for _, line := range strings.Split(out, "\n") {
				if f := strings.Fields(line); len(f) == 2 && strings.EqualFold(f[0], "port") {
					ports = append(ports, f[1])
				}
			}
		}
	}
	if len(ports) == 0 {
		ports = []string{"22"}
	}
	sort.Strings(ports)
	return ports
}

// ScopeRules는 nftables 규칙 파일 내용이다. 앞의 "table / delete table"은 이미 있으면 바꾸기 위한 관용구.
func ScopeRules(ports []string, nets []netip.Prefix) string {
	var v4, v6, all []string
	for _, p := range nets {
		all = append(all, p.String())
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	pl := strings.Join(ports, ", ")
	var b strings.Builder
	b.WriteString("# Douve가 관리하는 파일 (보안 점검표 → SSH 접속 범위). 직접 고치면 다음 변경 때 덮어씁니다.\n")
	fmt.Fprintf(&b, "# allow: %s\n# port: %s\n", strings.Join(all, ","), strings.Join(ports, ","))
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n\tchain input {\n", scopeTable, scopeTable, scopeTable)
	b.WriteString("\t\ttype filter hook input priority -10; policy accept;\n\t\tiif \"lo\" accept\n")
	if len(v4) > 0 {
		fmt.Fprintf(&b, "\t\ttcp dport { %s } ip saddr { %s } accept\n", pl, strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "\t\ttcp dport { %s } ip6 saddr { %s } accept\n", pl, strings.Join(v6, ", "))
	}
	fmt.Fprintf(&b, "\t\ttcp dport { %s } drop\n\t}\n}\n", pl)
	return b.String()
}

func scopeUnit(nft string) string {
	return "# Douve가 관리하는 파일 (보안 점검표 → SSH 접속 범위)\n[Unit]\nDescription=Douve: SSH는 내부망에서만\n" +
		"DefaultDependencies=no\nAfter=firewalld.service nftables.service\nBefore=network-pre.target sshd.service ssh.service\n" +
		"Wants=network-pre.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n" +
		"ExecStart=" + nft + " -f " + ScopeFile + "\nExecStop=-" + nft + " delete table inet " + scopeTable + "\n\n" +
		"[Install]\nWantedBy=multi-user.target\n"
}

// scopeFacts는 규칙 파일 머리말의 허용 범위·포트다.
func (c *Checker) scopeFacts() (map[string]string, bool) {
	b, err := c.read(ScopeFile)
	if err != nil {
		return nil, false
	}
	f := map[string]string{"mode": "internal"}
	for _, line := range strings.Split(b, "\n") {
		if v, ok := strings.CutPrefix(line, "# allow: "); ok {
			f["allow"] = v
		}
		if v, ok := strings.CutPrefix(line, "# port: "); ok {
			f["port"] = v
		}
	}
	return f, true
}

// tableActive: 표가 실제로 커널에 있는지. Agent 샌드박스에서는 nft를 읽을 권한이 없을 수 있어
// 샌드박스 밖(systemd-run)에서 다시 본다 (읽기만).
func (c *Checker) tableActive(ctx context.Context) (bool, error) {
	nft, err := c.LookPath("nft")
	if err != nil {
		return false, errors.New("nft 없음")
	}
	out, err := c.Run(ctx, nft, "list", "table", "inet", scopeTable)
	if err != nil && c.Root == "" && !strings.Contains(out, "No such file") {
		out, err = c.Run(ctx, "systemd-run", "--wait", "--pipe", "--quiet", "--collect", "--", nft, "list", "table", "inet", scopeTable)
	}
	if err != nil {
		if strings.Contains(out, "No such file") || strings.Contains(out, "does not exist") {
			return false, nil
		}
		return false, fmt.Errorf("nft: %v %s", err, firstLine(out))
	}
	return strings.Contains(out, "table inet "+scopeTable), nil
}

func (c *Checker) sshScope(ctx context.Context) Result {
	r := Result{ID: "ssh_scope", Fixable: true}
	f, internal := c.scopeFacts()
	if !internal {
		r.Status, r.Facts = Info, map[string]string{"mode": "any", "port": strings.Join(c.sshPorts(ctx), ",")}
		return r
	}
	r.Facts = f
	active, err := c.tableActive(ctx)
	switch {
	case err != nil:
		r.Status, r.ErrorMsg = Unknown, err.Error()
	case active:
		r.Status = OK
	default:
		r.Status = Warn // 정했지만 지금 적용되어 있지 않다 (nftables를 다시 읽어 지워진 경우 등)
	}
	return r
}

// fixScopeInternal: 내부망에서만 받게 한다. 내부망이 없으면 바꾸지 않는다 (SSH가 완전히 잠기지 않게).
func (c *Checker) fixScopeInternal(ctx context.Context) (string, error) {
	nets := c.Nets()
	if len(nets) == 0 {
		return "", errors.New("내부망(WireGuard·Tailscale 인터페이스)이 없어 내부망만으로 바꿀 수 없습니다")
	}
	nft, err := c.LookPath("nft")
	if err != nil {
		return "", errors.New("nft(nftables)가 없습니다")
	}
	ports := c.sshPorts(ctx)
	rules := ScopeRules(ports, nets)
	if err := os.MkdirAll(filepath.Dir(c.path(ScopeFile)), 0o755); err != nil {
		return "", err
	}
	tmp := c.path(ScopeFile) + ".new"
	if err := os.WriteFile(tmp, []byte(rules), 0o644); err != nil {
		return "", err
	}
	if out, err := c.Run(ctx, nft, "-c", "-f", tmp); err != nil { // 적용 전에 문법 검사
		os.Remove(tmp)
		return "", fmt.Errorf("nft 규칙 검사 실패: %v %s", err, firstLine(out))
	}
	if err := os.Rename(tmp, c.path(ScopeFile)); err != nil {
		return "", err
	}
	unitPath := c.path("/etc/systemd/system/" + ScopeUnit)
	_ = os.MkdirAll(filepath.Dir(unitPath), 0o755)
	if err := os.WriteFile(unitPath, []byte(scopeUnit(nft)), 0o644); err != nil {
		return "", err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", ScopeUnit}, {"restart", ScopeUnit}} {
		if out, err := c.Run(ctx, "systemctl", args...); err != nil {
			return "", fmt.Errorf("systemctl %s: %v %s", strings.Join(args, " "), err, firstLine(out))
		}
	}
	all := make([]string, len(nets))
	for i, p := range nets {
		all[i] = p.String()
	}
	return fmt.Sprintf("SSH(%s번)는 이제 내부망(%s)에서만 받습니다", strings.Join(ports, ","), strings.Join(all, ", ")), nil
}

// fixScopeAny: 어디서나 받게 되돌린다 (표·유닛·규칙 파일을 지운다. 막는 것은 클라우드 방화벽에 맡긴다).
func (c *Checker) fixScopeAny(ctx context.Context) (string, error) {
	if _, err := c.Run(ctx, "systemctl", "disable", "--now", ScopeUnit); err != nil && c.exists("/etc/systemd/system/"+ScopeUnit) {
		return "", fmt.Errorf("systemctl disable --now %s 실패", ScopeUnit)
	}
	if nft, err := c.LookPath("nft"); err == nil {
		_, _ = c.Run(ctx, nft, "delete", "table", "inet", scopeTable) // 유닛 없이 남은 표도
	}
	for _, p := range []string{"/etc/systemd/system/" + ScopeUnit, ScopeFile} {
		if err := os.Remove(c.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	_, _ = c.Run(ctx, "systemctl", "daemon-reload")
	return "SSH를 다시 어디서나 받습니다 (인터넷 쪽은 클라우드 방화벽이 막아야 합니다)", nil
}
