package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/hub/i18n"
	"github.com/5sick/douve/internal/hub/server"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/version"
)

// 설치·운영 명령: init, install-service, configure, node-set, service-add, backup, restore (C++ Hub와 같은 옵션·출력).

// InferCookieDomain: douve.example.com → example.com, example.com → example.com (라벨이 3개 이상이면 첫 라벨을 뗀다)
func inferCookieDomain(publicURL string) string {
	host := publicURL
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	if first := strings.IndexByte(host, '.'); first >= 0 && strings.IndexByte(host[first+1:], '.') >= 0 {
		return host[first+1:]
	}
	return host
}

func runInit(args []string) int {
	use := "사용법: douve-hub init --public-url URL --email 이메일 [옵션]\n" +
		"  --public-url URL            Hub 공개 주소 (예: https://douve.example.com)\n" +
		"  --email 이메일              로그인 허용 이메일 (여러 번 지정 가능)\n" +
		"  --google-client-id ID       Google OAuth 클라이언트 ID\n" +
		"  --google-client-secret 값   Google OAuth 클라이언트 보안 비밀\n" +
		"  --cookie-domain 도메인      로그인을 공유할 도메인 (기본: 공개 주소의 상위 도메인)\n" +
		"  --listen 주소:포트          수신 주소 (기본 127.0.0.1:8700)\n" +
		"  --trusted-proxy IP          X-Forwarded-For를 신뢰할 프록시 (여러 번 지정 가능)\n" +
		"  --tailscale-auth            Tailscale 내부 전용: tailscale serve의 사용자 헤더로 로그인\n" +
		"  --language ko|en            알림 언어 (기본: LANG 환경 변수)\n" +
		"  --output 파일               설정 파일 경로 (기본 /etc/douve/hub.json)\n" +
		"  --force                     기존 파일 덮어쓰기\n"
	cfg := map[string]any{}
	google := map[string]any{}
	output, force := "/etc/douve/hub.json", false
	emails, proxies := []string{}, []string{"127.0.0.1", "::1"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--force":
			force = true
			continue
		case "--help", "-h":
			fmt.Print(T(use))
			return 0
		case "--tailscale-auth":
			cfg["tailscale_auth"] = true
			continue
		}
		if i+1 >= len(args) {
			fmt.Fprint(os.Stderr, a+T(" 에 값이 필요합니다\n")+T(use))
			return 2
		}
		i++
		v := args[i]
		switch a {
		case "--public-url":
			cfg["public_url"] = v
		case "--email":
			emails = append(emails, v)
		case "--google-client-id":
			google["client_id"] = v
		case "--google-client-secret":
			google["client_secret"] = v
		case "--cookie-domain":
			cfg["cookie_domain"] = v
		case "--language":
			if v != "ko" && v != "en" {
				fmt.Fprintln(os.Stderr, "--language: ko | en")
				return 2
			}
			cfg["language"] = v
		case "--listen":
			host, port, ok := parseListen(v)
			if !ok {
				fmt.Fprint(os.Stderr, T("--listen 은 주소:포트 형식입니다\n"))
				return 2
			}
			cfg["listen_address"], cfg["listen_port"] = host, port
		case "--trusted-proxy":
			proxies = append(proxies, v)
		case "--output":
			output = v
		default:
			fmt.Fprint(os.Stderr, T("알 수 없는 옵션: ")+a+"\n"+T(use))
			return 2
		}
	}
	if cfg["public_url"] == nil || len(emails) == 0 {
		fmt.Fprint(os.Stderr, T(use))
		return 2
	}
	if len(google) > 0 {
		cfg["google"] = google
	}
	if cfg["language"] == nil {
		cfg["language"] = i18n.CLILang()
	}
	if cfg["cookie_domain"] == nil {
		cfg["cookie_domain"] = inferCookieDomain(cfg["public_url"].(string))
	}
	cfg["allowed_emails"], cfg["trusted_proxies"], cfg["database_path"] = emails, proxies, "/var/lib/douve/hub.db"
	b, _ := json.MarshalIndent(cfg, "", "  ")
	data := append(b, '\n')
	// 저장 전에 실제 로더로 검증
	parsed, err := config.Parse(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("설정 오류: ")+err.Error())
		return 2
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(output, flags, 0o600)
	if err != nil {
		hint := ""
		if errors.Is(err, os.ErrExist) {
			hint = T(" (덮어쓰려면 --force)")
		}
		fmt.Fprintln(os.Stderr, output+T(" 을(를) 만들 수 없습니다: ")+err.Error()+hint)
		return 1
	}
	_ = f.Chmod(0o600)
	_, err = f.Write(data)
	f.Close()
	if err != nil {
		fmt.Fprint(os.Stderr, T("쓰기 실패\n"))
		return 1
	}
	googleState := T("미설정 (패스키 등록 전 첫 로그인에 필요)")
	if parsed.GoogleClientID != "" && parsed.GoogleClientSecret != "" {
		googleState = T("사용")
	}
	fmt.Print(T("설정 파일을 만들었습니다: ") + output + T(" (권한 600)\n") +
		T("  공개 주소:") + " " + parsed.PublicURL + "\n" +
		T("  쿠키 도메인:") + " " + parsed.CookieDomain + T(" (이 도메인의 모든 서브도메인에서 로그인 공유)\n") +
		T("  패스키 RP ID:") + " " + parsed.EffectiveRPID() + "\n" +
		T("  수신 주소:") + " " + parsed.ListenAddress + ":" + strconv.Itoa(parsed.ListenPort) + "\n" +
		T("  Google 로그인:") + " " + googleState + "\n" +
		T("  Google 리디렉션 URI: ") + parsed.PublicURL + "/auth/google/callback\n")
	return 0
}

// hubUnit은 systemd 유닛이다. 설정은 root 전용 파일을 systemd 자격증명으로만 읽고, 나머지는 막아 둔다.
const hubUnit = `[Unit]
Description=Douve Hub (서버 관리 · 로그인 관문)
Documentation=https://github.com/5sick/douve
Wants=network-online.target
After=network-online.target

[Service]
# 설정은 root 전용 파일을 systemd 자격증명으로만 읽는다
LoadCredential=hub.json:/etc/douve/hub.json
ExecStart=@BIN@ --config ${CREDENTIALS_DIRECTORY}/hub.json
Restart=on-failure
RestartSec=3
DynamicUser=yes
StateDirectory=douve
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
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
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources

[Install]
WantedBy=multi-user.target
`

func runInstallService(args []string) int {
	path, bin := "/etc/systemd/system/douve-hub.service", "/usr/local/bin/douve-hub"
	o := pairArgs(args)
	for k, v := range o {
		switch k {
		case "--output":
			path = v
		case "--bin": // 패키지는 /usr/bin/douve-hub
			bin = v
		default:
			o = nil
		}
	}
	if o == nil || len(args)%2 != 0 || !strings.HasPrefix(bin, "/") {
		fmt.Fprint(os.Stderr, T("사용: douve-hub install-service [--output 파일] [--bin 실행 파일 경로]\n"))
		return 2
	}
	if err := os.WriteFile(path, []byte(strings.Replace(hubUnit, "@BIN@", bin, 1)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, T("쓸 수 없습니다: ")+path+T(" (root 권한 필요)"))
		return 1
	}
	fmt.Println(T("설치됨: ") + path)
	return 0
}

// pairArgs는 "--key value" 쌍만 받는 C++ 명령(configure·node-set)의 읽기 방식이다.
func pairArgs(args []string) map[string]string {
	o := map[string]string{}
	for i := 0; i+1 < len(args); i += 2 {
		o[args[i]] = args[i+1]
	}
	return o
}

func runConfigure(args []string) int {
	o := pairArgs(args)
	for k := range o {
		if k != "--config" && k != "--features" && k != "--expose" {
			fmt.Fprintln(os.Stderr, T("알 수 없는 옵션: ")+k)
			return 2
		}
	}
	features, expose := o["--features"], o["--expose"]
	if features == "" && expose == "" {
		fmt.Fprint(os.Stderr, T("사용: douve-hub configure [--features JSON] [--expose on|off] [--config 파일]\n"))
		return 2
	}
	if expose != "" && expose != "on" && expose != "off" {
		fmt.Fprint(os.Stderr, T("--expose는 on 또는 off\n"))
		return 2
	}
	var fv map[string]any
	if features != "" {
		if err := json.Unmarshal([]byte(features), &fv); err != nil || fv == nil {
			msg := "객체가 아닙니다"
			if err != nil {
				msg = err.Error()
			}
			fmt.Fprintln(os.Stderr, T("--features JSON 오류: ")+msg)
			return 2
		}
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	now := time.Now().Unix()
	var err error
	if features != "" {
		var st server.Settings
		err = st.SaveFeatures(db, server.ParseFeatures([]byte(features)), now)
	}
	if err == nil && expose != "" {
		err = store.PutSetting(db, "agent.expose", expose, now)
	}
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("실패: ")+err.Error())
		return 1
	}
	fmt.Print(T("설정 저장됨 (실행 중인 Hub는 재시작하면 반영)\n"))
	return 0
}

func findNodeByName(db *store.DB, name string) (store.Node, bool) {
	nodes, _ := store.ListNodes(db)
	for _, n := range nodes {
		if n.Name == name {
			return n, true
		}
	}
	return store.Node{}, false
}

func runNodeSet(args []string) int {
	o := pairArgs(args)
	name, edge, pf := o["--name"], o["--edge"], o["--port-forward"]
	onOff := func(v string) bool { return v == "" || v == "on" || v == "off" }
	if name == "" || edge == "" && pf == "" || !onOff(edge) || !onOff(pf) {
		fmt.Fprint(os.Stderr, T("사용: douve-hub node-set --name 노드 [--edge on|off] [--port-forward on|off] [--config 파일]\n"))
		return 2
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	n, found := findNodeByName(db, name)
	if !found {
		db.Close()
		fmt.Fprintln(os.Stderr, T("노드를 찾을 수 없습니다: ")+name)
		return 1
	}
	now := time.Now().Unix()
	pick := func(on bool, a, b string) string {
		if on {
			return a
		}
		return b
	}
	var err error
	if edge != "" {
		if _, err = store.SetNodeEdge(db, n.ID, edge == "on"); err == nil {
			err = db.Audit(nil, pick(edge == "on", "edge_enabled", "edge_disabled"), "cli", name, now)
		}
	}
	if err == nil && pf != "" {
		if _, err = store.SetNodePortForward(db, n.ID, pf == "on"); err == nil {
			err = db.Audit(nil, pick(pf == "on", "port_forward_on", "port_forward_off"), "cli", name, now)
		}
	}
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("실패: ")+err.Error())
		return 1
	}
	if edge != "" {
		fmt.Println(name + T(": 입구 ") + pick(edge == "on", T("지정"), T("해제")))
	}
	if pf != "" {
		fmt.Println(name + T(": 공유기 포트 자동 열기 ") + pick(pf == "on", T("켬"), T("끔")))
	}
	return 0
}

func runServiceAdd(args []string) int {
	use := "사용: douve-hub service-add --name 이름 --host 도메인 (--upstream 주소:포트 | --redirect URL)\n" +
		"         [--node 노드이름] [--auth douve|public] [--public-path /경로/ ...] [--config 파일]\n"
	path, nodeName := "/etc/douve/hub.json", ""
	s := store.NewService()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--help" || a == "-h" {
			fmt.Print(T(use))
			return 0
		}
		if i+1 >= len(args) {
			fmt.Fprint(os.Stderr, a+T(" 값이 필요합니다\n")+T(use))
			return 2
		}
		i++
		v := args[i]
		switch a {
		case "--config":
			path = v
		case "--name":
			s.Name = v
		case "--host":
			s.Host = v
		case "--upstream":
			s.Upstream = v
		case "--redirect": // 다른 주소로 보내기 (예: 주소를 옮긴 뒤 예전 주소)
			s.Kind, s.RedirectTo, s.Auth = "redirect", v, "public"
		case "--node":
			nodeName = v
		case "--auth":
			s.Auth = v
		case "--public-path":
			s.PublicPaths = append(s.PublicPaths, v)
		default:
			fmt.Fprint(os.Stderr, T("알 수 없는 옵션: ")+a+"\n"+T(use))
			return 2
		}
	}
	cfg, db, rc := openDB(path)
	if rc != 0 {
		return rc
	}
	defer matchOwner(cfg.DatabasePath)
	defer db.Close()
	if nodeName != "" {
		n, found := findNodeByName(db, nodeName)
		if !found {
			fmt.Fprintln(os.Stderr, T("노드를 찾을 수 없습니다: ")+nodeName)
			return 1
		}
		s.NodeID = &n.ID
	}
	host := cfg.PublicURL
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	if why := store.ValidateService(&s, host); why != "" {
		fmt.Fprintln(os.Stderr, T(why))
		return 1
	}
	now := time.Now().Unix()
	c, err := db.CreateService(s, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, T(err.Error()))
		return 1
	}
	target := c.Upstream
	if c.Kind == "redirect" {
		target = c.RedirectTo
	}
	_ = db.Audit(nil, "service_created", "cli", s.Name+" "+s.Host+" → "+target+" ("+s.Auth+")", now)
	fmt.Println(T("등록: ") + c.Name + " " + c.Host + " → " + target + " (" + c.Auth + ")")
	return 0
}

func runBackup(args []string) int {
	use := "사용: douve-hub backup [--output 파일] [--config /etc/douve/hub.json]\n" +
		"  DB 전체와 설정(hub.json)을 파일 하나로 백업합니다 (Hub 실행 중에도 가능).\n" +
		"  비밀(Agent 키·세션·알림 토큰)이 들어 있으니 서버 밖 안전한 곳에 보관하세요.\n"
	o, _, ok := parseArgs(args, nil, use)
	if !ok {
		return 0
	}
	out := o["--output"]
	if out == "" {
		out = "douve-backup-" + time.Now().Format("20060102-150405") + ".db"
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	err := db.WriteBackup(configPath(o), out, version.Version, time.Now().Unix())
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T(err.Error()))
		return 1
	}
	fmt.Println(out)
	fmt.Fprintln(os.Stderr, T("(복원: 새 서버에서 douve-hub restore ")+out+")")
	return 0
}

// hubRunning: systemd 아래에서 실행 중이면 복원하지 않는다
func hubRunning() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "douve-hub").Run() == nil
}

func runRestore(args []string) int {
	use := "사용: douve-hub restore <백업 파일> [--config /etc/douve/hub.json] [--keep-config] [--force]\n" +
		"  Hub를 멈춘 뒤 실행하세요 (systemctl stop douve-hub). 기존 DB·설정은 *.before-restore-<시각>으로 남깁니다.\n" +
		"  --keep-config  지금 설정 파일을 그대로 두고 DB만 복원\n"
	o, pos, ok := parseArgs(args, map[string]bool{"--keep-config": true, "--force": true}, use)
	if !ok {
		return 0
	}
	if len(pos) != 1 {
		fmt.Fprint(os.Stderr, T(use))
		return 2
	}
	path := configPath(o)
	if o["--force"] == "" && hubRunning() {
		fmt.Fprint(os.Stderr, T("douve-hub가 실행 중입니다. 먼저 멈추세요: systemctl stop douve-hub\n"))
		return 1
	}
	info, err := store.ReadBackupInfo(pos[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, T(err.Error()))
		return 1
	}
	t := time.Now().Unix()
	// 설정: 백업에 든 것을 쓴다 (기존 것은 남겨 둠)
	wroteConfig := false
	if o["--keep-config"] == "" && info.Config != "" {
		if _, err := config.Parse([]byte(info.Config)); err != nil {
			fmt.Fprintln(os.Stderr, T("백업 안의 설정이 올바르지 않습니다: ")+err.Error())
			return 1
		}
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if old, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(path+".before-restore-"+strconv.FormatInt(t, 10), old, 0o600)
		}
		um := syscall.Umask(0o077)
		err := os.WriteFile(path, []byte(info.Config), 0o600)
		syscall.Umask(um)
		if err != nil {
			fmt.Fprintln(os.Stderr, T("설정 파일을 쓸 수 없습니다: ")+path)
			return 1
		}
		wroteConfig = true
	}
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := store.RestoreDatabase(pos[0], cfg.DatabasePath, t); err != nil {
		fmt.Fprintln(os.Stderr, T(err.Error()))
		return 1
	}
	extra := ""
	if wroteConfig {
		extra = " + " + path
	}
	fmt.Println(T("복원했습니다: ") + cfg.DatabasePath + extra)
	fmt.Fprint(os.Stderr, T("(백업 시각 ")+strconv.FormatInt(info.CreatedAt, 10)+T(", 버전 ")+info.Version+
		T(") 이제 systemctl start douve-hub\n")+
		T("다른 서버로 옮겼다면 DNS(또는 Tailscale)가 새 서버를 가리키게 하세요. Agent들은 같은 주소로 다시 접속합니다.\n"))
	return 0
}
