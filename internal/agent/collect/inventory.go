package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Inventory는 Hub에 60초마다 보내는 구성 정보다.
type Inventory struct {
	Type        string   `json:"type"`
	System      System   `json:"system"`
	FailedUnits []string `json:"failed_units"`
	// FailedUnits 중 타이머로 실행되는 유닛 (한 번 실패는 다음 실행에서 풀리는 경우가 많다)
	TimerUnits []string `json:"timer_units"`
	// TimerRuns는 타이머 유닛의 마지막 실행 시각(부팅 뒤 µs). 실패한 채로 이 값이 바뀌면 다시 실행해서 또 실패한 것
	// — Hub가 연속 실패 횟수를 센다.
	TimerRuns  map[string]uint64 `json:"timer_runs,omitempty"`
	Containers []Container       `json:"containers"`
	WireGuard  []WGPeer          `json:"wireguard"`
	Ports      []Port            `json:"ports"`
	// 웹 터미널로 열 수 있는 계정
	TerminalUsers []string `json:"terminal_users"`
	Desktop       any      `json:"desktop,omitempty"` // 원격 화면: 설치 여부·떠 있는 세션 (기능이 켜져 있을 때만)
}

type System struct {
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
	CPUs     int    `json:"cpus"`
	Hostname string `json:"hostname"`
	Docker   bool   `json:"docker"`
	Podman   bool   `json:"podman,omitempty"`
	// podman은 설치돼 있지만 API 소켓(podman.socket)이 꺼져 있어 컨테이너를 볼 수 없음
	PodmanNoSocket bool `json:"podman_no_socket,omitempty"`
	// rootless Podman: 컨테이너를 읽은 계정, 컨테이너 저장소는 있지만 소켓이 꺼진 계정
	PodmanUsers         []string `json:"podman_users,omitempty"`
	PodmanUsersNoSocket []string `json:"podman_users_no_socket,omitempty"`
	// 클라우드 (oci, aws, gcp, azure, hetzner, digitalocean, vultr, linode, scaleway), 아니면 빈 값
	Cloud string `json:"cloud,omitempty"`
	// 물리·WireGuard 인터페이스 주소 (Hub가 메시 주소·업스트림을 정할 때 사용)
	Addresses []Address `json:"addresses"`
}

type Address struct {
	Interface string `json:"interface"`
	CIDR      string `json:"cidr"`
}

type Container struct {
	Name     string `json:"name"`
	Engine   string `json:"engine,omitempty"` // docker | podman
	Owner    string `json:"owner,omitempty"`  // rootless Podman: 컨테이너를 가진 계정 (root면 빈 값)
	Image    string `json:"image"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Health   string `json:"health,omitempty"`
	ExitCode int    `json:"exit_code"`
	Ports    []int  `json:"ports,omitempty"` // 호스트에 공개된 포트
	// 공개된 포트별 바인드 주소·컨테이너 안 포트 (앱 공개 제안용)
	Bindings []Binding `json:"bindings,omitempty"`
	// docker compose 프로젝트 이름 (compose로 띄운 경우)
	Project string `json:"project,omitempty"`
	// Quadlet(.container)으로 띄운 Podman 컨테이너의 systemd 유닛 (Hub가 앱과 묶는 데 쓴다)
	Unit string `json:"unit,omitempty"`
	// 값이 아니라 `douve:<이름>` 글자가 그대로 들어간 환경변수 이름 — Douve 없이 docker compose up을 한 경우
	// (값은 보내지 않는다)
	Unfilled []string `json:"unfilled,omitempty"`
	ID       string   `json:"-"`
	// 라벨 (Hub에는 보내지 않는다 — 앱 찾기용)
	Labels map[string]string `json:"-"`
	// 볼륨·바인드 (백업 대상 고르기용, 인벤토리에는 보내지 않는다)
	Mounts []Mount `json:"-"`
}

type Mount struct {
	Type        string `json:"type"` // volume, bind, tmpfs …
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type Binding struct {
	IP          string `json:"ip"` // 0.0.0.0, ::, 127.0.0.1 …
	Port        int    `json:"port"`
	PrivatePort int    `json:"private_port"`
}

type WGPeer struct {
	Interface     string `json:"interface"`
	PublicKey     string `json:"public_key"`
	Endpoint      string `json:"endpoint"`
	AllowedIPs    string `json:"allowed_ips"`
	LastHandshake int64  `json:"last_handshake"` // 유닉스 초, 0 = 없음
	RX            uint64 `json:"rx"`
	TX            uint64 `json:"tx"`
}

// Port는 LISTEN 중인 TCP 소켓이다 (서비스 자동 탐지용).
type Port struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
}

// InventoryCollector는 명령 실행 경로를 바꿀 수 있게 해 테스트한다.
type InventoryCollector struct {
	Proc          string
	Engines       []Engine
	TerminalUsers func() []string
	Desktop       func() any
}

func NewInventoryCollector() *InventoryCollector {
	return &InventoryCollector{Proc: "/proc"} // Engines는 매번 다시 찾는다 (계정이 로그인·linger하면 생긴다)
}

// Engine은 컨테이너 엔진 하나다. 둘 다 Docker 호환 API(유닉스 소켓)로 목록을 읽고, 작업은 같은 이름의 명령으로 한다.
type Engine struct {
	Name   string // docker | podman (명령 이름이기도 하다)
	Socket string
	Owner  string // rootless Podman의 계정 (root면 빈 값)
}

// Engines는 이 서버에서 찾아볼 엔진이다. Podman은 root(시스템) 소켓만 본다 — 계정별(rootless) 컨테이너는 보지 않는다.
// 시험: DOUVE_TEST_DOCKER_SOCKET·DOUVE_TEST_PODMAN_SOCKET (podman 쪽은 "none"이면 찾지 않음).
func Engines() []Engine {
	docker, podman := "/var/run/docker.sock", "/run/podman/podman.sock"
	if s := os.Getenv("DOUVE_TEST_DOCKER_SOCKET"); s != "" {
		docker = s
		podman = "" // 가짜 docker로 시험할 때 이 서버의 진짜 podman은 보지 않는다
	}
	if s := os.Getenv("DOUVE_TEST_PODMAN_SOCKET"); s != "" {
		podman = s
	}
	out := []Engine{{Name: "docker", Socket: docker}}
	if podman != "" && podman != "none" {
		out = append(out, Engine{Name: "podman", Socket: podman})
	}
	if os.Getenv("DOUVE_TEST_DOCKER_SOCKET") != "" && os.Getenv("DOUVE_TEST_RUN_USER") == "" {
		return out // 가짜 docker로 시험할 때는 이 서버의 진짜 rootless podman을 보지 않는다
	}
	for _, u := range rootlessUsers() {
		if u.socket {
			out = append(out, Engine{Name: "podman", Socket: u.path, Owner: u.name})
		}
	}
	return out
}

type rootlessUser struct {
	name, path string
	socket     bool // API 소켓이 있다 (없으면 저장소만 있음 — 켜는 법 안내)
}

// runUserDir는 계정별 런타임 폴더(/run/user)다. 시험: DOUVE_TEST_RUN_USER.
func runUserDir() string {
	if d := os.Getenv("DOUVE_TEST_RUN_USER"); d != "" {
		return d
	}
	return "/run/user"
}

// rootlessUsers는 rootless Podman을 쓰는 계정이다: 런타임 폴더가 있고(로그인 중이거나 linger)
// podman 소켓이 있거나 컨테이너 저장소가 있는 계정. root(0)는 뺀다.
func rootlessUsers() []rootlessUser {
	ents, err := os.ReadDir(runUserDir())
	if err != nil {
		return nil
	}
	var out []rootlessUser
	for _, e := range ents {
		uid, err := strconv.Atoi(e.Name())
		if err != nil || uid <= 0 {
			continue
		}
		sock := filepath.Join(runUserDir(), e.Name(), "podman", "podman.sock")
		st, serr := os.Stat(sock)
		has := serr == nil && st.Mode()&os.ModeSocket != 0
		name, home := lookupUID(uid)
		if name == "" {
			continue
		}
		if !has {
			if home == "" {
				continue
			}
			if _, err := os.Stat(filepath.Join(home, ".local/share/containers/storage")); err != nil {
				continue
			}
		}
		out = append(out, rootlessUser{name: name, path: sock, socket: has})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// lookupUID는 /etc/passwd에서 계정 이름과 홈을 찾는다 (CGO 없이).
func lookupUID(uid int) (name, home string) {
	f, err := os.Open(passwdFile())
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	want := strconv.Itoa(uid)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 6 && p[2] == want {
			return p[0], p[5]
		}
	}
	return "", ""
}

func passwdFile() string {
	if p := os.Getenv("DOUVE_TEST_PASSWD"); p != "" {
		return p
	}
	return "/etc/passwd"
}

// AllContainers는 엔진들의 컨테이너를 합친다 (각 컨테이너에 엔진 이름). found는 읽을 수 있었던 엔진.
// 하나도 읽지 못하면 오류.
func AllContainers(ctx context.Context, engines []Engine) (cs []Container, found map[string]bool, err error) {
	found = map[string]bool{}
	for _, e := range engines {
		list, lerr := DockerContainers(ctx, e.Socket)
		if lerr != nil {
			err = lerr
			continue
		}
		if e.Owner != "" {
			found["podman:"+e.Owner] = true
		} else {
			found[e.Name] = true
		}
		for i := range list {
			list[i].Engine, list[i].Owner = e.Name, e.Owner
		}
		cs = append(cs, list...)
	}
	if len(found) > 0 {
		err = nil
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	return cs, found, err
}

func (c *InventoryCollector) Collect(ctx context.Context) Inventory {
	inv := Inventory{Type: "inventory", FailedUnits: []string{}, TimerUnits: []string{}, Containers: []Container{},
		WireGuard: []WGPeer{}, Ports: []Port{}}
	inv.System = readSystem(c.Proc)
	inv.FailedUnits = failedUnits(ctx)
	inv.TimerUnits, inv.TimerRuns = timerTriggered(ctx, inv.FailedUnits)
	engines := c.Engines
	if engines == nil {
		engines = Engines()
	}
	cs, found, err := AllContainers(ctx, engines)
	if err == nil {
		inv.Containers = cs
		inv.System.Docker, inv.System.Podman = found["docker"], found["podman"]
	}
	// 소켓 파일이 남아 있어도 응답하지 않으면(유닛을 껐음) 꺼진 것으로 안내한다
	for _, e := range engines {
		if e.Owner == "" {
			continue
		}
		if found["podman:"+e.Owner] {
			inv.System.PodmanUsers = append(inv.System.PodmanUsers, e.Owner)
		} else {
			inv.System.PodmanUsersNoSocket = append(inv.System.PodmanUsersNoSocket, e.Owner)
		}
	}
	for _, u := range rootlessUsers() {
		if !u.socket {
			inv.System.PodmanUsersNoSocket = append(inv.System.PodmanUsersNoSocket, u.name)
		}
	}
	inv.System.PodmanUsersNoSocket = slices.Compact(slices.Sorted(slices.Values(inv.System.PodmanUsersNoSocket)))
	if !inv.System.Podman && podmanInstalled() {
		inv.System.PodmanNoSocket = true
	}
	inv.WireGuard = wgPeers(ctx)
	inv.Ports = listeningPorts(c.Proc)
	inv.TerminalUsers = []string{}
	if c.TerminalUsers != nil {
		if u := c.TerminalUsers(); u != nil {
			inv.TerminalUsers = u
		}
	}
	if c.Desktop != nil {
		inv.Desktop = c.Desktop()
	}
	return inv
}

// DMIDir는 시험에서 바꾼다.
var DMIDir = "/sys/class/dmi/id"

// DetectCloud는 DMI 정보로 클라우드 업체를 알아낸다 (방화벽 안내용).
func DetectCloud(dir string) string {
	read := func(f string) string {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		return strings.ToLower(strings.TrimSpace(string(b)))
	}
	vendor, product, bios, tag := read("sys_vendor"), read("product_name"), read("bios_vendor"), read("chassis_asset_tag")
	all := vendor + " " + product + " " + bios + " " + tag
	switch {
	case strings.Contains(tag, "oraclecloud"):
		return "oci"
	case strings.Contains(all, "amazon ec2"):
		return "aws"
	case strings.Contains(product, "google compute engine") || vendor == "google":
		return "gcp"
	case vendor == "microsoft corporation" && strings.Contains(tag, "7783-7084-3265-9085-8269-3286-77"):
		return "azure" // Azure VM의 고정 자산 태그
	case strings.Contains(vendor, "hetzner"):
		return "hetzner"
	case strings.Contains(vendor, "digitalocean"):
		return "digitalocean"
	case strings.Contains(vendor, "vultr"):
		return "vultr"
	case strings.Contains(vendor, "linode") || strings.Contains(vendor, "akamai"):
		return "linode"
	case strings.Contains(vendor, "scaleway"):
		return "scaleway"
	}
	return ""
}

func readSystem(proc string) System {
	s := System{Arch: runtime.GOARCH, CPUs: runtime.NumCPU(), Cloud: DetectCloud(DMIDir)}
	s.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile(filepath.Join(proc, "sys/kernel/osrelease")); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	s.OS = osPrettyName()
	s.Addresses = interfaceAddresses()
	return s
}

func interfaceAddresses() []Address {
	out := []Address{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || virtualIface(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				out = append(out, Address{Interface: i.Name, CIDR: ipn.String()})
			}
		}
	}
	return out
}

func osPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func failedUnits(ctx context.Context) []string {
	out := []string{}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "systemctl", "list-units", "--state=failed", "--plain",
		"--no-legend", "--no-pager").Output()
	if err != nil {
		return out
	}
	return parseFailedUnits(string(b))
}

func parseFailedUnits(s string) []string {
	out := []string{}
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := strings.TrimPrefix(fields[0], "●")
		if name == "" && len(fields) > 1 {
			name = fields[1]
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// timerTriggered는 units 중 .timer가 실행하는 유닛과 그 마지막 실행 시각을 돌려준다.
func timerTriggered(ctx context.Context, units []string) ([]string, map[string]uint64) {
	if len(units) == 0 {
		return []string{}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := append([]string{"show", "-p", "Id", "-p", "TriggeredBy", "-p", "ExecMainStartTimestampMonotonic", "--"}, units...)
	b, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	if err != nil {
		return []string{}, nil
	}
	return parseTimerTriggered(string(b))
}

// parseTimerTriggered는 `systemctl show -p Id -p TriggeredBy -p ExecMainStartTimestampMonotonic` 출력
// (빈 줄로 나뉜 블록)을 읽는다.
func parseTimerTriggered(s string) ([]string, map[string]uint64) {
	out := []string{}
	runs := map[string]uint64{}
	for _, block := range strings.Split(s, "\n\n") {
		var id string
		var start uint64
		timer := false
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "Id":
				id = v
			case "TriggeredBy":
				for _, t := range strings.Fields(v) {
					if strings.HasSuffix(t, ".timer") {
						timer = true
					}
				}
			case "ExecMainStartTimestampMonotonic":
				start, _ = strconv.ParseUint(v, 10, 64)
			}
		}
		if id != "" && timer {
			out = append(out, id)
			if start > 0 {
				runs[id] = start
			}
		}
	}
	if len(runs) == 0 {
		runs = nil
	}
	return out, runs
}

var exitRe = regexp.MustCompile(`^Exited \((-?\d+)\)`)

// DockerContainers는 docker API(유닉스 소켓)로 컨테이너 목록을 읽는다.
func DockerContainers(ctx context.Context, socket string) ([]Container, error) {
	if _, err := os.Stat(socket); err != nil {
		return nil, err
	}
	// 요청마다 연결을 새로 열고 끝나면 닫는다. 예전에는 부를 때마다 Transport를 새로 만들고 keep-alive를 켜 둬서,
	// 연결이 닫히지 않고 1분마다 하나씩 쌓였다 (11-29 node2·node3: 2만 개, 스왑 0.8~1.9GB, CPU 증가).
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker API HTTP %d", resp.StatusCode)
	}
	var raw []struct {
		ID     string `json:"Id"`
		Names  []string
		Image  string
		State  string
		Status string
		Labels map[string]string
		Mounts []struct{ Type, Name, Source, Destination string }
		Ports  []struct {
			IP          string
			PrivatePort int
			PublicPort  int
			Type        string
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]Container, 0, len(raw))
	for _, r := range raw {
		normalizeComposeLabels(r.Labels)
		c := Container{ID: r.ID, Image: r.Image, State: r.State, Status: r.Status, Labels: r.Labels,
			Project: r.Labels["com.docker.compose.project"]}
		if c.Project == "" {
			c.Unit = r.Labels["PODMAN_SYSTEMD_UNIT"]
		}
		for _, m := range r.Mounts {
			c.Mounts = append(c.Mounts, Mount{m.Type, m.Name, m.Source, m.Destination})
		}
		if len(r.Names) > 0 {
			c.Name = strings.TrimPrefix(r.Names[0], "/")
		}
		switch {
		case strings.Contains(r.Status, "(unhealthy)"):
			c.Health = "unhealthy"
		case strings.Contains(r.Status, "(healthy)"):
			c.Health = "healthy"
		case strings.Contains(r.Status, "(health: starting)"):
			c.Health = "starting"
		}
		if m := exitRe.FindStringSubmatch(r.Status); m != nil {
			c.ExitCode, _ = strconv.Atoi(m[1])
		}
		seen := map[int]bool{}
		seenB := map[string]bool{}
		for _, p := range r.Ports {
			if p.PublicPort <= 0 || (p.Type != "" && p.Type != "tcp") {
				continue
			}
			if !seen[p.PublicPort] {
				seen[p.PublicPort] = true
				c.Ports = append(c.Ports, p.PublicPort)
			}
			k := p.IP + "|" + strconv.Itoa(p.PublicPort)
			if !seenB[k] {
				seenB[k] = true
				c.Bindings = append(c.Bindings, Binding{IP: p.IP, Port: p.PublicPort, PrivatePort: p.PrivatePort})
			}
		}
		sort.Ints(c.Ports)
		sort.Slice(c.Bindings, func(i, j int) bool {
			if c.Bindings[i].Port != c.Bindings[j].Port {
				return c.Bindings[i].Port < c.Bindings[j].Port
			}
			return c.Bindings[i].IP < c.Bindings[j].IP
		})
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// 실행 중인 compose 컨테이너: 보관함 값이 채워지지 않은 환경변수
	for i := range out {
		if out[i].Project == "" || out[i].ID == "" || (out[i].State != "running" && out[i].State != "restarting") {
			continue
		}
		if env, err := containerEnv(ctx, client, out[i].ID); err == nil {
			out[i].Unfilled = UnfilledRefs(env)
		}
	}
	return out, nil
}

// normalizeComposeLabels: podman-compose 예전 판은 compose 라벨을 io.podman.compose.*로만 단다.
// 앱 찾기·백업은 com.docker.compose.* 이름으로 읽으므로 빠진 것만 채운다 (docker compose·podman compose(docker-compose)는 그대로).
func normalizeComposeLabels(l map[string]string) {
	if l == nil {
		return
	}
	for _, k := range []string{"project", "service", "project.working_dir", "project.config_files"} {
		if l["com.docker.compose."+k] == "" && l["io.podman.compose."+k] != "" {
			l["com.docker.compose."+k] = l["io.podman.compose."+k]
		}
	}
}

// podmanInstalled: podman 명령이 있는가 (소켓이 꺼져 있을 때 안내용)
func podmanInstalled() bool {
	if os.Getenv("DOUVE_TEST_DOCKER_SOCKET") != "" {
		return false
	}
	for _, p := range []string{"/usr/bin/podman", "/usr/local/bin/podman"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

func containerEnv(ctx context.Context, client *http.Client, id string) ([]string, error) {
	if !containerIDRe.MatchString(id) {
		return nil, fmt.Errorf("잘못된 컨테이너 id")
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+id+"/json", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker API HTTP %d", resp.StatusCode)
	}
	var v struct {
		Config struct {
			Env []string
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&v); err != nil {
		return nil, err
	}
	return v.Config.Env, nil
}

var refValueRe = regexp.MustCompile(`^douve:[a-z0-9][a-z0-9._-]{0,63}$|\{\{douve:[a-z0-9][a-z0-9._-]{0,63}\}\}`)

// UnfilledRefs는 값이 `douve:<이름>` 그대로이거나 `{{douve:<이름>}}`가 남은 환경변수 이름을 돌려준다
// (값은 버린다).
func UnfilledRefs(env []string) []string {
	var out []string
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && refValueRe.MatchString(v) && len(out) < 20 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func wgPeers(ctx context.Context) []WGPeer {
	out := []WGPeer{}
	if _, err := exec.LookPath("wg"); err != nil {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "wg", "show", "all", "dump").Output()
	if err != nil {
		return out
	}
	return parseWGDump(string(b))
}

// parseWGDump: 인터페이스 줄은 필드 5개, 피어 줄은 9개 (탭 구분).
func parseWGDump(s string) []WGPeer {
	out := []WGPeer{}
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 9 {
			continue
		}
		p := WGPeer{Interface: f[0], PublicKey: f[1], Endpoint: f[3], AllowedIPs: f[4]}
		if p.Endpoint == "(none)" {
			p.Endpoint = ""
		}
		p.LastHandshake, _ = strconv.ParseInt(f[5], 10, 64)
		p.RX, _ = strconv.ParseUint(f[6], 10, 64)
		p.TX, _ = strconv.ParseUint(f[7], 10, 64)
		out = append(out, p)
	}
	return out
}

// PublicListeners는 루프백이 아닌 주소에서 LISTEN 중인 "포트 프로세스" 목록이다 (보안 감시용).
func PublicListeners(proc string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range listeningPorts(proc) {
		// 루프백과 Agent 자신(입구 80/443 등 의도한 포트)은 제외
		if strings.HasPrefix(p.Address, "127.") || p.Address == "::1" || p.Process == "douve-agent" {
			continue
		}
		k := strconv.Itoa(p.Port) + " " + p.Process
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// ExposedListeners는 인터넷 쪽에서 닿을 수 있는 주소(0.0.0.0·::·공인 IP)에서 열린 포트다 ("포트 프로세스").
// 루프백·사설망(WireGuard 등)에만 연 포트와 Agent 자신은 뺀다. 보안 점검표용.
func ExposedListeners(proc string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range listeningPorts(proc) {
		if p.Process == "douve-agent" {
			continue
		}
		if p.Address != "0.0.0.0" && p.Address != "::" {
			ip := net.ParseIP(p.Address)
			if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
		}
		k := strings.TrimSpace(strconv.Itoa(p.Port) + " " + p.Process)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// listeningPorts는 /proc/net/tcp{,6}의 LISTEN 소켓과 소유 프로세스 이름을 찾는다.
func listeningPorts(proc string) []Port {
	inodes := map[string]Port{}
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		parseProcNetTCP(filepath.Join(proc, name), inodes)
	}
	if len(inodes) > 0 {
		attachProcesses(proc, inodes)
	}
	seen := map[string]bool{}
	out := []Port{}
	for _, p := range inodes {
		key := p.Address + ":" + strconv.Itoa(p.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Address < out[j].Address
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

func parseProcNetTCP(path string, out map[string]Port) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // 헤더
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 || fields[3] != "0A" { // 0A = LISTEN
			continue
		}
		addr, port, ok := decodeAddr(fields[1])
		if !ok {
			continue
		}
		out[fields[9]] = Port{Address: addr, Port: port}
	}
}

// decodeAddr: "0100007F:1F90" → 127.0.0.1, 8080 (커널은 32비트 단위 little-endian)
func decodeAddr(s string) (string, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, false
	}
	if len(h) != 8 && len(h) != 32 {
		return "", 0, false
	}
	ip := make(net.IP, len(h)/2)
	for i := 0; i < len(h)/8; i++ {
		w, err := strconv.ParseUint(h[i*8:i*8+8], 16, 32)
		if err != nil {
			return "", 0, false
		}
		ip[i*4] = byte(w)
		ip[i*4+1] = byte(w >> 8)
		ip[i*4+2] = byte(w >> 16)
		ip[i*4+3] = byte(w >> 24)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.String(), int(port), true
}

func attachProcesses(proc string, inodes map[string]Port) {
	pids, _ := os.ReadDir(proc)
	for _, d := range pids {
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		fdDir := filepath.Join(proc, d.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var comm string
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			p, ok := inodes[ino]
			if !ok || p.Process != "" {
				continue
			}
			if comm == "" {
				b, _ := os.ReadFile(filepath.Join(proc, d.Name(), "comm"))
				comm = strings.TrimSpace(string(b))
			}
			p.Process = comm
			inodes[ino] = p
		}
	}
}
