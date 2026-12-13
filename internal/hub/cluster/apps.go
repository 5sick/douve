package cluster

import (
	"sort"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/hub/store"
)

// 실행 중인 앱 찾기: 노드 인벤토리(컨테이너·열린 포트)에서 "공개할 수 있는 것"을 뽑아
// 이름·아이콘·업스트림을 제안하고, 이미 서비스로 공개됐는지 표시한다.

// 공개할 대상이 아닌 포트·프로세스 (시스템·Douve 자신)
var (
	skipPorts = map[int]bool{22: true, 25: true, 53: true, 111: true, 323: true, 631: true, 3306: true,
		5355: true, 5432: true, 6379: true, 11211: true, 27017: true, 51820: true}
	skipProcesses = map[string]bool{"douve-hub": true, "douve-agent": true, "sshd": true, "systemd-resolve": true,
		"systemd-resolved": true, "chronyd": true, "rpcbind": true, "cupsd": true, "master": true, "dnsmasq": true,
		"postgres": true, "mysqld": true, "mariadbd": true, "redis-server": true, "tailscaled": true,
		"docker-proxy": true, "containerd": true, "dockerd": true, "rpc.statd": true}
)

func isLoopbackIP(ip string) bool {
	return strings.HasPrefix(ip, "127.") || ip == "::1" || ip == "localhost"
}
func isWildcard(ip string) bool { return ip == "" || ip == "0.0.0.0" || ip == "::" }

// upstreamFor: 모든 주소면 메시 주소, 루프백이면 127.0.0.1(터널), 특정 주소면 그 주소.
func upstreamFor(n store.Node, ip string, port int) string {
	host := ip
	switch {
	case isLoopbackIP(ip):
		host = "127.0.0.1"
	case isWildcard(ip) || strings.Contains(ip, ":"): // IPv6 특정 주소: 메시로
		host = n.MeshAddress
		if host == "" {
			host = "127.0.0.1"
		}
	}
	return host + ":" + strconv.Itoa(port)
}

func portOf(upstream string) int {
	i := strings.LastIndexByte(upstream, ':')
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range upstream[i+1:] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func tlsGuess(privatePort, port int) int {
	for _, p := range []int{privatePort, port} {
		if p == 443 || p == 8443 || p == 9443 {
			return 2 // https(자체 서명 허용)
		}
	}
	return 0
}

// IconFromImage: "lscr.io/linuxserver/jellyfin:latest" → "jellyfin"
func IconFromImage(image string) string {
	s := image
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case (c == '-' || c == '_' || c == '.') && len(out) > 0 && out[len(out)-1] != '-':
			out = append(out, '-')
		}
	}
	r := strings.TrimRight(string(out), "-")
	if len(r) > 64 {
		r = r[:64]
	}
	return r
}

// DiscoverApps는 한 노드의 앱 목록이다. 각 항목: kind container|process, name, image, port,
// private_port, upstream, upstream_tls, suggest_name, icon, loopback(127.0.0.1에만 열림 → 입구가
// 터널로), no_port(호스트에 포트 없음), published: {id, name, host, path_prefix} | null
func DiscoverApps(n store.Node, inv map[string]any, services []store.Service) []map[string]any {
	published := map[int]store.Service{}
	for _, s := range services {
		if s.NodeID != nil && *s.NodeID == n.ID && s.Kind == "proxy" {
			if _, dup := published[portOf(s.Upstream)]; !dup {
				published[portOf(s.Upstream)] = s
			}
		}
	}
	listenAddrs := map[int][]string{}
	processOf := map[int]string{}
	for _, p := range A(inv["ports"]) {
		pm := M(p)
		port := I(pm["port"])
		listenAddrs[port] = append(listenAddrs[port], S(pm["address"]))
		if _, ok := processOf[port]; !ok {
			processOf[port] = S(pm["process"])
		}
	}
	out := []map[string]any{}
	add := func(v map[string]any, port int) {
		v["node_id"], v["node_name"] = n.ID, n.Name
		if s, ok := published[port]; port > 0 && ok {
			v["published"] = map[string]any{"id": s.ID, "name": s.Name, "host": s.Host, "path_prefix": s.PathPrefix}
		} else {
			v["published"] = nil
		}
		out = append(out, v)
	}
	rank := func(ip string) int {
		if isWildcard(ip) {
			return 0
		}
		if isLoopbackIP(ip) {
			return 2
		}
		return 1
	}
	taken := map[int]bool{} // 컨테이너가 차지한 호스트 포트
	for _, cv := range A(inv["containers"]) {
		c := M(cv)
		if S(c["state"]) != "running" {
			continue
		}
		name, image := S(c["name"]), S(c["image"])
		type bind struct {
			ip   string
			priv int
		}
		best := map[int]bind{} // 포트별로 가장 좋은 바인드 하나 (모든 주소 > 특정 주소 > 루프백)
		bindings := A(c["bindings"])
		for _, bv := range bindings {
			b := M(bv)
			port := I(b["port"])
			if port <= 0 {
				continue
			}
			if cur, ok := best[port]; !ok || rank(S(b["ip"])) < rank(cur.ip) {
				best[port] = bind{S(b["ip"]), I(b["private_port"])}
			}
		}
		// 예전 Agent(바인드 정보 없음): 포트만 — 열린 포트 목록에서 주소를 찾는다
		if len(bindings) == 0 {
			for _, p := range A(c["ports"]) {
				port := I(p)
				ip := "0.0.0.0"
				if as := listenAddrs[port]; len(as) > 0 {
					ip = as[0]
					for _, a := range as {
						if rank(a) < rank(ip) {
							ip = a
						}
					}
				}
				best[port] = bind{ip, 0}
			}
		}
		if len(best) == 0 {
			add(map[string]any{"kind": "container", "name": name, "image": image, "port": 0, "no_port": true,
				"suggest_name": store.SanitizeNodeName(name), "icon": IconFromImage(image)}, 0)
			continue
		}
		for _, port := range sortedKeys(best) {
			b := best[port]
			taken[port] = true
			suggest := store.SanitizeNodeName(name)
			if len(best) > 1 {
				suggest = store.SanitizeNodeName(name + "-" + strconv.Itoa(port))
			}
			add(map[string]any{"kind": "container", "name": name, "image": image, "port": port,
				"private_port": b.priv, "upstream": upstreamFor(n, b.ip, port), "upstream_tls": tlsGuess(b.priv, port),
				"loopback": isLoopbackIP(b.ip), "suggest_name": suggest, "icon": IconFromImage(image)}, port)
		}
	}
	// 컨테이너가 아닌 프로그램이 연 포트
	ports := sortedKeys(listenAddrs)
	sort.Ints(ports)
	for _, port := range ports {
		addrs := listenAddrs[port]
		proc := processOf[port]
		if port <= 0 || taken[port] || skipPorts[port] || skipProcesses[proc] {
			continue
		}
		ip, wildcard := addrs[0], false
		for _, a := range addrs {
			if isWildcard(a) {
				wildcard = true
			}
			if n.MeshAddress != "" && a == n.MeshAddress {
				ip = a
			}
		}
		if wildcard {
			ip = "0.0.0.0"
		}
		label := proc
		if label == "" {
			label = "port-" + strconv.Itoa(port)
		}
		add(map[string]any{"kind": "process", "name": label, "image": "", "port": port, "private_port": 0,
			"upstream": upstreamFor(n, ip, port), "upstream_tls": tlsGuess(0, port), "loopback": isLoopbackIP(ip),
			"suggest_name": store.SanitizeNodeName(label), "icon": IconFromImage(proc)}, port)
	}
	return out
}
