package cluster

import (
	"encoding/json"
	"testing"

	"github.com/5sick/douve/internal/hub/store"
)

func TestIconAndName(t *testing.T) {
	for in, want := range map[string]string{"lscr.io/linuxserver/jellyfin:latest": "jellyfin", "nextcloud:apache": "nextcloud",
		"ghcr.io/home-assistant/home-assistant@sha256:abc": "home-assistant", "louislam/uptime_kuma:1": "uptime-kuma"} {
		if got := IconFromImage(in); got != want {
			t.Errorf("%s → %s", in, got)
		}
	}
	if store.SanitizeNodeName("My_App") != "my-app" {
		t.Fatal()
	}
}

func TestDiscoverApps(t *testing.T) {
	var inv map[string]any
	json.Unmarshal([]byte(`{
      "containers": [
        {"name":"jellyfin","image":"jellyfin/jellyfin","state":"running",
         "bindings":[{"ip":"0.0.0.0","port":8096,"private_port":8096},{"ip":"::","port":8096,"private_port":8096}]},
        {"name":"secret","image":"vaultwarden/server:latest","state":"running",
         "bindings":[{"ip":"127.0.0.1","port":8081,"private_port":80}]},
        {"name":"unifi","image":"unifi","state":"running","bindings":[{"ip":"0.0.0.0","port":8443,"private_port":8443}]},
        {"name":"worker","image":"busybox","state":"running"},
        {"name":"old","image":"x","state":"exited","bindings":[{"ip":"0.0.0.0","port":9999}]},
        {"name":"legacy","image":"grafana/grafana","state":"running","ports":[3000]}
      ],
      "ports": [
        {"address":"0.0.0.0","port":8096,"process":"docker-proxy"},
        {"address":"0.0.0.0","port":22,"process":"sshd"},
        {"address":"127.0.0.1","port":5432,"process":"postgres"},
        {"address":"127.0.0.1","port":3000,"process":"docker-proxy"},
        {"address":"0.0.0.0","port":5000,"process":"python3"},
        {"address":"127.0.0.1","port":8700,"process":"douve-hub"}
      ]}`), &inv)
	two := int64(2)
	svc := store.Service{ID: 7, Name: "jelly", Host: "jelly.example.com", NodeID: &two, Upstream: "10.200.0.2:8096", Kind: "proxy"}
	apps := DiscoverApps(store.Node{ID: 2, Name: "node2", MeshAddress: "10.200.0.2"}, inv, []store.Service{svc})
	find := func(name string, port int) map[string]any {
		for _, a := range apps {
			if a["name"] == name && a["port"] == port {
				return a
			}
		}
		return nil
	}
	j := find("jellyfin", 8096)
	if j == nil || j["upstream"] != "10.200.0.2:8096" || j["published"].(map[string]any)["id"] != int64(7) ||
		j["icon"] != "jellyfin" || j["loopback"] != false {
		t.Fatal(j)
	}
	count := 0
	for _, a := range apps {
		if a["name"] == "jellyfin" {
			count++
		}
	}
	if count != 1 {
		t.Fatal("IPv4·IPv6 바인드는 하나로")
	}
	if v := find("secret", 8081); v == nil || v["upstream"] != "127.0.0.1:8081" || v["loopback"] != true || v["published"] != nil {
		t.Fatal(v)
	}
	if u := find("unifi", 8443); u == nil || u["upstream_tls"] != 2 {
		t.Fatal(u)
	}
	if w := find("worker", 0); w == nil || w["no_port"] != true {
		t.Fatal(w)
	}
	if find("old", 9999) != nil {
		t.Fatal("멈춘 컨테이너")
	}
	if g := find("legacy", 3000); g == nil || g["upstream"] != "127.0.0.1:3000" {
		t.Fatal(g)
	}
	if p := find("python3", 5000); p == nil || p["kind"] != "process" {
		t.Fatal(p)
	}
	for _, x := range [][2]any{{"sshd", 22}, {"postgres", 5432}, {"douve-hub", 8700}, {"docker-proxy", 8096}} {
		if find(x[0].(string), x[1].(int)) != nil {
			t.Error(x)
		}
	}
}
