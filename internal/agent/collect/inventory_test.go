package collect

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseFailedUnits(t *testing.T) {
	got := parseFailedUnits("● nginx.service loaded failed failed The nginx\nfoo.timer loaded failed failed x\n\n")
	if len(got) != 2 || got[0] != "nginx.service" || got[1] != "foo.timer" {
		t.Fatalf("%v", got)
	}
}

func TestParseTimerTriggered(t *testing.T) {
	got, runs := parseTimerTriggered("Id=dnf-makecache.service\nTriggeredBy=dnf-makecache.timer\nExecMainStartTimestampMonotonic=123456\n\n" +
		"Id=sshd.service\nTriggeredBy=\n\nId=ssh.service\nTriggeredBy=ssh.socket\n\n" +
		"TriggeredBy=a.timer b.path\nId=both.service\n")
	if len(got) != 2 || got[0] != "dnf-makecache.service" || got[1] != "both.service" {
		t.Fatalf("%v", got)
	}
	if len(runs) != 1 || runs["dnf-makecache.service"] != 123456 {
		t.Fatalf("%v", runs)
	}
}

func TestParseWGDump(t *testing.T) {
	dump := "wg0\tPRIV\tPUB\t51820\toff\n" +
		"wg0\tpeerA=\t(none)\t1.2.3.4:51820\t10.200.0.1/32\t1700000000\t100\t200\t25\n" +
		"wg0\tpeerB=\t(none)\t(none)\t10.200.0.3/32\t0\t0\t0\toff\n"
	p := parseWGDump(dump)
	if len(p) != 2 || p[0].Endpoint != "1.2.3.4:51820" || p[0].LastHandshake != 1700000000 || p[1].Endpoint != "" {
		t.Fatalf("%+v", p)
	}
}

func TestDecodeAddr(t *testing.T) {
	cases := map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000:0016":                         "0.0.0.0:22",
		"0200C80A:21FC":                         "10.200.0.2:8700",
		"00000000000000000000000000000000:01BB": ":::443",
		"00000000000000000000000001000000:0050": "::1:80",
	}
	for in, want := range cases {
		a, p, ok := decodeAddr(in)
		got := a + ":" + itoa(p)
		if !ok || got != want {
			t.Errorf("%s → %s (want %s)", in, got, want)
		}
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestListeningPortsFindsOwnSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	for _, p := range listeningPorts("/proc") {
		if p.Port == port && p.Address == "127.0.0.1" {
			if p.Process == "" {
				t.Error("프로세스 이름을 못 찾음")
			}
			return
		}
	}
	t.Fatalf("포트 %d를 못 찾음", port)
}

func TestDockerContainersViaFakeSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[
		 {"Names":["/web"],"Image":"nginx","State":"running","Status":"Up 2 hours (healthy)","Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"127.0.0.1","PrivatePort":81,"PublicPort":8081,"Type":"tcp"},{"PublicPort":5353,"Type":"udp"},{"PrivatePort":9000}]},
		 {"Names":["/crash"],"Image":"x","State":"exited","Status":"Exited (137) 5 minutes ago","Ports":[]},
		 {"Names":["/db"],"Image":"mariadb","State":"running","Status":"Up 1 minute (unhealthy)","Ports":[]}]`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	cs, err := DockerContainers(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 3 || cs[0].Name != "crash" || cs[0].ExitCode != 137 || cs[1].Health != "unhealthy" ||
		cs[2].Health != "healthy" || len(cs[2].Ports) != 2 {
		t.Fatalf("%+v", cs)
	}
	b := cs[2].Bindings
	if len(b) != 3 || b[0] != (Binding{IP: "0.0.0.0", Port: 8080, PrivatePort: 80}) || b[1].IP != "::" ||
		b[2] != (Binding{IP: "127.0.0.1", Port: 8081, PrivatePort: 81}) {
		t.Fatalf("bindings %+v", b)
	}
}

func TestUnfilledRefsFromContainerEnv(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef0123"
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/"+id+"/json" {
			w.Write([]byte(`{"Config":{"Env":["MYSQL_PASSWORD=douve:nc.mysql_password","PATH=/usr/bin","REAL=s3cret","NOTE=douve:Bad Name","X=douve:ok.name","DB_URL=postgres://u:{{douve:db.pw}}@h/d"]}}`))
			return
		}
		w.Write([]byte(`[{"Id":"` + id + `","Names":["/nc"],"Image":"x","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"nc"}},
		 {"Id":"ffff0000ffff0000","Names":["/plain"],"Image":"x","State":"running","Status":"Up","Labels":{}}]`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	cs, err := DockerContainers(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cs[0].Unfilled, ",") != "DB_URL,MYSQL_PASSWORD,X" || cs[0].Project != "nc" || cs[1].Unfilled != nil {
		t.Fatalf("%+v", cs)
	}
	b, _ := json.Marshal(cs[0])
	if strings.Contains(string(b), "s3cret") || strings.Contains(string(b), "Labels") || strings.Contains(string(b), id) {
		t.Fatalf("Hub로 보내면 안 되는 값: %s", b)
	}
}

func TestDetectCloud(t *testing.T) {
	cases := []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"sys_vendor": "QEMU", "chassis_asset_tag": "OracleCloud.com"}, "oci"},
		{map[string]string{"sys_vendor": "Amazon EC2", "product_name": "t3.micro"}, "aws"},
		{map[string]string{"sys_vendor": "Google", "product_name": "Google Compute Engine"}, "gcp"},
		{map[string]string{"sys_vendor": "Hetzner", "product_name": "vServer"}, "hetzner"},
		{map[string]string{"sys_vendor": "Microsoft Corporation", "chassis_asset_tag": "7783-7084-3265-9085-8269-3286-77"}, "azure"},
		{map[string]string{"sys_vendor": "Microsoft Corporation", "product_name": "Virtual Machine"}, ""}, // 집의 Hyper-V
		{map[string]string{"sys_vendor": "ASUSTeK COMPUTER INC."}, ""},
		{map[string]string{}, ""},
	}
	for _, c := range cases {
		d := t.TempDir()
		for k, v := range c.files {
			os.WriteFile(filepath.Join(d, k), []byte(v+"\n"), 0o644)
		}
		if got := DetectCloud(d); got != c.want {
			t.Fatalf("%v → %q, want %q", c.files, got, c.want)
		}
	}
}

func TestExposedListeners(t *testing.T) {
	// 가짜 /proc: 0.0.0.0:22, 127.0.0.1:5432, 10.200.0.2:8080(WireGuard), 203.0.113.9:9000(공인)
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1\n" +
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1\n" +
		"   2: 0200C80A:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1\n" +
		"   3: 097100CB:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1\n"
	if err := os.WriteFile(filepath.Join(proc, "net", "tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(ExposedListeners(proc), ",")
	if got != "22,9000" && got != "9000,22" {
		t.Fatalf("인터넷 쪽 포트: %q", got)
	}
}

// 1분마다 부르는 함수다: 부를 때마다 docker 소켓 연결이 남으면 몇 주 만에 수만 개가 쌓인다 (11-29 운영 장애).
func TestDockerContainersClosesConnections(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var open atomic.Int64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }),
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st {
			case http.StateNew:
				open.Add(1)
			case http.StateClosed, http.StateHijacked:
				open.Add(-1)
			}
		},
	}
	go srv.Serve(ln)
	defer srv.Close()
	before := runtime.NumGoroutine()
	for i := 0; i < 50; i++ {
		if _, err := DockerContainers(context.Background(), sock); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("docker 소켓 연결 %d개가 닫히지 않음", n)
	}
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("고루틴이 남음: %d → %d", before, after)
	}
}

// Docker와 Podman(호환 API)을 함께: 컨테이너마다 엔진, 예전 podman-compose 라벨은 compose 라벨로 채움.
func TestAllContainersDockerAndPodman(t *testing.T) {
	serve := func(body string) string {
		sock := filepath.Join(t.TempDir(), "api.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/containers/") && !strings.HasSuffix(r.URL.Path, "/containers/json") {
				w.Write([]byte(`{"Config":{"Env":[]}}`))
				return
			}
			w.Write([]byte(body))
		})}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
		return sock
	}
	docker := serve(`[{"Id":"aaaaaaaaaaaaaaaa","Names":["/wiki-app-1"],"Image":"wiki","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"wiki"}}]`)
	podman := serve(`[{"Id":"bbbbbbbbbbbbbbbb","Names":["blog_app_1"],"Image":"blog","State":"running","Status":"Up",
	  "Labels":{"io.podman.compose.project":"blog","io.podman.compose.service":"app"}}]`)
	cs, found, err := AllContainers(context.Background(), []Engine{{Name: "docker", Socket: docker}, {Name: "podman", Socket: podman}})
	if err != nil || !found["docker"] || !found["podman"] || len(cs) != 2 {
		t.Fatalf("%v %v %+v", err, found, cs)
	}
	if cs[0].Name != "blog_app_1" || cs[0].Engine != "podman" || cs[0].Project != "blog" || cs[0].Labels["com.docker.compose.service"] != "app" {
		t.Fatalf("podman: %+v", cs[0])
	}
	if cs[1].Engine != "docker" || cs[1].Project != "wiki" {
		t.Fatalf("docker: %+v", cs[1])
	}
	// 한쪽이 없어도 다른 쪽은 읽는다. 둘 다 없으면 오류
	cs, found, err = AllContainers(context.Background(), []Engine{{Name: "docker", Socket: "/nonexistent/docker.sock"}, {Name: "podman", Socket: podman}})
	if err != nil || found["docker"] || !found["podman"] || len(cs) != 1 {
		t.Fatalf("한쪽만: %v %v", err, found)
	}
	if _, _, err := AllContainers(context.Background(), []Engine{{Name: "docker", Socket: "/nonexistent/a"}, {Name: "podman", Socket: "/nonexistent/b"}}); err == nil {
		t.Fatal("둘 다 없으면 오류")
	}
}

// rootless Podman: /run/user/<uid>/podman/podman.sock이 있는 계정의 컨테이너를 그 계정 이름으로.
// 소켓은 없고 저장소만 있는 계정은 안내 목록에.
func TestRootlessPodmanUsers(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	homeA, homeB := filepath.Join(dir, "alice"), filepath.Join(dir, "bob")
	os.MkdirAll(filepath.Join(run, "1001", "podman"), 0o755)
	os.MkdirAll(filepath.Join(run, "1002"), 0o755)
	os.MkdirAll(filepath.Join(run, "1003"), 0o755) // 컨테이너를 안 쓰는 계정
	os.MkdirAll(filepath.Join(homeB, ".local/share/containers/storage"), 0o755)
	passwd := filepath.Join(dir, "passwd")
	os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nalice:x:1001:1001::"+homeA+":/bin/sh\nbob:x:1002:1002::"+homeB+":/bin/sh\ncarol:x:1003:1003::"+dir+"/carol:/bin/sh\n"), 0o644)
	sock := filepath.Join(run, "1001", "podman", "podman.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"Id":"cccccccccccccccc","Names":["blog_app_1"],"Image":"blog","State":"running","Status":"Up","Labels":{}}]`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	t.Setenv("DOUVE_TEST_DOCKER_SOCKET", filepath.Join(dir, "none.sock"))
	t.Setenv("DOUVE_TEST_PODMAN_SOCKET", "none")
	t.Setenv("DOUVE_TEST_RUN_USER", run)
	t.Setenv("DOUVE_TEST_PASSWD", passwd)
	inv := (&InventoryCollector{Proc: "/proc"}).Collect(context.Background())
	if len(inv.Containers) != 1 || inv.Containers[0].Owner != "alice" || inv.Containers[0].Engine != "podman" {
		t.Fatalf("%+v", inv.Containers)
	}
	if inv.System.Podman || inv.System.Docker || strings.Join(inv.System.PodmanUsers, ",") != "alice" ||
		strings.Join(inv.System.PodmanUsersNoSocket, ",") != "bob" {
		t.Fatalf("%+v", inv.System)
	}
}
