package apps

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvWords(t *testing.T) {
	w, err := envWords(`A=1 "B=two words" 'C=x"y' D=a\ b`)
	if err != nil || strings.Join(w, "|") != `A=1|B=two words|C=x"y|D=a b` {
		t.Fatalf("%q %v", w, err)
	}
	if _, err := envWords(`A="open`); err == nil {
		t.Fatal("닫히지 않은 따옴표")
	}
	if quoteEnv("A=two words") != `"A=two words"` || quoteEnv("A=1") != "A=1" || quoteEnv(`A=x"y`) != `"A=x\"y"` {
		t.Fatal("quote")
	}
}

type quadletRun struct {
	src     string
	calls   []string
	secrets map[string]string
}

func (q *quadletRun) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	q.calls = append(q.calls, line)
	switch {
	case strings.Contains(line, "show -p SourcePath --value"):
		return []byte(q.src + "\n"), nil
	case strings.HasPrefix(line, "podman secret create --replace "):
		q.secrets[args[3]] = string(stdin)
	}
	return nil, nil
}

// Quadlet 앱: 찾기(Environment·EnvironmentFile·Secret) → 옮기기(Podman secret + Secret= 줄, 파일 권한 유지) → 배포(secret 갱신·다시 시작)
func TestQuadletImportAndDeploy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "blog.container")
	os.WriteFile(src, []byte(`[Unit]
Description=blog

[Container]
Image=docker.io/library/mariadb:11
Environment=MYSQL_USER=blog "MYSQL_ROOT_PASSWORD=root pw 1234" TZ=Asia/Seoul
Environment=DATABASE_URL=mysql://blog:dbpw5678@db/blog
EnvironmentFile=blog.env
Secret=douve-blog.existing,type=env,target=OLD_TOKEN

[Install]
WantedBy=default.target
`), 0o640)
	os.WriteFile(filepath.Join(dir, "blog.env"), []byte("API_KEY=sk-or-v1-0123456789abcdef0123456789\nDEBUG=1\n"), 0o600)
	q := &quadletRun{src: src, secrets: map[string]string{}}
	cs := []ContainerLabels{{Name: "systemd-blog", State: "running", Engine: "podman", Labels: map[string]string{"PODMAN_SYSTEMD_UNIT": "blog.service"}},
		{Name: "other", State: "running", Engine: "docker", Labels: map[string]string{"PODMAN_SYSTEMD_UNIT": "x.service"}}}
	ps := QuadletProjects(context.Background(), q.run, cs, nil)
	if len(ps) != 1 || ps[0].Kind != "quadlet" || ps[0].Unit != "blog.service" || ps[0].Files[0] != src || ps[0].Name != "blog" {
		t.Fatalf("%+v", ps)
	}
	// 같은 이름의 compose 앱이 있으면 Quadlet 쪽은 뺀다
	if len(QuadletProjects(context.Background(), q.run, cs, []Project{{Name: "blog"}})) != 0 {
		t.Fatal("이름이 겹치는 앱")
	}
	p := ps[0]
	env, err := Config(context.Background(), q.run, p)
	if err != nil {
		t.Fatal(err)
	}
	e := env["blog"]
	if e["MYSQL_ROOT_PASSWORD"] != "root pw 1234" || e["API_KEY"] == "" || e["OLD_TOKEN"] != "douve:blog.existing" {
		t.Fatalf("%v", e)
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	res, err := Import(context.Background(), q.run, p, 7, priv.PublicKey(), []string{"MYSQL_ROOT_PASSWORD", "API_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(src)
	f := string(b)
	if strings.Contains(f, "root pw 1234") || !strings.Contains(f, "Environment=MYSQL_USER=blog TZ=Asia/Seoul") ||
		!strings.Contains(f, "Secret=douve-blog.mysql_root_password,type=env,target=MYSQL_ROOT_PASSWORD") ||
		!strings.Contains(f, "Secret=douve-blog.api_key,type=env,target=API_KEY") {
		t.Fatalf("파일:\n%s", f)
	}
	if st, _ := os.Stat(src); st.Mode().Perm() != 0o640 {
		t.Fatal("권한", st.Mode())
	}
	if eb, _ := os.ReadFile(filepath.Join(dir, "blog.env")); strings.Contains(string(eb), "sk-or-v1") || !strings.Contains(string(eb), "DEBUG=1") {
		t.Fatalf("env 파일: %s", eb)
	}
	if q.secrets["douve-blog.mysql_root_password"] != "root pw 1234" || len(res.Secrets) != 2 {
		t.Fatalf("secret: %v %+v", q.secrets, res)
	}
	if !strings.Contains(strings.Join(q.calls, "\n"), "systemctl daemon-reload") {
		t.Fatal("daemon-reload 없음", q.calls)
	}
	// URL 안 비밀번호는 Quadlet에서 옮기지 않는다
	if _, err := Import(context.Background(), q.run, p, 7, priv.PublicKey(), []string{"DATABASE_URL"}); err == nil || !strings.Contains(err.Error(), "URL") {
		t.Fatalf("URL: %v", err)
	}

	// 배포: 보관함 값으로 secret 갱신 → daemon-reload → restart
	boxes := map[string]string{}
	for _, s := range res.Secrets {
		boxes[s.Name] = s.Box
	}
	if _, err := Deploy(context.Background(), q.run, p, 7, priv, boxes, t.TempDir()); err == nil || !strings.Contains(err.Error(), "blog.existing") {
		t.Fatalf("없는 값: %v", err)
	}
	boxes["blog.existing"] = res.Secrets[0].Box
	q.calls, q.secrets = nil, map[string]string{}
	if _, err := Deploy(context.Background(), q.run, p, 7, priv, boxes, t.TempDir()); err == nil {
		// blog.existing 상자는 다른 이름으로 봉인돼 풀리지 않아야 한다 (AAD에 이름)
		t.Fatal("다른 이름으로 봉인된 값이 풀림")
	}
	delete(boxes, "blog.existing")
	os.WriteFile(src, []byte(strings.Replace(f, "Secret=douve-blog.existing,type=env,target=OLD_TOKEN\n", "", 1)), 0o640)
	q.calls = nil
	if _, err := Deploy(context.Background(), q.run, p, 7, priv, boxes, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(q.calls, "\n")
	if q.secrets["douve-blog.api_key"] != "sk-or-v1-0123456789abcdef0123456789" || !strings.Contains(calls, "systemctl restart blog.service") {
		t.Fatalf("%v\n%s", q.secrets, calls)
	}
	if strings.Contains(calls, "sk-or-v1") {
		t.Fatal("값이 명령줄에 남음")
	}
}

// 계정 Quadlet 앱: systemctl --user, 이름 접두어, 남의 값 거부
func TestQuadletOwnerRules(t *testing.T) {
	p := Project{Name: "blog", Owner: "alice", Kind: "quadlet", Unit: "blog.service"}
	if got := strings.Join(p.systemctl("restart", "blog.service"), " "); got != "--user restart blog.service" {
		t.Fatal(got)
	}
	if p.secretBase() != "alice.blog" || p.AllowedSecret("bob.x") {
		t.Fatal("이름 범위")
	}
}
