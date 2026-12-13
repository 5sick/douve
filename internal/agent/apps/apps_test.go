package apps

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/vault"
)

func TestLooksSecret(t *testing.T) {
	yes := map[string]string{
		"MYSQL_PASSWORD":     "hunter22",
		"OPENROUTER_API_KEY": "sk-or-v1-0123456789abcdef0123456789",
		"TELEGRAM_BOT_TOKEN": "123456789:AAEhBP0av18bHkqZxVq1234567890abcdefg",
		"WHATEVER":           "xoxb-1162-1167-lzxL21nCa6",
		"JWT_SECRET":         "abcdefgh",
	}
	for k, v := range yes {
		if _, ok := looksSecret(k, v); !ok {
			t.Errorf("%s 놓침", k)
		}
	}
	no := map[string]string{
		"MYSQL_PASSWORD_FILE":     "/run/secrets/db",
		"HERMES_TELEGRAM_ENABLED": "true",
		"TOKEN_TTL":               "3600",
		"MYSQL_USER":              "nextcloud",
		"QDRANT_URL":              "http://vector_db:6333",
		"MYSQL_PASSWORD":          "douve:nextcloud.mysql_password",
		"API_KEY":                 "",
		"PASSWORD_LENGTH":         "12",
		"SOME_PASSWORD":           "123456",
	}
	for k, v := range no {
		if _, ok := looksSecret(k, v); ok {
			t.Errorf("%s=%s를 비밀값으로 봄", k, v)
		}
	}
}

func TestPreviewHidesMost(t *testing.T) {
	// 이름으로 찾은 값(비밀번호): 길이만, 길어도
	for _, v := range []string{"hunter22", "FyYzq8w0aE3kLmN7pQ2rS5tU9vX1bM"} {
		if p := Preview(v, "key"); strings.ContainsAny(p, "hFyM") || !strings.HasPrefix(p, "•••• (") {
			t.Fatal(p)
		}
	}
	// 키·토큰 모양: 종류를 알 앞 4자만, 끝은 보이지 않음
	p := Preview("sk-or-v1-f0ffbc18529cb5f31daa8e3b8f98bb25", "value")
	if p != "sk-o… (41자)" {
		t.Fatal(p)
	}
}

func TestRewriteKeepsFormatting(t *testing.T) {
	items := map[string]item{
		"MYSQL_PASSWORD": {key: "MYSQL_PASSWORD", value: "p@ss w0rd", replace: "douve:nc.mysql_password"},
		"TOKEN":          {key: "TOKEN", value: "abc#def", replace: "douve:x.token"},
	}
	in := strings.Join([]string{
		`    environment:`,
		`      MYSQL_PASSWORD: "p@ss w0rd"  # 주석`,
		`      MYSQL_PASSWORD: other`,
		`      - MYSQL_PASSWORD=p@ss w0rd`,
		`      - "MYSQL_PASSWORD=p@ss w0rd"`,
		`MYSQL_PASSWORD='p@ss w0rd'`,
		`export TOKEN=abc#def`,
		`TOKEN=abc#def # 뒤 주석`,
		`NOT_LISTED=p@ss w0rd`,
		"MYSQL_PASSWORD=p@ss w0rd\r",
	}, "\n")
	want := strings.Join([]string{
		`    environment:`,
		`      MYSQL_PASSWORD: "douve:nc.mysql_password"  # 주석`,
		`      MYSQL_PASSWORD: other`,
		`      - MYSQL_PASSWORD=douve:nc.mysql_password`,
		`      - "MYSQL_PASSWORD=douve:nc.mysql_password"`,
		`MYSQL_PASSWORD='douve:nc.mysql_password'`,
		`export TOKEN=douve:x.token`,
		`TOKEN=douve:x.token # 뒤 주석`,
		`NOT_LISTED=p@ss w0rd`,
		"MYSQL_PASSWORD=douve:nc.mysql_password\r",
	}, "\n")
	got, n := rewrite(in, items)
	if got != want || n != 7 {
		t.Fatalf("n=%d\n%s", n, got)
	}
}

func TestRefsAndFill(t *testing.T) {
	if r := Refs("douve:a.b"); len(r) != 1 || r[0] != "a.b" {
		t.Fatal(r)
	}
	if r := Refs("postgres://u:{{douve:db.pw}}@h/{{douve:db.name}}?x={{douve:db.pw}}"); strings.Join(r, ",") != "db.pw,db.name" {
		t.Fatal(r)
	}
	if r := Refs("plain {{douve:Bad}} douve:x"); len(r) != 0 {
		t.Fatal(r)
	}
	vals := map[string]string{"db.pw": "p$w"}
	lk := func(n string) (string, bool) { v, ok := vals[n]; return v, ok }
	out, miss := Fill("postgres://u:{{douve:db.pw}}@h/{{douve:db.name}}", lk)
	if out != "postgres://u:p$w@h/{{douve:db.name}}" || len(miss) != 1 || miss[0] != "db.name" {
		t.Fatal(out, miss)
	}
	if out, miss := Fill("douve:db.pw", lk); out != "p$w" || miss != nil {
		t.Fatal(out, miss)
	}
}

func TestScanURLPasswordSharesName(t *testing.T) {
	p := Project{Name: "nc", Dir: t.TempDir()}
	env := Env{
		"db":  {"MYSQL_PASSWORD": "hunter2-long"},
		"app": {"DATABASE_URL": "postgres://nc:hunter2-long@db:5432/nc", "OTHER_URL": "redis://:s3cretpw@cache:6379/0", "SITE_URL": "https://example.com/x"},
	}
	fs, plans := Scan(p, env)
	byKey := map[string]Finding{}
	for _, f := range fs {
		byKey[f.Key] = f
	}
	if f := byKey["DATABASE_URL"]; f.Why != "url" || f.Name != "nc.mysql_password" || f.Preview != "postgres://nc:••••@db:5432/nc" {
		t.Fatalf("%+v", f)
	}
	if pl := plans["DATABASE_URL"]; pl.replace != "postgres://nc:{{douve:nc.mysql_password}}@db:5432/nc" || pl.secret != "hunter2-long" {
		t.Fatalf("%+v", pl)
	}
	if _, ok := byKey["OTHER_URL"]; ok {
		t.Fatal("사용자 이름이 빈 URL은 형식이 다름") // redis://:pw@ — 사용자 자리 없음
	}
	if _, ok := byKey["SITE_URL"]; ok {
		t.Fatal("비밀번호 없는 URL")
	}
	// 이미 옮긴 값
	fs, _ = Scan(p, Env{"app": {"DATABASE_URL": "postgres://nc:{{douve:nc.mysql_password}}@db/nc"}})
	if len(fs) != 1 || !fs[0].Managed || fs[0].Template != "postgres://nc:{{douve:nc.mysql_password}}@db/nc" || fs[0].Refs[0] != "nc.mysql_password" {
		t.Fatalf("%+v", fs)
	}
}

func TestEnvFileRefs(t *testing.T) {
	y := "services:\n  a:\n    env_file: .env\n  b:\n    env_file:\n      - ./one.env\n      - path: two.env\n        required: false\n    image: x\n  c:\n    env_file: [x.env]\n"
	got := envFileRefs(y)
	if strings.Join(got, ",") != ".env,./one.env,two.env,x.env" {
		t.Fatalf("%v", got)
	}
}

func TestProjectsFromLabels(t *testing.T) {
	l := func(p, dir, files, svc string) map[string]string {
		return map[string]string{"com.docker.compose.project": p, "com.docker.compose.project.working_dir": dir,
			"com.docker.compose.project.config_files": files, "com.docker.compose.service": svc}
	}
	ps := Projects([]ContainerLabels{
		{Name: "nextcloud_app", State: "running", Labels: l("nextcloud", "/srv/nc", "/srv/nc/compose.yml", "nextcloud_app")},
		{Name: "nextcloud_db", State: "exited", Labels: l("nextcloud", "/srv/nc", "/srv/nc/compose.yml", "nextcloud_db")},
		{Name: "loose", State: "running", Labels: map[string]string{}},
		{Name: "evil", Labels: l("../x", "/srv", "/srv/c.yml", "a")},
		{Name: "rel", Labels: l("rel", "srv", "c.yml", "a")},
	})
	if len(ps) != 1 || ps[0].Name != "nextcloud" || ps[0].Running != 1 || ps[0].Total != 2 || len(ps[0].Services) != 2 {
		t.Fatalf("%+v", ps)
	}
	// Douve로 배포한 앱: 라벨에 남은 지난 배포의 덮어쓰기 파일은 빼야 다시 배포할 수 있다
	ps = Projects([]ContainerLabels{{Name: "salpim", State: "running",
		Labels: l("salpim", "/home/u/salpim", "/home/u/salpim/compose.yml,"+RuntimeDir+"/override-ee5361756ec52562.json", "salpim")}})
	if len(ps) != 1 || len(ps[0].Files) != 1 || ps[0].Files[0] != "/home/u/salpim/compose.yml" {
		t.Fatalf("덮어쓰기 파일이 남음: %+v", ps)
	}
	if isOverride("/home/u/salpim/override-1.json", RuntimeDir) || !isOverride(RuntimeDir+"/override-ab.json", RuntimeDir) {
		t.Error("isOverride")
	}
}

// 실제 docker compose로: Nextcloud(compose에 평문) + Hermes(env_file) + 치환(.env) 형태
func composeRunner(t *testing.T) Runner {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker 없음")
	}
	if exec.Command("docker", "compose", "version").Run() != nil {
		t.Skip("docker compose 없음")
	}
	return func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
		return cmd.Output()
	}
}

func TestImportAndDeployWithRealCompose(t *testing.T) {
	real := composeRunner(t)
	dir := t.TempDir()
	write := func(name, s string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("compose.yml", `services:
  db:
    image: mariadb
    environment:
      MYSQL_ROOT_PASSWORD: rootpw1234
      MYSQL_PASSWORD: "dbpw$$with$$dollar"
  app:
    image: nextcloud
    env_file: app.env
    environment:
      MYSQL_PASSWORD: "dbpw$$with$$dollar"
      MYSQL_USER: nextcloud
      INTERP_TOKEN: ${INTERP_TOKEN}
      DATABASE_URL: "mysql://nextcloud:dbpw$$with$$dollar@db:3306/nextcloud"
`, 0o664)
	write("app.env", "OPENROUTER_API_KEY=sk-or-v1-0123456789abcdef0123456789\nHERMES_TELEGRAM_ENABLED=true\n", 0o600)
	write(".env", "INTERP_TOKEN=tok_abcdefgh123\n", 0o600)
	write("compose.yml.bak-1", "MYSQL_ROOT_PASSWORD: rootpw1234\n", 0o644)
	p := Project{Name: "t1", Dir: dir, Files: []string{filepath.Join(dir, "compose.yml")}}
	ctx := context.Background()

	env, err := Config(ctx, real, p)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := Scan(p, env)
	keys := map[string]Finding{}
	for _, f := range fs {
		keys[f.Key] = f
	}
	for _, k := range []string{"MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD", "OPENROUTER_API_KEY", "INTERP_TOKEN"} {
		if _, ok := keys[k]; !ok {
			t.Fatalf("%s 못 찾음: %+v", k, fs)
		}
	}
	if _, ok := keys["MYSQL_USER"]; ok {
		t.Fatal("MYSQL_USER를 비밀값으로 봄")
	}
	if f := keys["MYSQL_PASSWORD"]; len(f.Services) != 2 || f.Conflict {
		t.Fatalf("db·app이 같은 값으로 묶여야 함: %+v", f)
	}
	if f := keys["MYSQL_ROOT_PASSWORD"]; len(f.Copies) != 1 || !strings.HasSuffix(f.Copies[0], "compose.yml.bak-1") {
		t.Fatalf("평문 사본: %+v", f)
	}

	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	res, err := Import(ctx, real, p, 7, priv.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Secrets) != 4 || len(res.Files) != 3 || len(res.Copies) != 1 { // DATABASE_URL은 MYSQL_PASSWORD와 같은 값
		t.Fatalf("%+v", res)
	}
	// 파일에서 평문이 사라지고 권한은 그대로
	for _, f := range []string{"compose.yml", "app.env", ".env"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		for _, v := range []string{"rootpw1234", "dbpw", "sk-or-v1", "tok_abc"} {
			if strings.Contains(string(b), v) {
				t.Fatalf("%s에 평문 %s가 남음:\n%s", f, v, b)
			}
		}
	}
	if st, _ := os.Stat(filepath.Join(dir, "app.env")); st.Mode().Perm() != 0o600 {
		t.Fatalf("권한 바뀜 %v", st.Mode().Perm())
	}
	boxes := map[string]string{}
	for _, s := range res.Secrets {
		box, _ := vault.Decode(s.Box)
		pt, err := vault.Open(priv, box, vault.SecretAAD(7, s.Name))
		if err != nil {
			t.Fatal(err)
		}
		if s.Key == "MYSQL_PASSWORD" && string(pt) != "dbpw$with$dollar" {
			t.Fatalf("값 %q", pt)
		}
		boxes[s.Name] = s.Box
	}
	// 다시 찾으면 모두 보관함 값
	env, _ = Config(ctx, real, p)
	fs, _ = Scan(p, env)
	for _, f := range fs {
		if !f.Managed {
			t.Fatalf("아직 평문: %+v", f)
		}
	}
	// 한 번 더 가져오기 → 옮길 것 없음
	if _, err := Import(ctx, real, p, 7, priv.PublicKey(), nil); err == nil {
		t.Fatal("두 번째 가져오기는 실패해야 함")
	}

	// 배포: up은 가짜로 (덮어쓰기 파일을 compose config로 합쳐 본다)
	var merged map[string]map[string]string
	fake := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "-d" {
			cargs := append(append([]string{}, args[:len(args)-2]...), "config", "--format", "json")
			out, err := real(ctx, nil, name, cargs...)
			if err != nil {
				return out, err
			}
			var cfg struct {
				Services map[string]struct {
					Environment map[string]string `json:"environment"`
				} `json:"services"`
			}
			_ = json.Unmarshal(out, &cfg)
			merged = map[string]map[string]string{}
			for s, v := range cfg.Services {
				merged[s] = map[string]string{}
				for k, x := range v.Environment {
					merged[s][k] = strings.ReplaceAll(x, "$$", "$")
				}
			}
			return []byte("Container t1-db-1 Started"), nil
		}
		return real(ctx, stdin, name, args...)
	}
	rt := filepath.Join(t.TempDir(), "rt")
	dr, err := Deploy(ctx, fake, p, 7, priv, boxes, rt)
	if err != nil {
		t.Fatal(err)
	}
	if len(dr.Secrets) != 4 {
		t.Fatalf("%+v", dr)
	}
	if merged["app"]["DATABASE_URL"] != "mysql://nextcloud:dbpw$with$dollar@db:3306/nextcloud" {
		t.Fatalf("URL 안 값: %q", merged["app"]["DATABASE_URL"])
	}
	cy, _ := os.ReadFile(filepath.Join(dir, "compose.yml"))
	if !strings.Contains(string(cy), `DATABASE_URL: "mysql://nextcloud:{{douve:t1.mysql_password}}@db:3306/nextcloud"`) {
		t.Fatalf("URL의 비밀번호 자리만 바뀌어야 함:\n%s", cy)
	}
	if merged["db"]["MYSQL_PASSWORD"] != "dbpw$with$dollar" || merged["app"]["MYSQL_PASSWORD"] != "dbpw$with$dollar" ||
		merged["app"]["OPENROUTER_API_KEY"] != "sk-or-v1-0123456789abcdef0123456789" || merged["app"]["INTERP_TOKEN"] != "tok_abcdefgh123" ||
		merged["db"]["MYSQL_ROOT_PASSWORD"] != "rootpw1234" || merged["app"]["MYSQL_USER"] != "nextcloud" {
		t.Fatalf("합친 환경변수: %+v", merged)
	}
	if ents, _ := os.ReadDir(rt); len(ents) != 0 {
		t.Fatal("덮어쓰기 파일이 남음")
	}
	// 다시 배포: 컨테이너 라벨에서 온 목록에 지난 배포의 (이미 지워진) 덮어쓰기 파일이 섞여 있어도 된다
	again := p
	again.Files = append(append([]string{}, p.Files...), filepath.Join(rt, "override-ee5361756ec52562.json"))
	if _, err := Deploy(ctx, fake, again, 7, priv, boxes, rt); err != nil {
		t.Fatalf("다시 배포: %v", err)
	}
	// 보관함에 없는 값 / 다른 서버의 암호문
	delete(boxes, "t1.interp_token")
	if _, err := Deploy(ctx, fake, p, 7, priv, boxes, rt); err == nil || !strings.Contains(err.Error(), "t1.interp_token") {
		t.Fatalf("없는 값: %v", err)
	}
	boxes["t1.interp_token"] = res.Secrets[0].Box
	if _, err := Deploy(ctx, fake, p, 8, priv, boxes, rt); err == nil {
		t.Fatal("다른 서버 id로 풀림")
	}
}

func TestImportRollsBackWhenComposeDisagrees(t *testing.T) {
	real := composeRunner(t)
	dir := t.TempDir()
	// .env에 값이 있지만 쉘 환경변수가 이긴다 → 바꿔도 compose 결과가 그대로 → 되돌림
	os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services:\n  a:\n    image: x\n    environment:\n      API_TOKEN: ${API_TOKEN}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("API_TOKEN=fromfile_123456\n"), 0o600)
	p := Project{Name: "t2", Dir: dir, Files: []string{filepath.Join(dir, "compose.yml")}}
	run := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "API_TOKEN=fromshell_123456")
		_ = real
		return cmd.Output()
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := Import(context.Background(), run, p, 1, priv.PublicKey(), nil); err == nil {
		t.Fatal("되돌려야 함")
	}
	b, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if string(b) != "API_TOKEN=fromfile_123456\n" {
		t.Fatalf("되돌리지 않음: %s", b)
	}
}

// Podman: 컨테이너의 엔진을 프로젝트가 기억하고, compose를 그 명령으로 부른다.
func TestPodmanProjectUsesPodmanCompose(t *testing.T) {
	lbl := func(engine, project string) ContainerLabels {
		return ContainerLabels{Name: project + "-app-1", State: "running", Engine: engine, Labels: map[string]string{
			"com.docker.compose.project": project, "com.docker.compose.service": "app",
			"com.docker.compose.project.working_dir": "/srv/" + project, "com.docker.compose.project.config_files": "/srv/" + project + "/compose.yml"}}
	}
	ps := Projects([]ContainerLabels{lbl("podman", "blog"), lbl("docker", "wiki"), lbl("", "old")})
	engines := map[string]string{}
	for _, p := range ps {
		engines[p.Name] = p.Bin()
	}
	if engines["blog"] != "podman" || engines["wiki"] != "docker" || engines["old"] != "docker" {
		t.Fatalf("%v", engines)
	}
	var called string
	run := func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		called = name + " " + strings.Join(args[:1], " ")
		return []byte("unrecognized arguments: --format"), errors.New("exit status 2")
	}
	_, err := Config(context.Background(), run, ps[0])
	if called != "podman compose" || err == nil || !strings.Contains(err.Error(), "docker-compose를 쓰게") {
		t.Fatalf("%q %v", called, err)
	}
}

// 계정 앱: 이름은 "<계정>.<앱>."으로, 파일은 그 계정 권한으로 (심볼릭 링크 거부), 배포는 자기 이름 값만,
// 덮어쓰기 파일은 그 계정의 /run/user/<uid>/douve에 두고 끝나면 지운다.
// (root가 아니면 계정 = 자기 자신이라 systemd-run 없이 같은 스크립트를 직접 돌린다)
func TestOwnerAppImportAndDeploy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root가 아닌 계정에서 시험")
	}
	me, _ := user.Current()
	if !ValidOwner(me.Username) {
		t.Skip("계정 이름이 규칙 밖")
	}
	if _, err := os.Stat("/run/user/" + me.Uid); err != nil {
		t.Skip("/run/user/<uid> 없음")
	}
	real := composeRunner(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services:\n  db:\n    image: mariadb\n    environment:\n      MYSQL_ROOT_PASSWORD: rootpw1234\n"), 0o640)
	p := Project{Name: "t1", Dir: dir, Files: []string{filepath.Join(dir, "compose.yml")}, Owner: me.Username}
	ctx := context.Background()
	env, err := Config(ctx, real, p)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := Scan(p, env)
	if len(fs) != 1 || fs[0].Name != me.Username+".t1.mysql_root_password" {
		t.Fatalf("이름: %+v", fs)
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	res, err := Import(ctx, real, p, 7, priv.PublicKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "compose.yml"))
	st, _ := os.Stat(filepath.Join(dir, "compose.yml"))
	if !strings.Contains(string(b), "douve:"+me.Username+".t1.mysql_root_password") || st.Mode().Perm() != 0o640 || res.Secrets[0].Name != fs[0].Name {
		t.Fatalf("옮기기: %s %v %+v", b, st.Mode(), res)
	}
	boxes := map[string]string{res.Secrets[0].Name: res.Secrets[0].Box}

	// 배포: 덮어쓰기 파일은 계정 런타임 폴더에, up 때 있고 끝나면 없다
	var overridePath string
	fake := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "-d" {
			for i, a := range args {
				if a == "-f" && isOverride(args[i+1], RuntimeDir) {
					overridePath = args[i+1]
				}
			}
			if _, err := os.Stat(overridePath); err != nil {
				return nil, fmt.Errorf("up 때 덮어쓰기 파일 없음: %q", overridePath)
			}
			return []byte("ok"), nil
		}
		return real(ctx, stdin, name, args...)
	}
	if _, err := Deploy(ctx, fake, p, 7, priv, boxes, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(overridePath, "/run/user/"+me.Uid+"/douve/override-") {
		t.Fatalf("덮어쓰기 위치: %q", overridePath)
	}
	if _, err := os.Stat(overridePath); !os.IsNotExist(err) {
		t.Fatal("덮어쓰기 파일이 남음")
	}

	// 남의 이름(다른 계정·root 앱의 값)을 compose 파일에 적으면 배포 거부
	os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services:\n  db:\n    image: mariadb\n    environment:\n      X: douve:root-app.secret\n"), 0o640)
	_, err = Deploy(ctx, fake, p, 7, priv, map[string]string{"root-app.secret": res.Secrets[0].Box}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "root-app.secret") {
		t.Fatalf("남의 값: %v", err)
	}

	// 심볼릭 링크 파일은 읽지도 쓰지도 않는다
	target := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(target, []byte("MYSQL_ROOT_PASSWORD: rootpw1234\n"), 0o600)
	link := filepath.Join(dir, "linked.env")
	os.Symlink(target, link)
	if _, _, err := p.read(link); err == nil {
		t.Fatal("심볼릭 링크를 읽음")
	}
	// 다른 계정 이름으로는 (root가 아니면) 아무것도 하지 않는다
	other := p
	other.Owner = "someone-else"
	if _, _, err := other.read(filepath.Join(dir, "compose.yml")); err == nil {
		t.Fatal("다른 계정으로 읽음")
	}
}

func TestFindByOwnerAndAppTarget(t *testing.T) {
	ps := []Project{{Name: "blog"}, {Name: "blog", Owner: "alice"}}
	if p, err := Find(ps, "blog", "alice"); err != nil || p.Owner != "alice" {
		t.Fatal(p, err)
	}
	if p, err := Find(ps, "blog", ""); err != nil || p.Owner != "" {
		t.Fatal(p, err)
	}
	if _, err := Find(ps, "blog", "bob"); err == nil {
		t.Fatal("없는 계정 앱")
	}
	if (Project{Owner: "alice"}).AllowedSecret("alice2.x") || !(Project{Owner: "alice"}).AllowedSecret("alice.x") || !(Project{}).AllowedSecret("any") {
		t.Fatal("이름 범위")
	}
}

func TestUserCommandAsRoot(t *testing.T) {
	n, a := userCommandFor(true, "alice", "podman", []string{"compose", "up", "-d"})
	if n != "systemd-run" || strings.Join(a, " ") != "--machine=alice@ --user --pipe --wait --quiet --collect -- podman compose up -d" {
		t.Fatal(n, a)
	}
	if n, a := userCommandFor(false, "alice", "podman", []string{"ps"}); n != "podman" || len(a) != 1 {
		t.Fatal(n, a)
	}
}

// podman compose의 안내문(표준 오류, 색상 코드)이 JSON 앞뒤에 섞여도 읽는다 (11-30 운영: "invalid character '\x1b'").
func TestConfigIgnoresPodmanBanner(t *testing.T) {
	out := "\x1b[4m>>>> Executing external compose provider \"/usr/libexec/docker/cli-plugins/docker-compose\". Please see podman-compose(1) for how to disable this message. <<<<\n\n\x1b[0m" +
		`{"name":"nextcloud","services":{"db":{"environment":{"MYSQL_PASSWORD":"douve:nextcloud.mysql_password"}}}}` + "\n\x1b[0m\n"
	run := func(context.Context, []byte, string, ...string) ([]byte, error) { return []byte(out), nil }
	env, err := Config(context.Background(), run, Project{Name: "nextcloud", Engine: "podman", Files: []string{"/x/compose.yml"}})
	if err != nil || env["db"]["MYSQL_PASSWORD"] != "douve:nextcloud.mysql_password" {
		t.Fatalf("%v %v", env, err)
	}
}
