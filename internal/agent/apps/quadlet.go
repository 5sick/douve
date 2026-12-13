package apps

// Quadlet 앱: Podman의 .container 파일로 띄운 서비스 (docs/podman.md "Quadlet 앱").
//
// compose 라벨이 없고 PODMAN_SYSTEMD_UNIT 라벨이 있는 컨테이너가 대상이다. 앱 이름은 유닛 이름(.service 앞),
// 원본은 systemd가 기록한 SourcePath(.container 파일). 보관함 값은 덮어쓰기 파일 대신 Podman secret으로 넣는다:
//   Environment=KEY=평문  →  Secret=douve-<보관함 이름>,type=env,target=KEY
// 계정 앱이면 파일·명령은 모두 그 계정 권한으로 (user.go).

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/5sick/douve/internal/vault"
)

// QuadletSecretPrefix는 Douve가 만드는 Podman secret 이름의 앞부분이다.
const QuadletSecretPrefix = "douve-"

var unitRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,120}\.service$`)

// QuadletProjects는 Quadlet으로 띄운 컨테이너를 앱으로 묶는다. 원본 파일은 systemctl show로 찾는다 (계정 앱은 그 계정으로).
// taken은 이미 있는 compose 앱(계정/이름)이다 — 같은 이름이면 Quadlet 쪽을 뺀다 (서명 대상이 겹치지 않게).
func QuadletProjects(ctx context.Context, run Runner, cs []ContainerLabels, taken []Project) []Project {
	have := map[string]bool{}
	for _, p := range taken {
		have[p.Owner+"/"+p.Name] = true
	}
	by := map[string]*Project{}
	for _, c := range cs {
		unit := c.Labels["PODMAN_SYSTEMD_UNIT"]
		if c.Labels["com.docker.compose.project"] != "" || !unitRe.MatchString(unit) || c.Engine != "podman" ||
			(c.Owner != "" && !ValidOwner(c.Owner)) {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(unit, ".service"))
		key := c.Owner + "/" + name
		if !validProject(name) || have[key] {
			continue
		}
		p := by[key]
		if p == nil {
			p = &Project{Name: name, Engine: "podman", Owner: c.Owner, Kind: "quadlet", Unit: unit}
			by[key] = p
		}
		if !contains(p.Services, name) {
			p.Services = append(p.Services, name)
		}
		p.Total++
		if c.State == "running" {
			p.Running++
		}
	}
	// 멈춘 Quadlet 앱 (컨테이너가 --rm으로 사라짐): 제너레이터 폴더의 유닛에서 (quadlet_units.go)
	srcOf := map[string]string{}
	for _, u := range quadletUnits() {
		name := strings.ToLower(strings.TrimSuffix(u.Unit, ".service"))
		key := u.Owner + "/" + name
		if !validProject(name) || have[key] || (u.Owner != "" && !ValidOwner(u.Owner)) {
			continue
		}
		srcOf[key] = u.Source
		if by[key] == nil {
			by[key] = &Project{Name: name, Engine: "podman", Owner: u.Owner, Kind: "quadlet", Unit: u.Unit, Services: []string{name}}
		}
	}
	out := []Project{}
	for key, p := range by {
		src := srcOf[key]
		if src == "" {
			var err error
			if src, err = p.unitSource(ctx, run); err != nil {
				continue
			}
		}
		p.Files, p.Dir = []string{src}, filepath.Dir(src)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Owner+"/"+out[i].Name < out[j].Owner+"/"+out[j].Name })
	return out
}

func (p Project) systemctl(args ...string) []string {
	if p.Owner != "" {
		return append([]string{"--user"}, args...)
	}
	return args
}

// unitSource는 유닛의 원본 .container 파일이다.
func (p Project) unitSource(ctx context.Context, run Runner) (string, error) {
	out, err := p.runner(run)(ctx, nil, "systemctl", p.systemctl("show", "-p", "SourcePath", "--value", p.Unit)...)
	src := strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(src) || !strings.HasSuffix(src, ".container") || strings.ContainsAny(src, "\n\x00") {
		return "", fmt.Errorf("%s: 원본 .container 파일을 찾지 못함 %q", p.Unit, firstLine(src))
	}
	return filepath.Clean(src), nil
}

// ---- .container 파일 읽기·고치기 ----

type qline struct {
	text    string
	section string
	key     string // Environment, EnvironmentFile, Secret (그 밖은 빈 값)
	value   string
}

func parseQuadlet(data string) []qline {
	var out []qline
	sec := ""
	for _, l := range strings.Split(data, "\n") {
		t := strings.TrimSpace(l)
		q := qline{text: l, section: sec}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			sec = t[1 : len(t)-1]
			q.section = sec
		} else if k, v, ok := strings.Cut(t, "="); ok && sec == "Container" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			k = strings.TrimSpace(k)
			if k == "Environment" || k == "EnvironmentFile" || k == "Secret" {
				q.key, q.value = k, strings.TrimSpace(v)
			}
		}
		out = append(out, q)
	}
	return out
}

// envWords는 systemd Environment= 값을 KEY=VALUE 낱말로 나눈다 (따옴표·역슬래시).
func envWords(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	in, quote, inWord := false, byte(0), false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && i+1 < len(s) && (in || s[i+1] == ' ' || s[i+1] == '\t' || s[i+1] == '\\' || s[i+1] == '"' || s[i+1] == '\''):
			i++
			cur.WriteByte(s[i])
			inWord = true
		case in && ch == quote:
			in = false
		case !in && (ch == '"' || ch == '\''):
			in, quote, inWord = true, ch, true
		case !in && (ch == ' ' || ch == '\t'):
			if inWord {
				out = append(out, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	if in {
		return nil, errors.New("따옴표가 닫히지 않음")
	}
	if inWord {
		out = append(out, cur.String())
	}
	return out, nil
}

func quoteEnv(pair string) string {
	if !strings.ContainsAny(pair, " \t\"'\\") {
		return pair
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(pair) + `"`
}

type quadletSecret struct{ name, target string }

func parseSecret(v string) (quadletSecret, bool) {
	parts := strings.Split(v, ",")
	s := quadletSecret{name: parts[0]}
	typ := "mount"
	for _, kv := range parts[1:] {
		k, val, _ := strings.Cut(kv, "=")
		switch k {
		case "type":
			typ = val
		case "target":
			s.target = val
		}
	}
	return s, typ == "env" && s.target != ""
}

// envFilePath: EnvironmentFile= 값 (앞의 -는 "없어도 됨"). 상대 경로는 .container 파일 기준.
func envFilePath(src, v string) string {
	v = strings.TrimPrefix(v, "-")
	if !filepath.IsAbs(v) {
		v = filepath.Join(filepath.Dir(src), v)
	}
	return filepath.Clean(v)
}

// quadletEnv는 Quadlet 앱의 환경변수다. 보관함 secret(Secret=douve-<이름>,type=env)은 "douve:<이름>"으로 보여
// compose 앱과 같은 찾기(Scan)를 쓴다.
func quadletEnv(p Project) (Env, error) {
	if len(p.Files) != 1 || len(p.Services) != 1 {
		return nil, errors.New("Quadlet 앱 정보가 이상합니다")
	}
	src, svc := p.Files[0], p.Services[0]
	b, _, err := p.read(src)
	if err != nil {
		return nil, fmt.Errorf("%s 읽기 실패: %v", src, err)
	}
	vars := map[string]string{}
	for _, l := range parseQuadlet(string(b)) {
		switch l.key {
		case "EnvironmentFile":
			fb, _, err := p.read(envFilePath(src, l.value))
			if err != nil {
				continue // "-" 붙은 없어도 되는 파일 등
			}
			for _, el := range strings.Split(string(fb), "\n") {
				el = strings.TrimSpace(el)
				if k, v, ok := strings.Cut(el, "="); ok && !strings.HasPrefix(el, "#") {
					vars[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
				}
			}
		case "Environment":
			words, err := envWords(l.value)
			if err != nil {
				return nil, fmt.Errorf("%s: Environment=: %v", src, err)
			}
			for _, w := range words {
				if k, v, ok := strings.Cut(w, "="); ok {
					vars[k] = v
				}
			}
		case "Secret":
			if s, ok := parseSecret(l.value); ok && strings.HasPrefix(s.name, QuadletSecretPrefix) {
				vars[s.target] = RefPrefix + strings.TrimPrefix(s.name, QuadletSecretPrefix)
			}
		}
	}
	return Env{svc: vars}, nil
}

// quadletImport: 평문 → 보관함 + Podman secret + 파일의 Secret= 줄. 유닛은 다시 시작하지 않는다.
func quadletImport(ctx context.Context, run Runner, p Project, nodeID int64, pub *ecdh.PublicKey, keys []string) (*ImportResult, error) {
	env, err := quadletEnv(p)
	if err != nil {
		return nil, err
	}
	findings, plans := Scan(p, env)
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	res := &ImportResult{Secrets: []Imported{}, Files: []string{}, Copies: []string{}}
	move := map[string]string{} // 변수 → 보관함 이름
	values := map[string]string{}
	var urls []string
	for _, f := range findings {
		if f.Managed || (len(want) > 0 && !want[f.Key]) {
			continue
		}
		pl, ok := plans[f.Key]
		if !ok {
			continue
		}
		if f.Why == "url" {
			urls = append(urls, f.Key)
			continue
		}
		if !p.AllowedSecret(pl.name) {
			return nil, fmt.Errorf("%s: 계정 앱은 %s.으로 시작하는 이름만", pl.name, p.Owner)
		}
		move[f.Key], values[pl.name] = pl.name, pl.secret
		box, err := vault.Seal(pub, []byte(pl.secret), vault.SecretAAD(nodeID, pl.name))
		if err != nil {
			return nil, err
		}
		res.Secrets = append(res.Secrets, Imported{Name: pl.name, Key: f.Key, Services: f.Services, Box: vault.Encode(box)})
	}
	if len(move) == 0 {
		if len(urls) > 0 {
			return nil, fmt.Errorf("Quadlet 앱은 URL 안 비밀번호를 옮길 수 없습니다 (값 전체를 따로 두세요): %s", strings.Join(urls, ", "))
		}
		return nil, errors.New("옮길 비밀값이 없습니다")
	}
	// Podman secret 먼저 (파일을 바꾼 뒤 유닛이 다시 시작돼도 값이 있게)
	if err := p.putSecrets(ctx, run, values); err != nil {
		return nil, err
	}
	changed, err := p.rewriteQuadlet(move)
	if err != nil {
		return nil, err
	}
	res.Files = changed
	if _, err := p.runner(run)(ctx, nil, "systemctl", p.systemctl("daemon-reload")...); err != nil {
		return res, fmt.Errorf("파일은 바꿨지만 daemon-reload 실패: %v", err)
	}
	// 확인: 다시 읽으면 옮긴 변수는 모두 보관함 값
	after, err := quadletEnv(p)
	if err != nil {
		return res, err
	}
	for k, name := range move {
		if after[p.Services[0]][k] != RefPrefix+name {
			return res, fmt.Errorf("%s: 바꾼 뒤에도 평문이 남아 있습니다", k)
		}
	}
	return res, nil
}

// putSecrets는 Podman secret을 만들거나 바꾼다 (값은 표준 입력으로 — 명령줄에 남지 않게).
func (p Project) putSecrets(ctx context.Context, run Runner, values map[string]string) error {
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !ValidName(n) {
			return fmt.Errorf("잘못된 보관함 이름: %s", n)
		}
		if out, err := p.runner(run)(ctx, []byte(values[n]), "podman", "secret", "create", "--replace", QuadletSecretPrefix+n, "-"); err != nil {
			return fmt.Errorf("podman secret %s: %v %s", n, err, firstLine(string(out)))
		}
	}
	return nil
}

// rewriteQuadlet은 move(변수 → 보관함 이름)의 평문을 지우고 Secret= 줄을 더한다. 바꾼 파일 목록.
func (p Project) rewriteQuadlet(move map[string]string) ([]string, error) {
	src := p.Files[0]
	b, perm, err := p.read(src)
	if err != nil {
		return nil, err
	}
	lines := parseQuadlet(string(b))
	var out []string
	var changed []string
	type orig struct {
		path string
		data []byte
		perm uint32
	}
	var done []orig
	restore := func() {
		for _, o := range done {
			_ = p.write(o.path, o.data, fsMode(o.perm))
		}
	}
	added := false
	keys := make([]string, 0, len(move))
	for k := range move {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	secretLines := []string{}
	for _, k := range keys {
		secretLines = append(secretLines, "Secret="+QuadletSecretPrefix+move[k]+",type=env,target="+k)
	}
	for i, l := range lines {
		switch l.key {
		case "Environment":
			words, err := envWords(l.value)
			if err != nil {
				return nil, err
			}
			var keep []string
			for _, w := range words {
				if k, _, _ := strings.Cut(w, "="); move[k] != "" {
					continue
				}
				keep = append(keep, quoteEnv(w))
			}
			if len(keep) == len(words) {
				out = append(out, l.text)
			} else if len(keep) > 0 {
				out = append(out, "Environment="+strings.Join(keep, " "))
			}
		case "EnvironmentFile":
			out = append(out, l.text)
			path := envFilePath(src, l.value)
			fb, fperm, err := p.read(path)
			if err != nil {
				continue
			}
			var kept []string
			n := 0
			for _, el := range strings.Split(string(fb), "\n") {
				if k, _, ok := strings.Cut(strings.TrimSpace(el), "="); ok && move[strings.TrimSpace(k)] != "" {
					n++
					continue
				}
				kept = append(kept, el)
			}
			if n > 0 {
				if err := p.write(path, []byte(strings.Join(kept, "\n")), fperm); err != nil {
					restore()
					return nil, fmt.Errorf("%s 쓰기 실패: %v", path, err)
				}
				done = append(done, orig{path, fb, uint32(fperm)})
				changed = append(changed, path)
			}
		default:
			out = append(out, l.text)
		}
		// [Container] 머리 바로 다음에 Secret= 줄
		if !added && l.key == "" && strings.TrimSpace(l.text) == "[Container]" && i == indexOfHeader(lines) {
			out = append(out, secretLines...)
			added = true
		}
	}
	if !added {
		restore()
		return nil, errors.New("[Container] 부분을 찾지 못함")
	}
	if err := p.write(src, []byte(strings.Join(out, "\n")), perm); err != nil {
		restore()
		return nil, fmt.Errorf("%s 쓰기 실패: %v", src, err)
	}
	return append([]string{src}, changed...), nil
}

func fsMode(m uint32) os.FileMode { return os.FileMode(m).Perm() }

func indexOfHeader(lines []qline) int {
	for i, l := range lines {
		if strings.TrimSpace(l.text) == "[Container]" {
			return i
		}
	}
	return -1
}

// quadletDeploy: 보관함 값으로 Podman secret을 갱신하고 유닛을 다시 시작한다.
func quadletDeploy(ctx context.Context, run Runner, p Project, nodeID int64, key *ecdh.PrivateKey, boxes map[string]string) (*DeployResult, error) {
	env, err := quadletEnv(p)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	var missing, forbidden []string
	for _, v := range env[p.Services[0]] {
		for _, name := range Refs(v) {
			if !p.AllowedSecret(name) {
				forbidden = append(forbidden, name)
				continue
			}
			enc, ok := boxes[name]
			if !ok {
				missing = append(missing, name)
				continue
			}
			box, err := vault.Decode(enc)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", name, err)
			}
			pt, err := vault.Open(key, box, vault.SecretAAD(nodeID, name))
			if err != nil {
				return nil, fmt.Errorf("%s: %v", name, err)
			}
			values[name] = string(pt)
		}
	}
	if len(forbidden) > 0 {
		sort.Strings(forbidden)
		return nil, fmt.Errorf("계정 앱(%s)은 %s.으로 시작하는 보관함 값만 쓸 수 있습니다: %s", p.Owner, p.Owner, strings.Join(forbidden, ", "))
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("보관함에 없는 값: %s", strings.Join(missing, ", "))
	}
	if err := p.putSecrets(ctx, run, values); err != nil {
		return nil, err
	}
	r := p.runner(run)
	if out, err := r(ctx, nil, "systemctl", p.systemctl("daemon-reload")...); err != nil {
		return nil, fmt.Errorf("daemon-reload 실패: %v %s", err, firstLine(string(out)))
	}
	out, err := r(ctx, nil, "systemctl", p.systemctl("restart", p.Unit)...)
	res := &DeployResult{Secrets: []string{}, Output: tail(string(out), 1500)}
	for n := range values {
		res.Secrets = append(res.Secrets, n)
	}
	sort.Strings(res.Secrets)
	if err != nil {
		return res, fmt.Errorf("%s 다시 시작 실패: %v %s", p.Unit, err, lastLines(string(out), 3))
	}
	return res, nil
}
