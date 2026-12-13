// Package apps는 서버의 docker compose 앱을 찾고, 설정에 평문으로 든 비밀값을 보관함으로 옮기고,
// 보관함 값을 넣어 다시 배포한다.
//
//   - 찾기(Scan): 컨테이너의 compose 라벨로 프로젝트를 찾고, `docker compose config`로 서비스별 최종
//     환경변수(compose.yml 값, .env 치환, env_file 모두 반영)를 읽어 비밀값처럼 보이는 것을 알린다.
//     값 자체는 Hub에 보내지 않는다 (가린 미리보기만).
//   - 가져오기(Import): 그 값을 보관함 키로 암호화해 돌려주고, 원래 파일의 값을 `douve:<이름>`으로 바꾼다.
//     바꾼 뒤 다시 읽어 확인하고, 틀리면 원래대로 되돌린다.
//   - 배포(Deploy): `douve:<이름>`을 보관함 값으로 채운 덮어쓰기 파일을 메모리 디스크(/run)에 잠깐 만들어
//     `docker compose up -d`를 실행하고 바로 지운다.
//
// 가져오기·배포는 파일을 쓰고 컨테이너를 바꾸므로 사람의 패스키 서명을 Agent가 확인한 뒤, Agent 샌드박스
// 밖(systemd-run)의 `douve-agent app` 도우미가 root로 실행한다.
package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// RefPrefix는 보관함 값을 가리키는 표시다: `MYSQL_PASSWORD: douve:nextcloud.mysql_password`
const RefPrefix = "douve:"

// Project는 compose 프로젝트 하나다 (컨테이너 라벨에서).
type Project struct {
	Name     string   `json:"name"`
	Dir      string   `json:"dir"`
	Files    []string `json:"files"`
	Services []string `json:"services"`
	Running  int      `json:"running"`
	Total    int      `json:"total"`
	Engine   string   `json:"engine,omitempty"` // docker(기본) | podman — compose 명령을 이 엔진으로 부른다
	Owner    string   `json:"owner,omitempty"`  // rootless Podman 앱의 계정 (명령·파일을 이 계정으로)
	Kind     string   `json:"kind,omitempty"`   // compose(기본) | quadlet
	Unit     string   `json:"unit,omitempty"`   // quadlet: systemd 유닛 이름
}

// Bin은 compose를 부를 명령이다 (docker compose · podman compose).
func (p Project) Bin() string {
	if p.Engine == "podman" {
		return "podman"
	}
	return "docker"
}

// ContainerLabels는 컨테이너 하나의 이름·상태·라벨이다 (collect에서 넘겨받는다).
type ContainerLabels struct {
	Name   string
	State  string
	Engine string
	Owner  string // rootless Podman의 계정
	Labels map[string]string
}

// isOverride는 Douve가 배포 때 잠깐 만든 덮어쓰기 파일인지다. compose는 이 파일도 컨테이너 라벨
// (config_files)에 남기는데, 배포가 끝나면 지워지므로 다음 배포에서 다시 넘기면 compose가 실패한다.
// 계정 앱의 덮어쓰기 파일은 /run/user/<uid>/douve/ 아래다.
func isOverride(f, runtimeDir string) bool {
	f = filepath.Clean(f)
	if !strings.HasPrefix(filepath.Base(f), "override-") || !strings.HasSuffix(f, ".json") {
		return false
	}
	dir := filepath.Dir(f)
	return dir == filepath.Clean(runtimeDir) || userOverrideDir.MatchString(dir)
}

var userOverrideDir = regexp.MustCompile(`^/run/user/[0-9]+/douve$`)

// Projects는 컨테이너를 compose 프로젝트별로 묶는다. 라벨이 없거나 경로가 이상한 것은 뺀다.
func Projects(cs []ContainerLabels) []Project {
	by := map[string]*Project{}
	for _, c := range cs {
		name := c.Labels["com.docker.compose.project"]
		dir := c.Labels["com.docker.compose.project.working_dir"]
		if !validProject(name) || !filepath.IsAbs(dir) || (c.Owner != "" && !ValidOwner(c.Owner)) {
			continue
		}
		key := c.Owner + "/" + name // 계정마다 같은 이름의 앱이 따로 있을 수 있다
		p := by[key]
		if p != nil && p.Engine != c.Engine {
			continue // 같은 이름의 프로젝트가 다른 엔진에도 있으면 먼저 찾은 것만 (드묾)
		}
		if p == nil {
			p = &Project{Name: name, Dir: filepath.Clean(dir), Engine: c.Engine, Owner: c.Owner}
			for _, f := range strings.Split(c.Labels["com.docker.compose.project.config_files"], ",") {
				if f = strings.TrimSpace(f); filepath.IsAbs(f) && !isOverride(f, RuntimeDir) {
					p.Files = append(p.Files, filepath.Clean(f))
				}
			}
			by[key] = p
		}
		if s := c.Labels["com.docker.compose.service"]; s != "" && !contains(p.Services, s) {
			p.Services = append(p.Services, s)
		}
		p.Total++
		if c.State == "running" {
			p.Running++
		}
	}
	out := make([]Project, 0, len(by))
	for _, p := range by {
		sort.Strings(p.Services)
		if len(p.Files) > 0 {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Owner < out[j].Owner
	})
	return out
}

var projectRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func validProject(s string) bool { return projectRe.MatchString(s) }

// ValidProject는 compose 프로젝트 이름 규칙이다.
func ValidProject(s string) bool { return validProject(s) }

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// Runner는 명령을 실행한다 (시험에서 바꾼다). stdin이 nil이면 표준 입력 없음.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// Env는 서비스 → 환경변수 이름 → 값이다 (`docker compose config` 결과).
type Env map[string]map[string]string

func composeArgs(p Project, extra ...string) []string {
	args := []string{"compose", "-p", p.Name, "--project-directory", p.Dir}
	for _, f := range p.Files {
		args = append(args, "-f", f)
	}
	return append(args, extra...)
}

// Config는 서비스별 최종 환경변수를 읽는다.
func Config(ctx context.Context, run Runner, p Project) (Env, error) {
	if p.Kind == "quadlet" {
		return quadletEnv(p)
	}
	run = p.runner(run)
	out, err := run(ctx, nil, p.Bin(), composeArgs(p, "config", "--format", "json")...)
	if err != nil {
		hint := ""
		if p.Engine == "podman" {
			// podman compose는 docker-compose가 있으면 그것을, 없으면 podman-compose를 부른다. podman-compose는
			// 설정을 JSON으로 내주지 않아 비밀값 찾기·가져오기·다시 배포를 할 수 없다.
			hint = " (podman compose가 docker-compose를 쓰게 하세요: podman-compose는 설정을 JSON으로 내주지 않습니다)"
		}
		return nil, fmt.Errorf("%s compose config: %v %s%s", p.Bin(), err, firstLine(string(out)), hint)
	}
	var cfg struct {
		Services map[string]struct {
			Environment map[string]*string `json:"environment"`
		} `json:"services"`
	}
	// podman compose는 표준 오류에 안내문(색상 코드 포함)을 찍는다: ">>>> Executing external compose provider …".
	// Runner는 두 출력을 합쳐 주므로 JSON이 시작하는 곳부터 첫 값만 읽는다 (뒤에 붙은 것은 무시).
	if i := bytes.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	if err := json.NewDecoder(bytes.NewReader(out)).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s compose config 결과를 읽을 수 없습니다: %v", p.Bin(), err)
	}
	env := Env{}
	for svc, s := range cfg.Services {
		env[svc] = map[string]string{}
		for k, v := range s.Environment {
			if v != nil {
				// config 출력은 다시 compose 파일로 쓸 수 있게 $를 $$로 적는다 → 실제 값으로
				env[svc][k] = strings.ReplaceAll(*v, "$$", "$")
			}
		}
	}
	return env, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// SecretName은 보관함 이름 규칙(소문자·숫자·._-, 64자)에 맞춘 이름이다: nextcloud.mysql_password
func SecretName(project, key string) string {
	n := strings.ToLower(project + "." + key)
	n = regexp.MustCompile(`[^a-z0-9._-]+`).ReplaceAllString(n, "_")
	if len(n) > 64 {
		n = n[:64]
	}
	return n
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidName은 보관함 이름 규칙이다.
func ValidName(s string) bool { return nameRe.MatchString(s) }

var embedRe = regexp.MustCompile(`\{\{douve:([a-z0-9][a-z0-9._-]{0,63})\}\}`)

// Refs는 값이 가리키는 보관함 이름이다: 값 전체가 `douve:<이름>`이거나, 값 안의 `{{douve:<이름>}}` 전부.
func Refs(v string) []string {
	if n, ok := RefName(v); ok {
		return []string{n}
	}
	var out []string
	for _, m := range embedRe.FindAllStringSubmatch(v, -1) {
		if !contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

// Fill은 참조를 값으로 바꾼다. lookup이 false를 돌려준 이름은 missing으로.
func Fill(v string, lookup func(name string) (string, bool)) (out string, missing []string) {
	if n, ok := RefName(v); ok {
		if val, ok := lookup(n); ok {
			return val, nil
		}
		return v, []string{n}
	}
	out = embedRe.ReplaceAllStringFunc(v, func(m string) string {
		n := embedRe.FindStringSubmatch(m)[1]
		val, ok := lookup(n)
		if !ok {
			if !contains(missing, n) {
				missing = append(missing, n)
			}
			return m
		}
		return val
	})
	return out, missing
}

// RefName은 `douve:<이름>` 값에서 이름을 꺼낸다.
func RefName(v string) (string, bool) {
	n, ok := strings.CutPrefix(v, RefPrefix)
	if !ok || !ValidName(n) {
		return "", false
	}
	return n, true
}

// errNoProject는 Hub가 보낸 프로젝트가 이 서버에 없을 때다.
var errNoProject = errors.New("이 서버에 그런 compose 앱이 없습니다")

// Find는 계정·이름으로 프로젝트를 찾는다 (Hub가 보낸 경로를 믿지 않고 이 서버의 컨테이너 라벨에서).
// owner가 비어 있으면 root(Docker·root Podman) 앱이다.
func Find(ps []Project, name, owner string) (Project, error) {
	for _, p := range ps {
		if p.Name == name && p.Owner == owner {
			return p, nil
		}
	}
	return Project{}, errNoProject
}

// readSmall은 작은 일반 파일만 읽는다 (심볼릭 링크·큰 파일은 건너뜀).
func readSmall(path string) ([]byte, os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, nil, errors.New("일반 파일이 아님")
	}
	b, err := os.ReadFile(path)
	return b, st, err
}
