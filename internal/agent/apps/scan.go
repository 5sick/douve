package apps

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Finding은 비밀값으로 보이는 환경변수 하나다. 값은 담지 않는다.
type Finding struct {
	Key      string   `json:"key"`
	Services []string `json:"services"`
	// Name은 가져올 때 쓸 보관함 이름 (이미 보관함 값이면 그 이름)
	Name string `json:"name"`
	// Managed: 이미 `douve:<이름>`으로 바뀌어 있음
	Managed bool `json:"managed"`
	// Why: key(이름이 비밀값 같음) | value(값 모양이 키·토큰) | ref
	Why     string `json:"why"`
	Preview string `json:"preview,omitempty"`
	// Copies는 같은 평문이 남아 있는 다른 파일 (예: .env.bak-…, compose.yml.bak-…)
	Copies []string `json:"copies,omitempty"`
	// Conflict: 서비스마다 값이 달라 하나의 이름으로 옮길 수 없음
	Conflict bool `json:"conflict,omitempty"`
	// Refs는 이 값이 가리키는 보관함 이름 전부 (값 안에 {{douve:이름}}이 여럿일 수 있다)
	Refs []string `json:"refs,omitempty"`
	// Template은 값 안에 참조를 넣은 경우의 모양 (예: postgres://nc:{{douve:nc.db_password}}@db/nc).
	// 비밀값은 들어 있지 않다.
	Template string `json:"template,omitempty"`
}

// plan은 가져오기 때 한 변수를 어떻게 바꿀지다 (Hub에는 보내지 않는다).
type plan struct {
	value   string // 지금 값 (파일에서 찾을 것)
	replace string // 바꿀 값 (douve:이름, 또는 비밀번호 자리만 {{douve:이름}})
	name    string
	secret  string // 보관함에 넣을 값
}

var (
	secretKeyRe = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api_?key|private_?key|access_?key|credential|auth_?key|_pw$|^pw_)`)
	// 이름만 비슷한 설정 (값이 비밀이 아님)
	notSecretKeyRe = regexp.MustCompile(`(?i)(_FILE|_PATH|_URL|_HOST|_PORT|_USER(NAME)?|_ENABLED|_EXPIRES?|_TTL|_LENGTH|_ALGORITHM|_TYPE|_MODE)$`)
	secretValueRe  = regexp.MustCompile(`^(sk-[A-Za-z0-9_-]{16,}|sk-or-v1-[0-9a-f]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|[0-9]{8,10}:[A-Za-z0-9_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)
)

// looksSecret은 이름이나 값 모양으로 비밀값인지 본다. 빈 값·불·숫자·참조는 아니다.
func looksSecret(key, value string) (string, bool) {
	if value == "" || strings.HasPrefix(value, RefPrefix) {
		return "", false
	}
	if secretValueRe.MatchString(value) {
		return "value", true
	}
	if !secretKeyRe.MatchString(key) || notSecretKeyRe.MatchString(key) {
		return "", false
	}
	switch strings.ToLower(value) {
	case "true", "false", "yes", "no", "on", "off", "none", "null", "changeme":
		return "", false
	}
	if len(value) < 4 || isNumber(value) {
		return "", false
	}
	return "key", true
}

func isNumber(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Preview는 무엇인지 알아볼 만큼만 보여 준다: 키·토큰 모양(why=value)은 종류를 알 수 있는 앞 4자,
// 비밀번호처럼 이름으로 찾은 값은 길이만 (값의 일부도 Hub에 남기지 않는다).
func Preview(v, why string) string {
	n := utf8.RuneCountInString(v)
	if why != "value" || n < 12 {
		return "•••• (" + itoa(n) + "자)"
	}
	return string([]rune(v)[:4]) + "… (" + itoa(n) + "자)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// urlRe: scheme://사용자:비밀번호@나머지 — 비밀번호 자리만 보관함으로 옮긴다.
var urlRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://[^:/@\s]+:)([^@\s/]+)(@.+)$`)

// Scan은 서비스별 환경변수에서 비밀값을 찾는다. 같은 변수·같은 값은 하나로 묶고, URL 안의 비밀번호가
// 다른 변수와 같은 값이면 같은 보관함 이름을 쓴다.
// plans에는 변수 이름 → 바꿀 방법(평문 포함)을 담아 돌려준다 (가져오기에서 쓴다. Hub에는 보내지 않는다).
func Scan(p Project, env Env) (findings []Finding, plans map[string]plan) {
	type agg struct {
		f      Finding
		vals   map[string]bool
		val    string
		secret string // url이면 비밀번호 자리, 아니면 값 전체
		prefix string // url: 비밀번호 앞
		suffix string // url: 비밀번호 뒤
	}
	by := map[string]*agg{}
	for svc, vars := range env {
		for k, v := range vars {
			a := by[k]
			if refs := Refs(v); len(refs) > 0 {
				if a == nil {
					a = &agg{f: Finding{Key: k, Name: refs[0], Refs: refs, Why: "ref", Managed: true}, vals: map[string]bool{}}
					if _, whole := RefName(v); !whole {
						a.f.Template = clip(v, 300)
					}
					by[k] = a
				}
				a.f.Services = append(a.f.Services, svc)
				continue
			}
			why, secret, prefix, suffix := "", v, "", ""
			if m := urlRe.FindStringSubmatch(v); m != nil && len(m[2]) >= 4 {
				why, secret, prefix, suffix = "url", m[2], m[1], m[3]
			} else if w, ok := looksSecret(k, v); ok {
				why = w
			} else {
				continue
			}
			if a == nil || a.f.Managed { // 일부 서비스만 바뀐 경우: 아직 평문이 남은 것으로 본다
				svcs := []string(nil)
				if a != nil {
					svcs = a.f.Services
				}
				a = &agg{f: Finding{Key: k, Why: why, Services: svcs}, vals: map[string]bool{}, secret: secret, prefix: prefix, suffix: suffix}
				by[k] = a
			}
			a.f.Services = append(a.f.Services, svc)
			a.vals[v] = true
			a.val = v
		}
	}
	// 이름: 값 전체가 비밀값인 변수 → 프로젝트.변수, URL은 같은 비밀번호를 쓰는 변수가 있으면 그 이름
	nameOf := map[string]string{}
	for _, a := range by {
		if !a.f.Managed && a.f.Why != "url" && len(a.vals) == 1 {
			a.f.Name = SecretName(p.secretBase(), a.f.Key)
			nameOf[a.secret] = a.f.Name
		}
	}
	for _, a := range by {
		if a.f.Managed || a.f.Why != "url" {
			continue
		}
		if n, ok := nameOf[a.secret]; ok {
			a.f.Name = n
		} else {
			a.f.Name = SecretName(p.secretBase(), strings.TrimSuffix(strings.TrimSuffix(a.f.Key, "_URL"), "_URI")+"_password")
		}
	}
	plans = map[string]plan{}
	for _, a := range by {
		sort.Strings(a.f.Services)
		if !a.f.Managed {
			if a.f.Name == "" {
				a.f.Name = SecretName(p.secretBase(), a.f.Key)
			}
			if len(a.vals) > 1 {
				a.f.Conflict = true
			} else if a.f.Why == "url" {
				a.f.Preview = clip(a.prefix+"••••"+a.suffix, 120)
				a.f.Refs = []string{a.f.Name}
				plans[a.f.Key] = plan{value: a.val, replace: a.prefix + "{{" + RefPrefix + a.f.Name + "}}" + a.suffix, name: a.f.Name, secret: a.secret}
			} else {
				a.f.Preview = Preview(a.val, a.f.Why)
				a.f.Refs = []string{a.f.Name}
				plans[a.f.Key] = plan{value: a.val, replace: RefPrefix + a.f.Name, name: a.f.Name, secret: a.val}
			}
		}
		findings = append(findings, a.f)
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Key < findings[j].Key })
	// 평문 사본: 프로젝트 폴더 맨 위의 작은 파일 중 설정 원본이 아닌 것
	sources := SourceFiles(p)
	for i := range findings {
		pl, ok := plans[findings[i].Key]
		if !ok || len(pl.secret) < 6 {
			continue
		}
		findings[i].Copies = copiesOf(p, p.Dir, pl.secret, sources)
	}
	return findings, plans
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// SourceFiles는 가져오기 때 값을 바꿀 파일이다: compose 파일, .env, env_file로 읽는 파일.
func SourceFiles(p Project) []string {
	set := map[string]bool{}
	for _, f := range p.Files {
		set[f] = true
		b, _, err := p.read(f)
		if err != nil {
			continue
		}
		for _, e := range envFileRefs(string(b)) {
			if !filepath.IsAbs(e) {
				e = filepath.Join(filepath.Dir(f), e)
			}
			set[filepath.Clean(e)] = true
		}
	}
	set[filepath.Join(p.Dir, ".env")] = true
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

var (
	envFileOneRe  = regexp.MustCompile(`^\s*env_file:\s*["']?([^"'\s\[\]#]+)["']?\s*(#.*)?$`)
	envFileListRe = regexp.MustCompile(`^\s*-\s*(path:\s*)?["']?([^"'\s#]+)["']?\s*(#.*)?$`)
	envFileKeyRe  = regexp.MustCompile(`^(\s*)env_file:\s*(#.*)?$`)
	listPathRe    = regexp.MustCompile(`^\s*(-\s*)?path:\s*["']?([^"'\s#]+)["']?`)
	envFileFlowRe = regexp.MustCompile(`^\s*env_file:\s*\[([^\]]*)\]`)
)

// envFileRefs는 compose 파일에서 env_file로 읽는 파일을 찾는다 (한 줄 형식·목록 형식).
func envFileRefs(yaml string) []string {
	var out []string
	lines := strings.Split(yaml, "\n")
	for i := 0; i < len(lines); i++ {
		if m := envFileOneRe.FindStringSubmatch(lines[i]); m != nil {
			out = append(out, m[1])
			continue
		}
		if m := envFileFlowRe.FindStringSubmatch(lines[i]); m != nil {
			for _, f := range strings.Split(m[1], ",") {
				if f = strings.Trim(strings.TrimSpace(f), `"'`); f != "" {
					out = append(out, f)
				}
			}
			continue
		}
		m := envFileKeyRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		indent := len(m[1])
		for j := i + 1; j < len(lines); j++ {
			l := lines[j]
			if strings.TrimSpace(l) == "" {
				continue
			}
			if len(l)-len(strings.TrimLeft(l, " ")) <= indent && !strings.HasPrefix(strings.TrimSpace(l), "-") {
				break
			}
			if pm := listPathRe.FindStringSubmatch(l); pm != nil {
				out = append(out, pm[2])
			} else if lm := envFileListRe.FindStringSubmatch(l); lm != nil && lm[1] == "" {
				out = append(out, lm[2])
			}
		}
	}
	return out
}

func copiesOf(p Project, dir, value string, sources []string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		path := filepath.Join(dir, e.Name())
		if e.IsDir() || contains(sources, path) {
			continue
		}
		b, _, err := p.read(path)
		if err == nil && strings.Contains(string(b), value) {
			out = append(out, path)
		}
	}
	return out
}
