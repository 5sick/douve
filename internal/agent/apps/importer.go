package apps

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/5sick/douve/internal/vault"
)

// Imported는 보관함으로 옮긴 값 하나다 (Box는 이 서버 보관함 키로 암호화한 값).
type Imported struct {
	Name     string   `json:"name"`
	Key      string   `json:"key"`
	Services []string `json:"services"`
	Box      string   `json:"box"`
}

// ImportResult는 가져오기 결과다.
type ImportResult struct {
	Secrets []Imported `json:"secrets"`
	Files   []string   `json:"files"`  // 값을 바꾼 파일
	Copies  []string   `json:"copies"` // 평문 사본이 남은 파일 (사람이 지워야 함)
}

type item struct {
	key, value, replace string
}

// Import는 keys(비어 있으면 찾은 것 전부)를 보관함으로 옮긴다.
func Import(ctx context.Context, run Runner, p Project, nodeID int64, pub *ecdh.PublicKey, keys []string) (*ImportResult, error) {
	if p.Owner != "" && !ValidOwner(p.Owner) {
		return nil, errors.New("잘못된 계정 이름")
	}
	if p.Kind == "quadlet" {
		return quadletImport(ctx, run, p, nodeID, pub, keys)
	}
	env, err := Config(ctx, run, p)
	if err != nil {
		return nil, err
	}
	findings, plans := Scan(p, env)
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	res := &ImportResult{Secrets: []Imported{}, Files: []string{}, Copies: []string{}}
	items := map[string]item{}
	sealed := map[string]int{} // 이름 → res.Secrets 위치 (같은 값을 여러 변수가 쓰면 하나)
	copies := map[string]bool{}
	for _, f := range findings {
		if f.Managed || (len(want) > 0 && !want[f.Key]) {
			continue
		}
		if f.Conflict {
			return nil, fmt.Errorf("%s: 서비스마다 값이 달라 하나로 옮길 수 없습니다 (먼저 값을 맞추세요)", f.Key)
		}
		pl, ok := plans[f.Key]
		if !ok {
			continue
		}
		items[f.Key] = item{key: f.Key, value: pl.value, replace: pl.replace}
		if i, ok := sealed[pl.name]; ok {
			res.Secrets[i].Services = mergeSorted(res.Secrets[i].Services, f.Services)
		} else {
			box, err := vault.Seal(pub, []byte(pl.secret), vault.SecretAAD(nodeID, pl.name))
			if err != nil {
				return nil, err
			}
			sealed[pl.name] = len(res.Secrets)
			res.Secrets = append(res.Secrets, Imported{Name: pl.name, Key: f.Key, Services: f.Services, Box: vault.Encode(box)})
		}
		for _, c := range f.Copies {
			copies[c] = true
		}
	}
	if len(items) == 0 {
		return nil, errors.New("옮길 비밀값이 없습니다")
	}
	// 파일 바꾸기 (원본은 메모리에만 두고, 확인에 실패하면 되돌린다)
	type orig struct {
		path string
		data []byte
		perm os.FileMode
	}
	var changed []orig
	restore := func() {
		for _, o := range changed {
			_ = p.write(o.path, o.data, o.perm)
		}
	}
	for _, path := range SourceFiles(p) {
		b, perm, err := p.read(path)
		if err != nil {
			continue
		}
		nb, n := rewrite(string(b), items)
		if n == 0 {
			continue
		}
		if err := p.write(path, []byte(nb), perm); err != nil {
			restore()
			return nil, fmt.Errorf("%s 쓰기 실패: %v", path, err)
		}
		changed = append(changed, orig{path, b, perm})
		res.Files = append(res.Files, path)
	}
	if len(changed) == 0 {
		return nil, errors.New("값이 적힌 줄을 찾지 못했습니다 (compose 파일·.env·env_file 밖에서 정해진 값일 수 있습니다)")
	}
	// 확인: compose가 다시 읽었을 때 모든 서비스에서 참조로 바뀌었는가
	after, err := Config(ctx, run, p)
	if err != nil {
		restore()
		return nil, fmt.Errorf("바꾼 설정을 compose가 읽지 못해 되돌렸습니다: %v", err)
	}
	for _, f := range findings {
		it, ok := items[f.Key]
		if !ok {
			continue
		}
		for _, svc := range f.Services {
			if after[svc][f.Key] != it.replace {
				restore()
				return nil, fmt.Errorf("%s(%s)가 바뀌지 않아 되돌렸습니다 (다른 곳에서 값이 정해짐)", f.Key, svc)
			}
		}
	}
	for c := range copies {
		res.Copies = append(res.Copies, c)
	}
	sort.Strings(res.Copies)
	return res, nil
}

var (
	// KEY=value, export KEY=value, - KEY=value, - "KEY=value"
	envLineRe = regexp.MustCompile(`^(\s*(?:-\s*)?(?:export\s+)?(["']?))([A-Za-z_][A-Za-z0-9_.]*)(=)(.*)$`)
	// KEY: value, "KEY": value
	mapLineRe = regexp.MustCompile(`^(\s*(["']?))([A-Za-z_][A-Za-z0-9_.]*)(["']?\s*:[ \t]+)(.*)$`)
)

// rewrite는 값이 정확히 같은 줄만 `douve:<이름>`으로 바꾼다. 따옴표·주석은 그대로 둔다.
func rewrite(text string, items map[string]item) (string, int) {
	lines := strings.Split(text, "\n")
	n := 0
	for i, l := range lines {
		cr := strings.HasSuffix(l, "\r")
		l = strings.TrimSuffix(l, "\r")
		var m []string
		if m = envLineRe.FindStringSubmatch(l); m == nil {
			m = mapLineRe.FindStringSubmatch(l)
		}
		if m == nil {
			continue
		}
		prefix, outerQ, key, sep, rest := m[1], m[2], m[3], m[4], m[5]
		it, ok := items[key]
		if !ok {
			continue
		}
		val, q, tail, ok := splitValue(rest, outerQ)
		// compose 파일·.env는 $를 치환하므로 값의 $는 파일에 $$로 적혀 있을 수 있다
		if !ok || (val != it.value && val != strings.ReplaceAll(it.value, "$", "$$")) {
			continue
		}
		nl := prefix + key + sep + q + it.replace + q + tail
		if cr {
			nl += "\r"
		}
		lines[i] = nl
		n++
	}
	return strings.Join(lines, "\n"), n
}

// splitValue는 줄의 값 부분에서 따옴표·뒤 주석을 떼어 낸다. outerQ는 `- "KEY=value"`처럼 줄 전체를
// 감싼 따옴표다.
func splitValue(rest, outerQ string) (val, q, tail string, ok bool) {
	r := strings.TrimRight(rest, " \t")
	trail := rest[len(r):]
	if outerQ != "" {
		if !strings.HasSuffix(r, outerQ) {
			return "", "", "", false
		}
		return r[:len(r)-1], "", outerQ + trail, true
	}
	if len(r) >= 2 && (r[0] == '"' || r[0] == '\'') {
		end := strings.IndexByte(r[1:], r[0])
		if end < 0 {
			return "", "", "", false
		}
		inner := r[1 : 1+end]
		after := r[2+end:]
		if strings.TrimSpace(after) != "" && !strings.HasPrefix(strings.TrimSpace(after), "#") {
			return "", "", "", false
		}
		return inner, string(r[0]), after + trail, true
	}
	// 따옴표 없음: ` #` 뒤는 주석
	if i := strings.Index(r, " #"); i >= 0 {
		return strings.TrimRight(r[:i], " \t"), "", r[len(strings.TrimRight(r[:i], " \t")):] + trail, true
	}
	return r, "", trail, true
}

func mergeSorted(a, b []string) []string {
	out := append([]string{}, a...)
	for _, x := range b {
		if !contains(out, x) {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// writeLike는 원래 파일의 권한·소유자를 유지한 채 바꾼다 (같은 폴더의 임시 파일 → rename). root 앱용.
func writeLike(path string, data []byte, perm os.FileMode) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".douve-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, perm)
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(tmp, int(sys.Uid), int(sys.Gid))
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
