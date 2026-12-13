package apps

import (
	"bufio"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// 멈춘 Quadlet 앱도 목록에 남기기.
//
// Quadlet 컨테이너는 보통 --rm으로 떠서, 유닛이 멈추면 컨테이너가 사라진다. 컨테이너만 보고 앱을 찾으면
// 멈춘 앱이 목록에서 없어진다. 그래서 systemd가 .container 파일에서 만들어 둔 유닛 파일(제너레이터 폴더)도 본다:
//   root:  /run/systemd/generator/<유닛>.service
//   계정:  /run/user/<uid>/systemd/generator/<유닛>.service
// 유닛 파일의 SourcePath=가 원본 .container 파일이다. 계정 폴더는 그 계정이 쓸 수 있으므로, 거기서 얻은 경로는
// 그 계정 권한으로만 읽고 쓴다 (다른 계정 앱과 같은 길, user.go).

type quadletUnit struct {
	Owner, Unit, Source string
}

// GeneratorRoot는 /run이다. 시험에서 바꾼다. 빈 값이면 찾지 않는다.
var GeneratorRoot = func() string {
	if d := os.Getenv("DOUVE_TEST_GENERATOR"); d != "" {
		return d
	}
	if os.Getenv("DOUVE_TEST_DOCKER_SOCKET") != "" {
		return "" // 가짜 docker로 시험할 때 이 서버의 진짜 유닛은 보지 않는다
	}
	return "/run"
}

// quadletUnits는 제너레이터 폴더에 있는 Quadlet(.container) 유닛이다.
func quadletUnits() []quadletUnit {
	root := GeneratorRoot()
	if root == "" {
		return nil
	}
	out := unitsIn(filepath.Join(root, "systemd", "generator"), "")
	ents, _ := os.ReadDir(filepath.Join(root, "user"))
	for _, e := range ents {
		uid, err := strconv.Atoi(e.Name())
		if err != nil || uid <= 0 {
			continue
		}
		u, err := user.LookupId(e.Name())
		if err != nil || !ValidOwner(u.Username) {
			continue
		}
		out = append(out, unitsIn(filepath.Join(root, "user", e.Name(), "systemd", "generator"), u.Username)...)
	}
	return out
}

func unitsIn(dir, owner string) []quadletUnit {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []quadletUnit
	for _, e := range ents {
		if !e.Type().IsRegular() || !unitRe.MatchString(e.Name()) {
			continue
		}
		if src := sourcePath(filepath.Join(dir, e.Name())); src != "" {
			out = append(out, quadletUnit{Owner: owner, Unit: e.Name(), Source: src})
		}
	}
	return out
}

// sourcePath는 유닛 파일의 SourcePath= 값이다 (.container 파일만, 작은 파일만).
func sourcePath(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > 64<<10 {
		return ""
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "SourcePath=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if filepath.IsAbs(v) && strings.HasSuffix(v, ".container") && !strings.ContainsAny(v, "\x00") {
			return filepath.Clean(v)
		}
		return ""
	}
	return ""
}
