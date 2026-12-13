package apps

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/5sick/douve/internal/vault"
)

// RuntimeDir는 배포 때 잠깐 쓰는 덮어쓰기 파일 위치다 (메모리 디스크, root만).
const RuntimeDir = "/run/douve-agent/apps"

// DeployResult는 배포 결과다.
type DeployResult struct {
	Secrets []string `json:"secrets"` // 넣은 보관함 값 이름
	Output  string   `json:"output"`  // docker compose up 출력 끝부분
}

// Deploy는 `douve:<이름>`을 보관함 값으로 채워 `docker compose up -d`를 실행한다.
// boxes는 이름 → 암호문(Hub가 보관한 것). 덮어쓰기 파일은 실행이 끝나면 지운다.
func Deploy(ctx context.Context, run Runner, p Project, nodeID int64, key *ecdh.PrivateKey, boxes map[string]string, runtimeDir string) (*DeployResult, error) {
	// 지난 배포의 덮어쓰기 파일이 남아 있으면 빼고 시작한다 (라벨에서 온 목록일 수 있다)
	files := p.Files[:0:0]
	for _, f := range p.Files {
		if !isOverride(f, runtimeDir) {
			files = append(files, f)
		}
	}
	p.Files = files
	if p.Owner != "" && !ValidOwner(p.Owner) {
		return nil, errors.New("잘못된 계정 이름")
	}
	if p.Kind == "quadlet" {
		return quadletDeploy(ctx, run, p, nodeID, key, boxes)
	}
	env, err := Config(ctx, run, p)
	if err != nil {
		return nil, err
	}
	override := map[string]map[string]string{} // 서비스 → 환경변수
	var forbidden []string
	used := map[string]bool{}
	var missing []string
	opened := map[string]string{}
	var openErr error
	lookup := func(name string) (string, bool) {
		if v, ok := opened[name]; ok {
			return v, true
		}
		if !p.AllowedSecret(name) { // 계정 앱은 자기 이름의 값만 (남의 값을 compose 파일에 적어 빼 가지 못하게)
			if !contains(forbidden, name) {
				forbidden = append(forbidden, name)
			}
			return "", true
		}
		enc, ok := boxes[name]
		if !ok {
			return "", false
		}
		box, err := vault.Decode(enc)
		if err == nil {
			var pt []byte
			if pt, err = vault.Open(key, box, vault.SecretAAD(nodeID, name)); err == nil {
				opened[name] = string(pt)
				used[name] = true
				return string(pt), true
			}
		}
		if openErr == nil {
			openErr = fmt.Errorf("%s: %v", name, err)
		}
		return "", true // 없는 값이 아니라 풀 수 없는 값 (아래에서 오류)
	}
	for svc, vars := range env {
		for k, v := range vars {
			if len(Refs(v)) == 0 {
				continue
			}
			filled, miss := Fill(v, lookup)
			for _, n := range miss {
				if !contains(missing, n) {
					missing = append(missing, n)
				}
			}
			if override[svc] == nil {
				override[svc] = map[string]string{}
			}
			// compose는 모든 파일에서 $를 치환하므로 값의 $는 $$로
			override[svc][k] = strings.ReplaceAll(filled, "$", "$$")
		}
	}
	if len(forbidden) > 0 {
		sort.Strings(forbidden)
		return nil, fmt.Errorf("계정 앱(%s)은 %s.으로 시작하는 보관함 값만 쓸 수 있습니다: %s", p.Owner, p.Owner, strings.Join(forbidden, ", "))
	}
	if openErr != nil {
		return nil, openErr
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("보관함에 없는 값: %s", strings.Join(missing, ", "))
	}
	args := composeArgs(p)
	if len(used) > 0 {
		b, err := overrideJSON(override)
		if err != nil {
			return nil, err
		}
		file, remove, err := p.writeOverrideFile(runtimeDir, b)
		if err != nil {
			return nil, err
		}
		defer remove()
		args = append(args, "-f", file)
	}
	args = append(args, "up", "-d")
	out, err := p.runner(run)(ctx, nil, p.Bin(), args...)
	res := &DeployResult{Secrets: []string{}, Output: tail(string(out), 1500)}
	for n := range used {
		res.Secrets = append(res.Secrets, n)
	}
	sort.Strings(res.Secrets)
	if err != nil {
		return res, fmt.Errorf("%s compose up 실패: %v %s", p.Bin(), err, lastLines(string(out), 3))
	}
	return res, nil
}

// writeOverride는 서비스별 environment만 담은 compose 덮어쓰기 파일을 만든다 (JSON도 YAML이다).
func overrideJSON(ov map[string]map[string]string) ([]byte, error) {
	doc := map[string]map[string]map[string]map[string]string{"services": {}}
	for svc, env := range ov {
		doc["services"][svc] = map[string]map[string]string{"environment": env}
	}
	return json.Marshal(doc)
}

func writeOverrideBytes(dir string, b []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	file := filepath.Join(dir, "override-"+hex.EncodeToString(rnd[:])+".json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return "", err
	}
	return file, nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " / ")
}
