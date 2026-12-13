package cluster

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Release는 Hub가 배포하는 Agent 릴리스다 (agent_dir의 VERSION + SHA256SUMS). 접속한 Agent의 버전이
// 다르면 Hub가 업데이트를 지시한다.
type Release struct {
	Version   string
	SHA256    map[string]string // arch(amd64/arm64) → 체크섬
	Sums      string            // SHA256SUMS 원문 (서명 대상)
	Signature string            // SHA256SUMS.minisig (없으면 빈 값 → Agent가 업데이트 거부)
}

var sumLine = regexp.MustCompile(`^([0-9a-f]{64})\s+\*?douve-agent-linux-(amd64|arm64)\s*$`)

// LoadRelease는 릴리스가 없거나 형식이 틀리면 nil.
func LoadRelease(dir string) *Release {
	v, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil {
		return nil
	}
	line, _, _ := strings.Cut(string(v), "\n")
	r := &Release{Version: strings.TrimRight(line, " \t\r\n\v\f"), SHA256: map[string]string{}}
	if r.Version == "" || len(r.Version) > 64 {
		return nil
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	sig, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS.minisig"))
	r.Sums, r.Signature = string(sums), string(sig)
	for _, l := range strings.Split(r.Sums, "\n") {
		if m := sumLine.FindStringSubmatch(l); m != nil {
			r.SHA256[m[2]] = m[1]
		}
	}
	if len(r.SHA256) == 0 {
		return nil
	}
	return r
}
