package update

import (
	"bufio"
	"os"
	"strings"

	"github.com/5sick/douve/internal/sign"
)

// ReleaseKeys는 공식 릴리스 서명 공개키다 (sign.OfficialReleaseKeys, Hub와 함께 쓴다).
var ReleaseKeys = sign.OfficialReleaseKeys

// TrustedKeysFile은 직접 빌드한 Agent를 쓸 때 추가로 믿을 공개키 목록 (설정 디렉터리, 한 줄에 하나).
const TrustedKeysFile = "trusted-keys"

// TrustedKeys는 공식 키 + 설정 디렉터리의 trusted-keys 파일에 적힌 키.
// 파일은 root만 쓸 수 있는 설정 디렉터리에 있어 Hub가 바꿀 수 없다.
func TrustedKeys(path string) []sign.PublicKey {
	var out []sign.PublicKey
	for _, k := range ReleaseKeys {
		if p, err := sign.ParsePublicKey(k); err == nil {
			out = append(out, p)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "untrusted comment:") {
			continue
		}
		if p, err := sign.ParsePublicKey(line); err == nil {
			out = append(out, p)
		}
	}
	return out
}
