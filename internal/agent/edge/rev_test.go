package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 입구 프로세스(douve-edge)에 들어가는 코드. Agent 쪽만 쓰는 파일(edgeproc의 client·role·remote·systemd)은 뺀다.
var revSources = []string{
	"internal/agent/edge/*.go",
	"internal/agent/devnet/*.go",
	"internal/agent/tunnel/*.go",
	"internal/agent/edgeproc/proto.go",
	"internal/agent/edgeproc/process.go",
	"go.mod",
}

func revHash(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", "..")
	var files []string
	for _, pat := range revSources {
		m, err := filepath.Glob(filepath.Join(root, pat))
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: 파일 없음", pat)
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") && filepath.Base(f) != "rev.go" {
				files = append(files, f)
			}
		}
	}
	sort.Strings(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, f)
		h.Write([]byte(filepath.ToSlash(rel) + "\x00"))
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// 입구 코드가 바뀌었는데 Rev를 올리지 않으면, 그 판의 Agent가 입구를 업데이트하지 않아 고친 것이 입구에 가지 않는다.
func TestRevMatchesSource(t *testing.T) {
	if got := revHash(t); got != RevSource {
		t.Fatalf("입구 코드가 바뀌었습니다. internal/agent/edge/rev.go의 Rev를 %d로 올리고 RevSource를 %q로 바꾸세요 "+
			"(그 판의 Agent가 입구를 새로 띄웁니다 — 열린 웹소켓은 그때 끊깁니다)", Rev+1, got)
	}
}
