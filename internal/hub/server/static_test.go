package server

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// 화면(web/*.html)이 읽는 /static/ 파일은 모두 Hub가 내준다 (내주는 목록에 빠뜨리면 그 화면이 깨진다).
func TestPagesStaticFilesServed(t *testing.T) {
	_, hs := testServer(t)
	pages, err := filepath.Glob("../../../web/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatal("web/*.html 없음", err)
	}
	re := regexp.MustCompile(`(?:src|href)="(/static/[^"?#]+)"`)
	seen := map[string]bool{}
	for _, p := range pages {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllSubmatch(b, -1) {
			u := string(m[1])
			if seen[u] {
				continue
			}
			seen[u] = true
			res, err := http.Get(hs.URL + u)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Errorf("%s (%s): %d", u, filepath.Base(p), res.StatusCode)
			}
		}
	}
	if !seen["/static/commands.js"] {
		t.Error("commands.js를 읽는 화면이 없음")
	}
}
