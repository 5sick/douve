package i18n

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/5sick/douve/web"
)

// 웹 화면(web/*.html)에 그대로 적힌 한국어가 영어 사전에 있는지 본다. 화면이 그릴 때 JS가 만드는 문구는
// 브라우저 시험(tests/e2e/browser/i18n_flow.mjs)이 보지만, 그 시험은 Chromium이 있어야 돌아서 여기서 먼저 잡는다.
// 웹 번역(web/i18n.js)과 같은 규칙: 텍스트와 placeholder·title·aria-label·alt, data-help(? 안내)를 보고
// script·style·textarea·pre·code·[data-no-i18n]·.only-ko·option 안은 건너뛴다.
func TestStaticPagesTranslated(t *testing.T) {
	names, err := filepath.Glob("../../../web/*.html")
	if err != nil || len(names) == 0 {
		t.Fatalf("화면 파일 없음: %v", err)
	}
	skipTag := map[string]bool{"script": true, "style": true, "textarea": true, "pre": true, "code": true, "option": true}
	attrs := []string{"placeholder", "title", "aria-label", "alt", "data-help"}
	checked := 0
	for _, name := range names {
		data, _, _ := web.Asset(filepath.Base(name))
		doc, err := html.Parse(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		check := func(s, where string) {
			s = strings.Join(strings.Fields(s), " ")
			if !hasHangul(s) {
				return
			}
			checked++
			if got := Translate(s, "en"); hasHangul(got) {
				t.Errorf("%s: 영어 사전에 없음 (%s): %q → %q", name, where, s, got)
			}
		}
		var walk func(n *html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode {
				if skipTag[n.Data] {
					return
				}
				for _, a := range n.Attr {
					if a.Key == "data-no-i18n" || (a.Key == "class" && strings.Contains(" "+a.Val+" ", " only-ko ")) {
						return
					}
				}
				for _, a := range n.Attr {
					for _, k := range attrs {
						if a.Key == k {
							check(a.Val, n.Data+"["+k+"]")
						}
					}
				}
			}
			if n.Type == html.TextNode {
				check(n.Data, "글자")
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
	}
	if checked < 200 { // 화면을 못 읽고 아무것도 안 본 채 통과하지 않도록
		t.Fatalf("본 한국어 문구가 %d개뿐", checked)
	}
	if got := Translate("사전에 없는 시험 문구", "en"); !hasHangul(got) {
		t.Fatalf("없는 문구가 번역됨: %q", got)
	}
}
