// Package web은 Hub 바이너리에 넣는 웹 화면 파일이다 (빌드 단계 없는 HTML·JS·CSS).
package web

import (
	"embed"
	"path"
	"strings"
)

//go:embed *.html *.js *.css *.json *.svg *.ico *.png *.webmanifest join.sh
var files embed.FS

// Asset은 이름(예: "login.html")의 내용과 MIME 형식이다. 없으면 ok=false.
func Asset(name string) (data []byte, mime string, ok bool) {
	if strings.Contains(name, "/") {
		return nil, "", false
	}
	b, err := files.ReadFile(name)
	if err != nil {
		return nil, "", false
	}
	return b, mimeOf(name), true
}

func mimeOf(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".webmanifest":
		return "application/manifest+json"
	case ".json":
		return "application/json; charset=utf-8"
	case ".sh":
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}
