package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/5sick/douve/internal/hub/store"
)

// 홈 화면 링크(북마크)·아이콘.

func (h *healthBook) upDown(id int64) any {
	x, ok := h.get(id)
	if !ok || x.checkedAt == 0 {
		return nil
	}
	if x.fails == 0 {
		return "up"
	}
	return "down"
}

// ---------- 아이콘 캐시 ----------
// 후보 주소를 차례로 받아 첫 번째로 성공한 이미지를 디스크에 캐시한다. (브라우저 CSP는 img-src 'self'라
// 외부 이미지를 직접 쓰지 않고 Hub가 대신 받아 준다.) 파일 형식은 C++ Hub와 같다: 첫 줄 MIME, 나머지 본문.
// 실패는 "-" 한 줄로 기록하고 하루 동안 다시 시도하지 않는다.

const maxIcon = 512 << 10

var iconTypes = map[string]bool{"image/png": true, "image/svg+xml": true, "image/x-icon": true,
	"image/vnd.microsoft.icon": true, "image/jpeg": true, "image/webp": true, "image/gif": true}

var iconAlias = map[string]string{"kuma": "uptime-kuma", "next": "nextcloud", "nc": "nextcloud",
	"ha": "home-assistant", "pihole": "pi-hole", "vault": "vaultwarden", "bw": "vaultwarden", "git": "gitea",
	"jelly": "jellyfin", "grafana": "grafana", "portainer": "portainer"}

func dashboardIconURL(name string, svg bool) string {
	if svg {
		return "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/" + name + ".svg"
	}
	return "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/" + name + ".png"
}

// iconSources: 지정한 dashboard-icons 이름 → 이름 추정 → favicon 순서
func iconSources(icon, name, favicon string) []string {
	names := []string{icon}
	if icon == "" {
		names = nil
		if a, ok := iconAlias[name]; ok {
			names = append(names, a)
		}
		names = append(names, name)
	}
	var src []string
	for _, n := range names {
		src = append(src, dashboardIconURL(n, true), dashboardIconURL(n, false))
	}
	if icon == "" && favicon != "" {
		src = append(src, favicon)
	}
	return src
}

var iconClient = &http.Client{Timeout: 5 * time.Second}

func (s *Server) iconDir() string { return filepath.Join(filepath.Dir(s.cfg.DatabasePath), "icons") }

func (s *Server) icon(key string, sources []string) (string, []byte, bool) {
	sum := sha256.Sum256([]byte(key))
	p := filepath.Join(s.iconDir(), hex.EncodeToString(sum[:])[:32])
	if b, err := os.ReadFile(p); err == nil {
		typ, rest, _ := strings.Cut(string(b), "\n")
		if typ != "-" {
			return typ, []byte(rest), true
		}
		if st, err := os.Stat(p); err == nil && time.Since(st.ModTime()) < 24*time.Hour {
			return "", nil, false
		}
	}
	_ = os.MkdirAll(s.iconDir(), 0o755)
	for _, u := range sources {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rq, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		var resp *http.Response
		if err == nil {
			resp, err = iconClient.Do(rq)
		}
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxIcon+1))
		resp.Body.Close()
		cancel()
		typ, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
		// 일부 서버는 favicon.ico를 octet-stream으로 준다
		if typ == "application/octet-stream" && strings.HasSuffix(u, ".ico") {
			typ = "image/x-icon"
		}
		if resp.StatusCode == 200 && iconTypes[typ] && len(body) > 0 && len(body) <= maxIcon {
			_ = os.WriteFile(p, append([]byte(typ+"\n"), body...), 0o644)
			return typ, body, true
		}
	}
	_ = os.WriteFile(p, []byte("-\n"), 0o644)
	return "", nil, false
}

func (s *Server) homeExtraRoutes() {
	s.route("GET /api/icons/{kind}/{id}", Login, 0, func(w http.ResponseWriter, r *req) {
		kind := r.PathValue("kind")
		id, _ := pathID(r.PathValue("id"))
		if kind != "service" && !r.Access.AtLeastOperator() {
			http.NotFound(w, r.Request)
			return
		}
		var key string
		var sources []string
		switch kind {
		case "service":
			sv, err := store.FindService(s.db, id)
			if err != nil || !r.Access.Service(sv.ID, sv.NodeID) {
				http.NotFound(w, r.Request)
				return
			}
			key = "service:" + itoa(id) + ":" + sv.Icon + ":" + sv.Name
			sources = iconSources(sv.Icon, sv.Name, "http://"+sv.Upstream+"/favicon.ico")
		case "name":
			// 아직 서비스가 아닌 앱(실행 중인 앱 목록): 아이콘 이름으로 dashboard-icons만
			n := r.URL.Query().Get("n")
			if n == "" || !store.ValidIconName(n) {
				http.NotFound(w, r.Request)
				return
			}
			key, sources = "name:"+n, iconSources("", n, "")
		default:
			http.NotFound(w, r.Request)
			return
		}
		typ, data, found := s.icon(key, sources)
		if !found {
			w.Header().Set("Cache-Control", "private, max-age=3600")
			w.WriteHeader(404)
			return
		}
		h := w.Header()
		h.Set("Content-Type", typ)
		h.Set("Cache-Control", "private, max-age=86400")
		// 외부에서 받은 SVG가 문서로 열려도 스크립트가 돌지 않게
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		h.Set("X-Content-Type-Options", "nosniff")
		w.Write(data)
	})
}
