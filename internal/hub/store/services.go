package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// Service는 공개 도메인 → 업스트림(메시 주소:포트) + 접근 정책이다. 입구(edge) Agent의 라우팅 표가 된다.
type Service struct {
	ID       int64
	Name     string
	Host     string
	NodeID   *int64
	Upstream string
	Auth     string // douve | public
	// 라우팅
	PathPrefix  string // 이 경로 아래만 (도메인 하나에 여러 서비스)
	StripPrefix bool   // 업스트림에 넘길 때 접두사 제거
	Kind        string // proxy | redirect
	RedirectTo  string // Kind=redirect: 보낼 주소 (경로는 붙여 줌)
	UpstreamTLS int    // 0 http, 1 https, 2 https(인증서 검증 안 함: 자체 서명 장비)
	HostHeader  string // 비우면 원래 도메인 유지
	Timeout     int    // 첫 응답까지 초 (0 = 제한 없음)
	Origin      string // 만든 곳: web | node (douve-agent expose)
	// 두 개의 길: 내부(Douve 기기 WireGuard로 연결된 사용자만) / 외부(인터넷 공개 도메인). 하나 이상.
	Internal, External   bool
	PublicPaths          []string
	CreatedAt, UpdatedAt int64
	// 홈 화면
	Group, Description, Icon string
	OnHome                   bool
	Position                 int
}

// NewService는 기본값이 채워진 서비스다.
func NewService() Service {
	return Service{Auth: "douve", PathPrefix: "/", Kind: "proxy", Origin: "web", External: true, OnHome: true}
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ValidHostname: 소문자 라벨(a-z0-9-) minLabels개 이상, 253자까지.
func ValidHostname(h string, minLabels int) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !validLabel(l) {
			return false
		}
	}
	return len(labels) >= minLabels
}

func isSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

func badPathChar(s string, extra string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; isSpace(c) || c < 0x20 || strings.IndexByte(extra, c) >= 0 {
			return true
		}
	}
	return false
}

// webURL: http(s) 주소, 500자까지, 공백·제어 문자·따옴표·꺾쇠 없음 (리디렉션 Location 헤더·링크에 그대로 쓴다)
func webURL(u string) bool {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") || len(u) > 500 {
		return false
	}
	for i := 0; i < len(u); i++ {
		if c := u[i]; c <= ' ' || c == 0x7f || c == '"' || c == '<' || c == '>' {
			return false
		}
	}
	return true
}

// IsLoopbackUpstream: 127.0.0.0/8·localhost (그 노드 안에서만 닿음 → 입구가 터널로 간다)
func IsLoopbackUpstream(upstream string) bool {
	host := upstream
	if i := strings.LastIndexByte(upstream, ':'); i >= 0 {
		host = upstream[:i]
	}
	return host == "localhost" || strings.HasPrefix(host, "127.") || host == "[::1]"
}

// ValidIconName (dashboard-icons): 영문 소문자·숫자·하이픈 64자까지, 빈 값 허용
func ValidIconName(s string) bool {
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ValidateService는 입력 검사·정규화다. 문제가 있으면 이유 (C++ validateService와 같다).
func ValidateService(s *Service, hubHost string) string {
	s.Name = SanitizeNodeName(s.Name)
	if s.Name == "" {
		return "이름이 필요합니다 (영문 소문자·숫자·하이픈)"
	}
	s.Host = strings.TrimRight(lowerASCII(s.Host), ".")
	if !ValidHostname(s.Host, 2) {
		return "도메인 형식이 올바르지 않습니다"
	}
	if s.Host == lowerASCII(hubHost) {
		return "Douve Hub 도메인은 서비스로 쓸 수 없습니다"
	}
	if !s.Internal && !s.External {
		return "내부 길이나 외부 공개 중 하나는 켜야 합니다"
	}
	if s.Kind != "proxy" && s.Kind != "redirect" {
		return "서비스 유형은 proxy 또는 redirect 입니다"
	}
	if s.PathPrefix == "" {
		s.PathPrefix = "/"
	}
	for len(s.PathPrefix) > 1 && strings.HasSuffix(s.PathPrefix, "/") {
		s.PathPrefix = s.PathPrefix[:len(s.PathPrefix)-1]
	}
	if s.PathPrefix[0] != '/' || len(s.PathPrefix) > 100 || strings.Contains(s.PathPrefix, "..") ||
		badPathChar(s.PathPrefix, "?#%") {
		return "경로 접두사 형식 오류 (예: /api)"
	}
	if s.PathPrefix == "/" {
		s.StripPrefix = false
	}
	// 홈 화면 표시 값 (리디렉션도 홈에 나온다 — 아이콘 이름은 아이콘을 받아 올 주소에 들어간다)
	if len(s.Group) > 40 || len(s.Description) > 200 {
		return "그룹은 40자, 설명은 200자까지입니다"
	}
	if !ValidIconName(s.Icon) {
		return "아이콘 이름은 영문 소문자·숫자·하이픈입니다 (예: nextcloud)"
	}
	if s.Kind == "redirect" {
		if !webURL(s.RedirectTo) {
			return "리다이렉트 주소는 http:// 또는 https:// 로 시작해야 합니다"
		}
		// 프록시에만 쓰는 값은 비운다 (검사하지 않은 값이 라우팅 표에 남지 않게)
		s.Upstream, s.PublicPaths, s.Auth = "", nil, "public"
		s.HostHeader, s.UpstreamTLS, s.Timeout, s.StripPrefix = "", 0, 0, false
		return ""
	}
	s.RedirectTo = ""
	if s.UpstreamTLS < 0 || s.UpstreamTLS > 2 {
		return "업스트림 TLS 설정 오류"
	}
	if s.Timeout < 0 || s.Timeout > 3600 {
		return "타임아웃은 0~3600초입니다"
	}
	if s.HostHeader != "" {
		h := s.HostHeader
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		if !ValidHostname(lowerASCII(h), 1) {
			return "Host 헤더 형식 오류"
		}
	}
	colon := strings.LastIndexByte(s.Upstream, ':')
	if strings.Contains(s.Upstream, "://") || strings.Contains(s.Upstream, "/") || colon < 0 {
		return "업스트림은 주소:포트 형식이어야 합니다 (예: 10.200.0.2:3000)"
	}
	uhost, uport := lowerASCII(s.Upstream[:colon]), s.Upstream[colon+1:]
	port := 0
	if uport == "" || len(uport) > 5 {
		return "업스트림 포트가 올바르지 않습니다"
	}
	for i := 0; i < len(uport); i++ {
		if uport[i] < '0' || uport[i] > '9' {
			return "업스트림 포트가 올바르지 않습니다"
		}
		port = port*10 + int(uport[i]-'0')
	}
	if port < 1 || port > 65535 {
		return "업스트림 포트가 올바르지 않습니다"
	}
	if !ValidHostname(uhost, 1) {
		return "업스트림 주소가 올바르지 않습니다"
	}
	s.Upstream = uhost + ":" + strconv.Itoa(port)

	if s.Auth == "moat" { // 이름을 바꾸기 전 값
		s.Auth = "douve"
	}
	if s.Auth != "douve" && s.Auth != "public" {
		return "접근 정책은 douve 또는 public 입니다"
	}
	if len(s.PublicPaths) > 20 {
		return "예외 경로는 20개까지입니다"
	}
	for _, p := range s.PublicPaths {
		if p == "" || p[0] != '/' || len(p) > 200 || strings.Contains(p, "..") || badPathChar(p, "?#") {
			return "예외 경로 형식 오류: " + p
		}
		if p == "/" {
			return "전체 공개는 예외 경로 대신 '공개' 정책을 선택하세요"
		}
	}
	if s.Auth == "public" {
		s.PublicPaths = nil
	}
	return ""
}

func pathsJSON(p []string) string {
	if p == nil {
		p = []string{}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(p)
	return strings.TrimRight(b.String(), "\n")
}

const serviceCols = "id, name, host, node_id, upstream, auth, public_paths, created_at, updated_at, grp, description, " +
	"icon, on_home, position, path_prefix, strip_prefix, kind, redirect_to, upstream_tls, host_header, " +
	"timeout, origin, internal, external"

func scanService(sc interface{ Scan(...any) error }) (Service, error) {
	var v Service
	var paths string
	var onHome, strip, internal, external int64
	err := sc.Scan(&v.ID, &v.Name, &v.Host, &v.NodeID, &v.Upstream, &v.Auth, &paths, &v.CreatedAt, &v.UpdatedAt,
		&v.Group, &v.Description, &v.Icon, &onHome, &v.Position, &v.PathPrefix, &strip, &v.Kind, &v.RedirectTo,
		&v.UpstreamTLS, &v.HostHeader, &v.Timeout, &v.Origin, &internal, &external)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrNotFound
	} else if err != nil {
		return v, err
	}
	var arr []any
	if json.Unmarshal([]byte(paths), &arr) == nil {
		for _, p := range arr {
			if s, ok := p.(string); ok {
				v.PublicPaths = append(v.PublicPaths, s)
			}
		}
	}
	v.OnHome, v.StripPrefix, v.Internal, v.External = onHome != 0, strip != 0, internal != 0, external != 0
	return v, nil
}

func ListServices(q Q) ([]Service, error) {
	rows, err := q.QueryContext(bg, "SELECT "+serviceCols+" FROM services ORDER BY position, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		v, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func FindService(q Q, id int64) (Service, error) {
	return scanService(q.QueryRowContext(bg, "SELECT "+serviceCols+" FROM services WHERE id = ?", id))
}

// ErrServiceTaken: 같은 이름이나 같은 도메인·경로
var ErrServiceTaken = UserError("같은 이름이나 같은 도메인·경로의 서비스가 이미 있습니다")

func serviceTaken(q Q, v Service) bool {
	var one int
	if q.QueryRowContext(bg, "SELECT 1 FROM services WHERE name = ? AND id != ?", v.Name, v.ID).Scan(&one) == nil {
		return true
	}
	return q.QueryRowContext(bg, "SELECT 1 FROM services WHERE host = ? AND path_prefix = ? AND id != ?",
		v.Host, v.PathPrefix, v.ID).Scan(&one) == nil
}

// CreateService: 이름·도메인 중복이면 ErrServiceTaken.
func (db *DB) CreateService(v Service, now int64) (Service, error) {
	var id int64
	err := db.Tx(func(tx *sql.Tx) error {
		v.ID = 0
		if serviceTaken(tx, v) {
			return ErrServiceTaken
		}
		r, err := tx.Exec("INSERT INTO services (name, host, node_id, upstream, auth, public_paths, "+
			"created_at, updated_at, grp, description, icon, on_home, position, path_prefix, "+
			"strip_prefix, kind, redirect_to, upstream_tls, host_header, timeout, origin, internal, external) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			v.Name, v.Host, nullInt(v.NodeID), v.Upstream, v.Auth, pathsJSON(v.PublicPaths), now, now, v.Group,
			v.Description, v.Icon, b2i(v.OnHome), v.Position, v.PathPrefix, b2i(v.StripPrefix), v.Kind, v.RedirectTo,
			v.UpstreamTLS, v.HostHeader, v.Timeout, v.Origin, b2i(v.Internal), b2i(v.External))
		if err != nil {
			return err
		}
		id, _ = r.LastInsertId()
		return nil
	})
	if err != nil {
		return Service{}, err
	}
	return FindService(db, id)
}

// UpdateService: 중복이면 ErrServiceTaken, 없으면 ErrNotFound.
func (db *DB) UpdateService(v Service, now int64) error {
	return db.Tx(func(tx *sql.Tx) error {
		if serviceTaken(tx, v) {
			return ErrServiceTaken
		}
		ok, err := changed(tx.Exec("UPDATE services SET name = ?, host = ?, node_id = ?, upstream = ?, auth = ?, "+
			"public_paths = ?, updated_at = ?, grp = ?, description = ?, icon = ?, on_home = ?, position = ?, "+
			"path_prefix = ?, strip_prefix = ?, kind = ?, redirect_to = ?, upstream_tls = ?, host_header = ?, "+
			"timeout = ?, internal = ?, external = ? WHERE id = ?",
			v.Name, v.Host, nullInt(v.NodeID), v.Upstream, v.Auth, pathsJSON(v.PublicPaths), now, v.Group,
			v.Description, v.Icon, b2i(v.OnHome), v.Position, v.PathPrefix, b2i(v.StripPrefix), v.Kind,
			v.RedirectTo, v.UpstreamTLS, v.HostHeader, v.Timeout, b2i(v.Internal), b2i(v.External), v.ID))
		if err == nil && !ok {
			err = ErrNotFound
		}
		return err
	})
}

func DeleteService(q Q, id int64) (bool, error) {
	return changed(q.ExecContext(bg, "DELETE FROM services WHERE id = ?", id))
}

// ---- 홈 화면 링크 (프록시하지 않는 북마크) ----

// 홈 링크 모음은 12-12에 뺐다 (운영 0개). links 테이블은 그대로 둔다 — 지우지 않아도 해가 없다.
