// Package backup은 앱·서버 데이터 백업을 만든다.
//
// 무엇을·언제·어디로는 관리자가 Hub 화면에서 정한다 (Job). Agent는 그대로 하되, 다음은 스스로 지킨다:
//   - 컨테이너 안에서 실행하는 명령(exec·pre·post)은 그 앱의 compose 라벨에 적힌 것만 쓴다. Hub는
//     "라벨대로" 여부만 고른다 — Hub가 장악돼도 컨테이너에서 임의 명령을 실행할 수 없다.
//   - 경로는 복사만 한다. 결과는 이 서버 보관함 키와 신뢰 목록(관리자 패스키 서명)의 백업 복구 키로만
//     암호화하므로 Hub나 맡아 두는 노드는 내용을 볼 수 없다.
//
// 앱이 알려 주는 "일관된 사본을 만드는 법" (선택, compose 라벨):
//
//	douve.backup.exec: "/app backup /data/.douve/backup.db"  (컨테이너 안에서 실행 — 셸 없이 공백으로 나눈다)
//	douve.backup.paths: "/data/.douve/backup.db"                (exec 결과물·가져갈 경로, 쉼표로 여러 개)
//	douve.backup.pre / douve.backup.post                         (앞뒤 명령, post는 실패해도 반드시 실행)
//	douve.backup.restore: "/app restore /data/.douve/backup.db" (되돌릴 때: exec 결과물을 넣은 뒤 실행)
//	douve.backup.every: "1h"                                     (화면에서 처음 고를 때 권장 간격)
//
// exec가 있으면 그 결과물(라벨 paths)은 실행 전후에 지운다 (호스트의 볼륨 경로에서 — 이미 있으면 덮어쓰지
// 않는 도구가 있고, 사본이 볼륨에 남지 않게). 그래서 exec 결과물은 볼륨 안에 있어야 한다.
// 결과는 tar(안내 파일 + app/서비스/경로, host/경로) → gzip → vault 스트림 암호화다.
// 파일 주인(uid/gid)·권한은 tar에 그대로 남는다 (되돌릴 때 맞춘다).
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/5sick/douve/internal/vault"
)

const (
	Label    = "douve.backup"
	MinEvery = 15 * time.Minute
	MaxEvery = 7 * 24 * time.Hour
	MaxPaths = 20
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ValidName은 백업 이름·앱 이름 형식이다 (폴더 이름·암호화 용도에 쓴다).
func ValidName(s string) bool { return nameRe.MatchString(s) }

// 호스트 경로로 고를 수 없는 곳 (가상 파일시스템, Agent 상태 — 백업이 백업을 담지 않게)
var denyHost = []string{"/proc", "/sys", "/dev", "/run", "/var/lib/douve-agent"}

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// Container는 컨테이너 하나의 이름·상태·라벨·볼륨이다.
type Container struct {
	Name   string
	State  string
	Labels map[string]string
	Mounts []Mount
	Engine string // docker(기본) | podman
	Owner  string // 계정(rootless Podman) 컨테이너의 계정
}

// Job은 관리자가 정한 백업 하나다 (Hub가 보낸다).
type Job struct {
	Name     string    `json:"name"`
	Project  string    `json:"project,omitempty"`  // 앱 (compose 프로젝트)
	Owner    string    `json:"owner,omitempty"`    // 계정(rootless Podman) 앱의 계정
	Services []Service `json:"services,omitempty"` // 앱의 서비스 중 고른 것
	Paths    []string  `json:"paths,omitempty"`    // 서버(호스트) 경로
}

// Service는 앱의 서비스 하나에서 가져갈 것이다.
type Service struct {
	Service string   `json:"service"`
	Label   bool     `json:"label,omitempty"` // 라벨의 사본 만드는 법(exec·pre·post·paths)을 쓴다
	Paths   []string `json:"paths,omitempty"` // 컨테이너 안 경로 (그대로 복사)
}

// Spec은 서비스 하나의 실제 백업 방법이다 (Job + 라벨).
type Spec struct {
	Service   string   `json:"service"`
	Container string   `json:"container"`
	Exec      []string `json:"exec,omitempty"`
	Pre       []string `json:"pre,omitempty"`
	Post      []string `json:"post,omitempty"`
	Outputs   []string `json:"outputs,omitempty"` // exec 결과물 (전후로 지운다)
	Paths     []string `json:"paths"`             // 가져갈 경로 (Outputs 포함)
}

// Plan은 Job을 이 서버에서 풀어낸 것이다.
type Plan struct {
	Name    string   `json:"name"`
	Project string   `json:"project,omitempty"`
	Owner   string   `json:"owner,omitempty"` // 계정 앱: 이 계정의 컨테이너에만 넣는다 (사본에 함께 기록·확인됨)
	Specs   []Spec   `json:"specs,omitempty"`
	Host    []string `json:"host,omitempty"`
}

// ParseEvery는 "30m", "1h", "1d" 같은 간격이다.
func ParseEvery(s string) (time.Duration, error) {
	var d time.Duration
	var err error
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		days, err = strconv.Atoi(n)
		d = time.Duration(days) * 24 * time.Hour
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d < MinEvery || d > MaxEvery {
		return 0, fmt.Errorf("간격 %q: 15m~7d", s)
	}
	return d, nil
}

func cleanPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") || len(p) > 1024 || strings.ContainsAny(p, "\x00\n") {
		return "", fmt.Errorf("경로 %q: 절대 경로여야 하고 ..를 쓸 수 없습니다", p)
	}
	return path.Clean(p), nil
}

func cleanPaths(in []string) ([]string, error) {
	if len(in) > MaxPaths {
		return nil, fmt.Errorf("경로는 %d개까지", MaxPaths)
	}
	var out []string
	for _, raw := range in {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		p, err := cleanPath(raw)
		if err != nil {
			return nil, err
		}
		if !contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// LabelHint는 컨테이너 라벨의 사본 만드는 법이다.
type LabelHint struct {
	Exec    []string `json:"exec,omitempty"`
	Restore []string `json:"restore,omitempty"` // exec 결과물을 되돌리는 명령 (douve.backup.restore)
	Pre     []string `json:"pre,omitempty"`
	Post    []string `json:"post,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Every   int64    `json:"every,omitempty"` // 초, 권장 간격
	Error   string   `json:"error,omitempty"`
}

func labelHint(l map[string]string) *LabelHint {
	if l[Label+".exec"] == "" && l[Label+".paths"] == "" && l[Label+".pre"] == "" && l[Label+".post"] == "" {
		return nil
	}
	h := &LabelHint{Exec: strings.Fields(l[Label+".exec"]), Restore: strings.Fields(l[Label+".restore"]),
		Pre: strings.Fields(l[Label+".pre"]), Post: strings.Fields(l[Label+".post"])}
	var raw []string
	for _, p := range strings.Split(l[Label+".paths"], ",") {
		raw = append(raw, p)
	}
	ps, err := cleanPaths(raw)
	if err != nil {
		h.Error = "douve.backup.paths: " + err.Error()
	}
	h.Paths = ps
	if len(h.Paths) == 0 && h.Error == "" {
		h.Error = "douve.backup.paths가 필요합니다 (가져갈 경로)"
	}
	if e := l[Label+".every"]; e != "" {
		if d, err := ParseEvery(e); err == nil {
			h.Every = int64(d / time.Second)
		} else if h.Error == "" {
			h.Error = "douve.backup.every: " + err.Error()
		}
	}
	return h
}

// AppService는 화면에서 고를 수 있는 서비스 하나다.
type AppService struct {
	Service   string     `json:"service"`
	Container string     `json:"container"`
	State     string     `json:"state"`
	Mounts    []Mount    `json:"mounts"`
	Label     *LabelHint `json:"label,omitempty"`
}

// App은 compose 프로젝트(앱) 하나와 그 서비스들이다.
type App struct {
	Project  string       `json:"project"`
	Owner    string       `json:"owner,omitempty"` // 계정(rootless Podman) 앱
	Services []AppService `json:"services"`
}

// Apps는 이 서버의 compose 앱을 서비스별로 알린다 (Hub 화면에서 고르는 데 쓴다).
func Apps(cs []Container) []App {
	by := map[string]*App{}
	for _, c := range cs {
		project := c.Labels["com.docker.compose.project"]
		if project == "" || (c.Owner != "" && !ValidOwner(c.Owner)) {
			continue
		}
		key := c.Owner + "/" + project
		a := by[key]
		if a == nil {
			a = &App{Project: project, Owner: c.Owner}
			by[key] = a
		}
		ms := []Mount{}
		for _, m := range c.Mounts {
			if m.Type == "volume" || m.Type == "bind" {
				ms = append(ms, m)
			}
		}
		e := AppService{Service: serviceOf(c), Container: c.Name, State: c.State, Mounts: ms, Label: labelHint(c.Labels)}
		i := slices.IndexFunc(a.Services, func(s AppService) bool { return s.Service == e.Service })
		switch {
		case i < 0:
			a.Services = append(a.Services, e)
		case a.Services[i].State != "running" && e.State == "running":
			a.Services[i] = e // 여러 개면 실행 중인 것 하나 (Resolve와 같게)
		}
	}
	out := make([]App, 0, len(by))
	for _, a := range by {
		sort.Slice(a.Services, func(i, j int) bool { return a.Services[i].Service < a.Services[j].Service })
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Project != out[j].Project {
			return out[i].Project < out[j].Project
		}
		return out[i].Owner < out[j].Owner
	})
	return out
}

func serviceOf(c Container) string {
	if s := c.Labels["com.docker.compose.service"]; s != "" {
		return s
	}
	return c.Name
}

// Resolve는 Job을 이 서버 컨테이너로 풀어낸다. 명령은 라벨에서만 온다.
func Resolve(job Job, cs []Container) (Plan, error) {
	plan := Plan{Name: job.Name, Project: job.Project, Owner: job.Owner}
	if !ValidName(job.Name) {
		return plan, errors.New("잘못된 백업 이름")
	}
	if job.Owner != "" {
		if !ValidOwner(job.Owner) {
			return plan, errors.New("잘못된 계정 이름")
		}
		// 계정 폴더에 root로 되돌려 쓰면 그 계정이 심어 둔 심볼릭 링크로 시스템 파일을 덮을 수 있다
		if len(job.Paths) > 0 {
			return plan, errors.New("계정 앱 백업에는 서버 경로를 넣을 수 없습니다 (앱 서비스만)")
		}
	}
	host, err := cleanPaths(job.Paths)
	if err != nil {
		return plan, err
	}
	for _, p := range host {
		for _, d := range denyHost {
			if under(p, d) {
				return plan, fmt.Errorf("%s: 이 경로는 백업할 수 없습니다", p)
			}
		}
	}
	plan.Host = host
	if len(job.Services) > 0 && !ValidName(job.Project) {
		return plan, errors.New("잘못된 앱 이름")
	}
	for _, sel := range job.Services {
		var c *Container
		for i := range cs {
			if cs[i].Labels["com.docker.compose.project"] != job.Project || cs[i].Owner != job.Owner || serviceOf(cs[i]) != sel.Service {
				continue
			}
			if c == nil || c.State != "running" && cs[i].State == "running" {
				c = &cs[i]
			}
		}
		if c == nil {
			return plan, fmt.Errorf("%s/%s: 컨테이너가 없습니다", job.Project, sel.Service)
		}
		s := Spec{Service: sel.Service, Container: Ref(*c)}
		if sel.Label {
			h := labelHint(c.Labels)
			switch {
			case h == nil:
				return plan, fmt.Errorf("%s: douve.backup 라벨이 없습니다", sel.Service)
			case h.Error != "" && len(h.Paths) == 0:
				return plan, fmt.Errorf("%s: %s", sel.Service, h.Error)
			}
			s.Exec, s.Pre, s.Post, s.Paths = h.Exec, h.Pre, h.Post, append([]string{}, h.Paths...)
			if len(h.Exec) > 0 {
				s.Outputs = h.Paths
			}
		}
		extra, err := cleanPaths(sel.Paths)
		if err != nil {
			return plan, fmt.Errorf("%s: %w", sel.Service, err)
		}
		for _, p := range extra {
			if !contains(s.Paths, p) {
				s.Paths = append(s.Paths, p)
			}
		}
		if len(s.Paths) == 0 {
			return plan, fmt.Errorf("%s: 가져갈 경로가 없습니다", sel.Service)
		}
		plan.Specs = append(plan.Specs, s)
	}
	if len(plan.Specs) == 0 && len(plan.Host) == 0 {
		return plan, errors.New("백업할 것이 없습니다")
	}
	return plan, nil
}

// Mount는 컨테이너의 볼륨·바인드 하나다.
type Mount struct {
	Type        string `json:"type"` // volume, bind
	Name        string `json:"name,omitempty"`
	Source      string `json:"source"`      // 호스트 경로
	Destination string `json:"destination"` // 컨테이너 안 경로
}

// Docker는 백업·되돌리기에 쓰는 docker 작업이다 (시험에서 바꾼다).
type Docker interface {
	Exec(ctx context.Context, container string, cmd []string) (string, error)
	// Copy는 `docker cp 컨테이너:경로 -`의 tar를 fn에 준다.
	Copy(ctx context.Context, container, p string, fn func(io.Reader) error) error
	Mounts(ctx context.Context, container string) ([]Mount, error)
	// CopyIn은 tar(컨테이너 / 기준 상대 경로)를 `docker cp -a - 컨테이너:/`로 넣는다 (멈춘 컨테이너에도 된다).
	CopyIn(ctx context.Context, container string, tarStream io.Reader) error
	Stop(ctx context.Context, container string) error
	Start(ctx context.Context, container string) error
	Restart(ctx context.Context, container string) error
}

// HostPath는 컨테이너 안 경로가 가리키는 호스트 경로다 (가장 깊은 볼륨·바인드에서). 볼륨 밖이면 false.
func HostPath(ms []Mount, p string) (string, bool) {
	best := -1
	for i, m := range ms {
		d := path.Clean(m.Destination)
		if (p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")) && (best < 0 || len(d) > len(path.Clean(ms[best].Destination))) {
			best = i
		}
	}
	if best < 0 || ms[best].Source == "" {
		return "", false
	}
	rel := strings.TrimPrefix(p, path.Clean(ms[best].Destination))
	return filepath.Join(ms[best].Source, filepath.FromSlash(rel)), true
}

// removeOutput은 exec 결과물을 호스트에서 지운다. 보통 파일만 (링크·폴더는 거부 — 엉뚱한 곳을 지우지 않게).
func removeOutput(root string, ms []Mount, p string) error {
	host, ok := HostPath(ms, p)
	if !ok {
		return fmt.Errorf("%s: exec 결과물은 볼륨(또는 바인드) 안에 있어야 합니다", p)
	}
	host = filepath.Join(root, host)
	st, err := os.Lstat(host)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !st.Mode().IsRegular():
		return fmt.Errorf("%s: 보통 파일이 아니라 지우지 않습니다", p)
	}
	return os.Remove(host)
}

// Context는 이 서버·백업의 암호화 용도다 (다른 백업의 사본으로 바꿔치기 못 하게).
func Context(nodeID int64, name string) []byte {
	return []byte("douve-backup:v1\n" + strconv.FormatInt(nodeID, 10) + "\n" + name)
}

// Manifest는 사본 맨 앞의 안내 파일(douve-backup.json)이다.
type Manifest struct {
	Version   int    `json:"version"`
	NodeID    int64  `json:"node_id"`
	CreatedAt int64  `json:"created_at"`
	Plan      Plan   `json:"plan"`
	Layout    string `json:"layout"`
}

// Info는 만든 사본의 요약이다.
type Info struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"` // 압축 전 파일 크기 합
}

// Make는 사본을 만들어 out에 암호화해 쓴다. root는 호스트 경로 앞에 붙는다 (시험용, 보통 "").
func Make(ctx context.Context, d Docker, root string, nodeID int64, plan Plan, to []*ecdh.PublicKey, out io.Writer, now time.Time) (Info, error) {
	var info Info
	enc, err := vault.NewStreamWriter(out, to, Context(nodeID, plan.Name))
	if err != nil {
		return info, err
	}
	gz := gzip.NewWriter(enc)
	tw := tar.NewWriter(gz)
	man, _ := json.MarshalIndent(Manifest{Version: 1, NodeID: nodeID, CreatedAt: now.Unix(), Plan: plan,
		Layout: "app/<서비스>/<컨테이너 안 경로>, host/<서버 경로>"}, "", " ")
	if err := tw.WriteHeader(&tar.Header{Name: "douve-backup.json", Mode: 0o600, Size: int64(len(man)), ModTime: now}); err != nil {
		return info, err
	}
	if _, err := tw.Write(man); err != nil {
		return info, err
	}
	for _, s := range plan.Specs {
		if err := one(ctx, d, root, s, tw, &info); err != nil {
			return info, fmt.Errorf("%s: %w", s.Service, err)
		}
	}
	for _, p := range plan.Host {
		if err := addHost(ctx, tw, root, p, &info); err != nil {
			return info, fmt.Errorf("%s: %w", p, err)
		}
	}
	for _, c := range []io.Closer{tw, gz, enc} {
		if err := c.Close(); err != nil {
			return info, err
		}
	}
	return info, nil
}

// addHost는 서버 경로를 링크를 따라가지 않고 담는다 (소켓·장치 파일, 막힌 경로는 건너뛴다).
func addHost(ctx context.Context, tw *tar.Writer, root, p string, info *Info) error {
	if _, err := os.Lstat(filepath.Join(root, p)); err != nil {
		return err
	}
	return filepath.WalkDir(filepath.Join(root, p), func(full string, de fs.DirEntry, err error) error {
		if err != nil {
			if full == filepath.Join(root, p) {
				return err
			}
			return nil // 읽을 수 없는 하위 항목은 건너뛴다
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel := "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(full, root)), "/")
		for _, d := range denyHost {
			if under(rel, d) {
				if de.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		fi, err := de.Info()
		if err != nil {
			return nil
		}
		mode := fi.Mode()
		if !mode.IsRegular() && !mode.IsDir() && mode&fs.ModeSymlink == 0 {
			return nil
		}
		link := ""
		if mode&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(full); err != nil {
				return nil
			}
		}
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return nil
		}
		h.Name = "host" + rel
		if mode.IsDir() {
			h.Name += "/"
		}
		h.Uname, h.Gname = "", ""
		if !mode.IsRegular() {
			return tw.WriteHeader(h)
		}
		f, err := os.Open(full)
		if err != nil {
			return nil
		}
		defer f.Close()
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		// 크기는 머리말대로 (그사이 자라면 자르고, 줄면 tar가 오류 — 사본이 어긋났음을 숨기지 않는다)
		n, err := io.Copy(tw, io.LimitReader(f, h.Size))
		if err != nil {
			return err
		}
		if n != h.Size {
			return fmt.Errorf("%s: 읽는 중 크기가 바뀌었습니다", rel)
		}
		info.Files++
		info.Bytes += n
		return nil
	})
}

func one(ctx context.Context, d Docker, root string, s Spec, tw *tar.Writer, info *Info) (err error) {
	if len(s.Pre) > 0 {
		// pre를 시작했으면 post는 무슨 일이 있어도 (예: 유지보수 모드 끄기)
		defer func() {
			if len(s.Post) > 0 {
				if out, perr := d.Exec(context.WithoutCancel(ctx), s.Container, s.Post); perr != nil && err == nil {
					err = fmt.Errorf("post 실패: %v %s", perr, firstLine(out))
				}
			}
		}()
		if out, err := d.Exec(ctx, s.Container, s.Pre); err != nil {
			return fmt.Errorf("pre 실패: %v %s", err, firstLine(out))
		}
	} else if len(s.Post) > 0 {
		defer func() {
			if out, perr := d.Exec(context.WithoutCancel(ctx), s.Container, s.Post); perr != nil && err == nil {
				err = fmt.Errorf("post 실패: %v %s", perr, firstLine(out))
			}
		}()
	}
	if len(s.Exec) > 0 {
		ms, err := d.Mounts(ctx, s.Container)
		if err != nil {
			return err
		}
		for _, p := range s.Outputs {
			if err := removeOutput(root, ms, p); err != nil {
				return err
			}
		}
		// 다 가져간 뒤에도 사본이 볼륨에 남지 않게
		defer func() {
			for _, p := range s.Outputs {
				_ = removeOutput(root, ms, p)
			}
		}()
		if out, err := d.Exec(ctx, s.Container, s.Exec); err != nil {
			return fmt.Errorf("exec 실패: %v %s", err, firstLine(out))
		}
	}
	for _, p := range s.Paths {
		err := d.Copy(ctx, s.Container, p, func(r io.Reader) error { return addTar(tw, r, "app/"+s.Service, path.Dir(p), info) })
		if err != nil {
			return fmt.Errorf("%s 복사 실패: %w", p, err)
		}
	}
	return nil
}

// addTar는 docker cp의 tar를 "서비스/원래 경로"로 옮겨 담는다.
func addTar(tw *tar.Writer, r io.Reader, service, dir string, info *Info) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean("/" + h.Name)
		h.Name = service + path.Join(dir, name)
		if h.Typeflag == tar.TypeLink {
			h.Linkname = service + path.Join(dir, path.Clean("/"+h.Linkname))
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		n, err := io.Copy(tw, tr)
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			info.Files++
			info.Bytes += n
		}
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
