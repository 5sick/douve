package backup

// 되돌리기: 사본(Make가 만든 것)을 이 서버에 다시 넣는다.
//
//   - 사본은 이 서버 보관함 키로만 푼다 (암호화 용도에 서버 id·백업 이름 — 다른 서버·백업의 사본은 안 풀린다).
//   - 무엇을 되돌릴지(서비스·서버 경로)는 사람이 패스키로 서명한 것만 (Agent가 확인한 뒤 여기로 온다).
//   - 컨테이너 안 명령(douve.backup.restore)은 지금 그 컨테이너의 라벨에서만 가져온다. 사본 안 안내 파일의
//     명령은 쓰지 않는다.
//   - 서비스마다: 넣을 경로 중 exec 결과물(라벨 사본)이 아닌 것이 있으면 컨테이너를 멈추고 넣은 뒤 다시 시작한다.
//     exec 결과물은 멈추지 않고 넣은 뒤 restore 명령을 실행하고 지운다. 무슨 일이 있어도 멈췄던 컨테이너는
//     다시 시작한다.
//   - 서버 경로는 사본에 든 것을 제자리에 쓴다 (주인·권한·시각 유지, 링크는 링크로). 사본에 없는 지금 파일은
//     지우지 않는다. 막힌 경로(denyHost)와 링크를 거쳐 다른 곳에 쓰는 것은 거부한다.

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
	"slices"
	"strings"

	"github.com/5sick/douve/internal/vault"
)

// RestoreSel은 되돌릴 것이다 (사람이 서명한 것).
type RestoreSel struct {
	Services []string `json:"services,omitempty"`
	Host     bool     `json:"host,omitempty"` // 서버 경로 전부
}

// RestoreResult는 되돌린 결과다.
type RestoreResult struct {
	Services []string `json:"services"`
	Files    int      `json:"files"`
	Bytes    int64    `json:"bytes"`
	Notes    []string `json:"notes,omitempty"` // 사람이 알아야 할 것 (restore 라벨이 없어 파일만 넣음 등)
}

// Restore는 사본(in, 암호문)을 풀어 sel만 이 서버에 넣는다. cs는 지금 이 서버의 컨테이너다.
func Restore(ctx context.Context, d Docker, root string, nodeID int64, name string, key *ecdh.PrivateKey,
	in io.Reader, sel RestoreSel, cs []Container) (res RestoreResult, err error) {
	res.Services = []string{}
	if !ValidName(name) {
		return res, errors.New("잘못된 백업 이름")
	}
	if len(sel.Services) == 0 && !sel.Host {
		return res, errors.New("되돌릴 것을 고르세요")
	}
	dec, err := vault.NewStreamReader(in, key, Context(nodeID, name))
	if err != nil {
		return res, fmt.Errorf("사본을 풀 수 없습니다: %w", err)
	}
	gz, err := gzip.NewReader(dec)
	if err != nil {
		return res, fmt.Errorf("사본 형식 오류: %w", err)
	}
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != "douve-backup.json" || h.Size > 1<<20 {
		return res, errors.New("사본에 안내 파일이 없습니다")
	}
	var man Manifest
	if b, err := io.ReadAll(tr); err != nil || json.Unmarshal(b, &man) != nil {
		return res, errors.New("안내 파일 형식 오류")
	}
	if man.NodeID != nodeID || man.Plan.Name != name {
		return res, errors.New("다른 서버·백업의 사본입니다")
	}

	// 고른 서비스 → 지금 컨테이너 (멈추기 전에 모두 찾는다)
	type target struct {
		spec      Spec
		container Container
		stop      bool     // exec 결과물이 아닌 경로가 있다
		restore   []string // 지금 라벨의 douve.backup.restore
	}
	targets := map[string]*target{}
	for _, svc := range sel.Services {
		i := slices.IndexFunc(man.Plan.Specs, func(s Spec) bool { return s.Service == svc })
		if i < 0 {
			return res, fmt.Errorf("%s: 이 사본에 없는 서비스입니다", svc)
		}
		if targets[svc] != nil {
			continue
		}
		var c *Container
		for j := range cs {
			if cs[j].Labels["com.docker.compose.project"] != man.Plan.Project || cs[j].Owner != man.Plan.Owner || serviceOf(cs[j]) != svc {
				continue
			}
			if c == nil || c.State != "running" && cs[j].State == "running" {
				c = &cs[j]
			}
		}
		if c == nil {
			return res, fmt.Errorf("%s/%s: 컨테이너가 없습니다 (앱을 먼저 배포하세요)", man.Plan.Project, svc)
		}
		t := &target{spec: man.Plan.Specs[i], container: *c}
		for _, p := range t.spec.Paths {
			if !contains(t.spec.Outputs, p) {
				t.stop = true
			}
		}
		if h := labelHint(c.Labels); h != nil {
			t.restore = h.Restore
		}
		targets[svc] = t
	}
	if sel.Host && man.Plan.Owner != "" {
		return res, errors.New("계정 앱 사본의 서버 경로는 되돌리지 않습니다")
	}
	if sel.Host && len(man.Plan.Host) == 0 {
		return res, errors.New("이 사본에는 서버 경로가 없습니다")
	}

	// 멈추기 (실행 중이던 것만 기록해 다시 시작)
	var stopped []string
	restart := func(ctx context.Context) error {
		var first error
		for _, c := range stopped {
			if err := d.Start(ctx, c); err != nil && first == nil {
				first = fmt.Errorf("%s 다시 시작 실패: %w", c, err)
			}
		}
		stopped = nil
		return first
	}
	defer func() {
		if serr := restart(context.WithoutCancel(ctx)); serr != nil && err == nil {
			err = serr
		}
	}()
	for _, svc := range sel.Services {
		t := targets[svc]
		if ref := Ref(t.container); t.stop && t.container.State == "running" && !slices.Contains(stopped, ref) {
			if err := d.Stop(ctx, ref); err != nil {
				return res, fmt.Errorf("%s 멈추기 실패: %w", ref, err)
			}
			stopped = append(stopped, ref)
		}
	}

	// 사본 안: app/<서비스>/<컨테이너 안 경로>, host/<서버 경로> — 서비스별로 이어져 있다 (Make 순서)
	var cur *copyIn
	defer func() {
		if cur != nil {
			cur.abort() // 중간에 그만두면 docker cp도 끝낸다
		}
	}()
	flush := func() error {
		if cur == nil {
			return nil
		}
		err := cur.close()
		cur = nil
		return err
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, fmt.Errorf("사본 읽기 오류: %w", err)
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		switch {
		case strings.HasPrefix(h.Name, "app/"):
			rest := strings.TrimPrefix(h.Name, "app/")
			svc, inner, _ := strings.Cut(rest, "/")
			t := targets[svc]
			if t == nil {
				continue // 고르지 않은 서비스
			}
			p := path.Clean("/" + inner)
			if p == "/" || !underAny(p, t.spec.Paths) {
				return res, fmt.Errorf("%s: 사본의 경로 %s가 백업한 경로 밖입니다", svc, p)
			}
			if cur == nil || cur.service != svc {
				if err := flush(); err != nil {
					return res, err
				}
				cur = newCopyIn(ctx, d, svc, Ref(t.container))
			}
			h.Name = strings.TrimPrefix(p, "/")
			if h.Typeflag == tar.TypeDir {
				h.Name += "/"
			}
			if h.Typeflag == tar.TypeLink {
				lsvc, linner, _ := strings.Cut(strings.TrimPrefix(h.Linkname, "app/"), "/")
				if lsvc != svc {
					return res, fmt.Errorf("%s: 잘못된 하드 링크", svc)
				}
				h.Linkname = strings.TrimPrefix(path.Clean("/"+linner), "/")
			}
			n, err := cur.add(h, tr)
			if err != nil {
				return res, fmt.Errorf("%s: %w", svc, err)
			}
			if h.Typeflag == tar.TypeReg {
				res.Files++
				res.Bytes += n
			}
		case strings.HasPrefix(h.Name, "host/"):
			if err := flush(); err != nil {
				return res, err
			}
			if !sel.Host {
				continue
			}
			n, err := restoreHost(root, man.Plan.Host, h, tr)
			if err != nil {
				return res, err
			}
			if h.Typeflag == tar.TypeReg {
				res.Files++
				res.Bytes += n
			}
		}
	}
	if err := flush(); err != nil {
		return res, err
	}
	// 다시 시작한 뒤 exec 결과물 되돌리기 (restore 명령은 실행 중인 컨테이너에서)
	if err := restart(ctx); err != nil {
		return res, err
	}
	for _, svc := range sel.Services {
		t := targets[svc]
		if slices.Contains(res.Services, svc) {
			continue
		}
		res.Services = append(res.Services, svc)
		if len(t.spec.Outputs) == 0 {
			continue
		}
		if t.container.State != "running" {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: 컨테이너가 멈춰 있어 사본 파일(%s)만 넣었습니다 — 앱을 시작한 뒤 직접 되돌리세요",
				svc, strings.Join(t.spec.Outputs, ", ")))
			continue
		}
		if len(t.restore) == 0 {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: douve.backup.restore 라벨이 없어 사본 파일(%s)만 넣었습니다 — 앱에서 직접 되돌리세요",
				svc, strings.Join(t.spec.Outputs, ", ")))
			continue
		}
		if out, err := d.Exec(ctx, Ref(t.container), t.restore); err != nil {
			return res, fmt.Errorf("%s: restore 실패: %v %s", svc, err, firstLine(out))
		}
		ms, err := d.Mounts(ctx, Ref(t.container))
		if err == nil {
			for _, p := range t.spec.Outputs {
				_ = removeOutput(root, ms, p)
			}
		}
	}
	return res, nil
}

func underAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if under(p, d) {
			return true
		}
	}
	return false
}

// copyIn은 서비스 하나에 넣을 tar를 `docker cp -a - 컨테이너:/`로 흘려 보낸다.
type copyIn struct {
	service  string
	pw       *io.PipeWriter
	tw       *tar.Writer
	done     chan error
	finished bool
	derr     error
}

func newCopyIn(ctx context.Context, d Docker, service, container string) *copyIn {
	pr, pw := io.Pipe()
	c := &copyIn{service: service, pw: pw, tw: tar.NewWriter(pw), done: make(chan error, 1)}
	go func() {
		err := d.CopyIn(ctx, container, pr)
		// 받는 쪽이 일찍 끝나도 보내는 쪽이 막히지 않게
		if err != nil {
			pr.CloseWithError(err)
		} else {
			pr.CloseWithError(io.ErrClosedPipe)
		}
		c.done <- err
	}()
	return c
}

func (c *copyIn) wait() error {
	if !c.finished {
		c.derr, c.finished = <-c.done, true
	}
	return c.derr
}

func (c *copyIn) add(h *tar.Header, r io.Reader) (int64, error) {
	err := c.tw.WriteHeader(h)
	var n int64
	if err == nil {
		n, err = io.Copy(c.tw, r)
	}
	if err != nil {
		c.pw.CloseWithError(err)
		if derr := c.wait(); derr != nil {
			return n, fmt.Errorf("docker cp: %w", derr) // 쓰기가 실패했으면 docker cp 쪽이 진짜 이유다
		}
		return n, err
	}
	return n, nil
}

func (c *copyIn) close() error {
	err := c.tw.Close()
	c.pw.CloseWithError(err)
	if derr := c.wait(); derr != nil {
		return fmt.Errorf("%s 넣기 실패: %w", c.service, derr)
	}
	return err
}

func (c *copyIn) abort() {
	c.pw.CloseWithError(errors.New("되돌리기를 그만뒀습니다"))
	c.wait()
}

// restoreHost는 서버 경로 항목 하나를 제자리에 쓴다. 쓴 바이트 수.
func restoreHost(root string, allowed []string, h *tar.Header, r io.Reader) (int64, error) {
	p := path.Clean("/" + strings.TrimPrefix(h.Name, "host/"))
	var base string
	for _, a := range allowed {
		if under(p, a) && len(a) > len(base) {
			base = a
		}
	}
	if base == "" {
		return 0, fmt.Errorf("사본의 서버 경로 %s가 백업한 경로 밖입니다", p)
	}
	for _, d := range denyHost {
		if under(p, d) {
			return 0, fmt.Errorf("%s: 이 경로에는 되돌릴 수 없습니다", p)
		}
	}
	full := filepath.Join(root, filepath.FromSlash(p))
	if err := noLinkBetween(root, base, p); err != nil {
		return 0, err
	}
	mode := fs.FileMode(h.Mode) & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	switch h.Typeflag {
	case tar.TypeDir:
		st, err := os.Lstat(full)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.MkdirAll(full, 0o700); err != nil {
				return 0, err
			}
		case err != nil:
			return 0, err
		case !st.IsDir():
			return 0, fmt.Errorf("%s: 지금은 폴더가 아니라 되돌리지 않습니다", p)
		}
		return 0, setMeta(full, h, mode, false)
	case tar.TypeReg:
		if st, err := os.Lstat(full); err == nil && st.IsDir() {
			return 0, fmt.Errorf("%s: 지금은 폴더라 되돌리지 않습니다", p)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return 0, err
		}
		f, err := os.CreateTemp(filepath.Dir(full), ".douve-restore-*")
		if err != nil {
			return 0, err
		}
		tmp := f.Name()
		n, err := io.Copy(f, r)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = setMeta(tmp, h, mode, false)
		}
		if err == nil {
			err = os.Rename(tmp, full)
		}
		if err != nil {
			os.Remove(tmp)
			return n, fmt.Errorf("%s: %w", p, err)
		}
		return n, nil
	case tar.TypeSymlink:
		if st, err := os.Lstat(full); err == nil {
			if st.IsDir() {
				return 0, fmt.Errorf("%s: 지금은 폴더라 되돌리지 않습니다", p)
			}
			if err := os.Remove(full); err != nil {
				return 0, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return 0, err
		}
		if err := os.Symlink(h.Linkname, full); err != nil {
			return 0, err
		}
		return 0, setMeta(full, h, 0, true)
	}
	return 0, nil // 그 밖의 종류는 담지 않는다 (Make도 담지 않는다)
}

// noLinkBetween: base부터 p의 부모까지 링크가 없어야 한다 (사본 안 링크를 거쳐 다른 곳에 쓰지 않게).
// base 위쪽(/var/run 같은 배포판 링크)과 p 자신은 보지 않는다.
func noLinkBetween(root, base, p string) error {
	if p == base {
		return nil
	}
	cur := base
	check := func() error {
		if st, err := os.Lstat(filepath.Join(root, filepath.FromSlash(cur))); err == nil && st.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s: 링크(%s)를 거쳐 쓰지 않습니다", p, cur)
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	for _, part := range strings.Split(strings.Trim(strings.TrimPrefix(path.Dir(p), base), "/"), "/") {
		if part == "" {
			continue
		}
		cur = path.Join(cur, part)
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

// setMeta는 주인·권한·시각을 맞춘다. root가 아니면(시험) 주인은 건너뛴다.
func setMeta(full string, h *tar.Header, mode fs.FileMode, link bool) error {
	if os.Geteuid() == 0 {
		if err := os.Lchown(full, h.Uid, h.Gid); err != nil {
			return err
		}
	}
	if link {
		return nil
	}
	if err := os.Chmod(full, mode); err != nil {
		return err
	}
	if !h.ModTime.IsZero() {
		_ = os.Chtimes(full, h.ModTime, h.ModTime)
	}
	return nil
}
