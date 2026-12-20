// Package release는 서명된 Douve 릴리스(GitHub 릴리스 또는 같은 파일이 든 폴더)를 받아 확인한다.
//
// 설치기(douve-agent install)와 Hub 갱신(douve-hub update)이 함께 쓴다.
// 순서: SHA256SUMS와 SHA256SUMS.minisig를 받아 믿는 키로 서명을 확인하고(신뢰 주석의 version이 판),
// 그다음 필요한 파일만 받아 체크섬을 맞춘다. VERSION 파일은 체크섬 목록에 없어 서명된 판과 같은지만 본다.
package release

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/5sick/douve/internal/sign"
)

// DefaultURL은 공식 최신 릴리스 주소다.
const DefaultURL = "https://github.com/5sick/douve/releases/latest/download"

// maxFile은 받는 파일 하나의 크기 한도다 (바이너리 한 개가 수십 MB).
const maxFile = 128 << 20

// Options는 어디서 받고 무엇을 믿을지다.
type Options struct {
	From string              // 로컬 릴리스 폴더 (비우면 URL에서 받는다)
	URL  string              // 릴리스 주소 (기본 DefaultURL)
	Keys []sign.PublicKey    // 믿는 서명 키 (비우면 공식 키)
	Dir  string              // 받은 파일을 둘 폴더
	T    func(string) string // 메시지 번역 (비우면 그대로)
}

// Release는 서명을 확인한 릴리스다. Get으로 파일을 하나씩 받는다.
type Release struct {
	Version string            // 서명된 판 (신뢰 주석의 version)
	Sums    map[string]string // 파일 이름 → sha256
	o       Options
}

func (o Options) t(s string) string {
	if o.T != nil {
		return o.T(s)
	}
	return s
}

// Open은 체크섬 목록과 서명을 받아 확인한다.
func Open(ctx context.Context, o Options) (*Release, error) {
	if len(o.Keys) == 0 {
		o.Keys = sign.OfficialKeys()
	}
	sums, err := fetch(ctx, o, "SHA256SUMS")
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(sums)
	if err != nil {
		return nil, err
	}
	sigPath, err := fetch(ctx, o, "SHA256SUMS.minisig")
	if err != nil {
		return nil, fmt.Errorf(o.t("릴리스 서명(SHA256SUMS.minisig)을 받지 못했습니다: %w"), err)
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, err
	}
	trusted, err := sign.Verify(o.Keys, b, string(sig))
	if err != nil {
		return nil, fmt.Errorf(o.t("릴리스 서명 확인 실패: %w"), err)
	}
	r := &Release{Version: sign.CommentField(trusted, "version"), Sums: map[string]string{}, o: o}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			r.Sums[strings.TrimPrefix(f[1], "*")] = f[0]
		}
	}
	return r, nil
}

// Has는 체크섬 목록에 그 파일이 있는지다.
func (r *Release) Has(name string) bool { return r.Sums[name] != "" }

// Path는 받은 파일이 놓이는 곳이다.
func (r *Release) Path(name string) string { return filepath.Join(r.o.Dir, name) }

// Get은 파일 하나를 받아 확인하고 경로를 돌려준다.
// VERSION은 서명된 판과 같은지, 나머지는 체크섬 목록과 같은지 본다 (목록에 없는 파일은 거절).
func (r *Release) Get(ctx context.Context, name string) (string, error) {
	if name != "VERSION" && !r.Has(name) {
		return "", fmt.Errorf(r.o.t("%s 체크섬이 맞지 않습니다"), name)
	}
	p, err := fetch(ctx, r.o, name)
	if err != nil {
		return "", err
	}
	if name == "VERSION" {
		v, _ := os.ReadFile(p)
		if strings.TrimSpace(string(v)) != r.Version {
			return "", fmt.Errorf(r.o.t("VERSION(%s)이 서명된 버전(%s)과 다릅니다"), strings.TrimSpace(string(v)), r.Version)
		}
		return p, nil
	}
	got, err := SHA256File(p)
	if err != nil || got != r.Sums[name] {
		return "", fmt.Errorf(r.o.t("%s 체크섬이 맞지 않습니다"), name)
	}
	return p, nil
}

// fetch는 폴더에서 복사하거나 주소에서 받아 o.Dir에 둔다.
func fetch(ctx context.Context, o Options, name string) (string, error) {
	if strings.ContainsAny(name, "/\\") || name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("잘못된 파일 이름: %q", name)
	}
	dst := filepath.Join(o.Dir, name)
	if o.From != "" {
		src, err := os.Open(filepath.Join(o.From, name))
		if err != nil {
			return "", err
		}
		defer src.Close()
		return dst, writeFrom(dst, src)
	}
	base := o.URL
	if base == "" {
		base = DefaultURL
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/"+name, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf(o.t("%s 받기 실패: HTTP %d"), name, resp.StatusCode)
	}
	return dst, writeFrom(dst, resp.Body)
}

func writeFrom(dst string, r io.Reader) error {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, maxFile+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxFile {
		err = errors.New("파일이 너무 큽니다")
	}
	return err
}

// SHA256File은 파일의 sha256 (16진수)이다.
func SHA256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReadKeys는 공개키 파일을 읽는다. 한 줄에 키 하나, 빈 줄·#·"untrusted comment:" 줄은 건너뛴다.
// 키가 하나도 없으면 오류다.
func ReadKeys(path string) ([]sign.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []sign.PublicKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "untrusted comment:") {
			continue
		}
		k, err := sign.ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: 공개키가 없습니다", path)
	}
	return out, nil
}
