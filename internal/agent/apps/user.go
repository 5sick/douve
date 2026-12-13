package apps

// 계정(rootless Podman) 앱: 명령·파일을 그 계정 권한으로 다룬다 (docs/podman.md 2단계).
//
// 도우미는 root로 돈다. 계정 앱의 compose 파일·폴더는 그 계정이 마음대로 바꿀 수 있으므로, root로 읽고 쓰면
// 계정이 심어 둔 심볼릭 링크로 시스템 파일을 덮거나 읽을 수 있다. 그래서 계정 앱은
//   - podman compose를 그 계정의 systemd 안에서 (systemd-run --machine=<계정>@ --user)
//   - 파일 읽기·쓰기·덮어쓰기 파일도 그 계정 권한의 명령으로
//   - 보관함 값은 "<계정>."으로 시작하는 이름만 (남의 값 이름을 compose 파일에 적어 빼 가지 못하게)

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var ownerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ValidOwner는 계정 앱으로 다룰 수 있는 계정 이름이다 (보관함 이름의 앞부분이 되므로 그 규칙에 맞는 것만).
func ValidOwner(s string) bool { return ownerRe.MatchString(s) }

// UserExec는 owner 계정 권한으로 명령을 실행하고 표준 출력을 돌려준다 (시험에서 바꾼다).
var UserExec = func(ctx context.Context, owner string, stdin []byte, name string, args ...string) ([]byte, error) {
	cmdName, cmdArgs := userCommand(owner, name, args)
	cmd := exec.CommandContext(ctx, cmdName, cmdArgs...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%v %s", err, firstLine(stderr.String()))
	}
	return out, nil
}

// userCommand는 owner 권한으로 돌릴 명령줄이다. root가 아니면(개발·시험) 자기 계정만 직접 실행한다.
func userCommand(owner, name string, args []string) (string, []string) {
	return userCommandFor(os.Geteuid() == 0, owner, name, args)
}

func userCommandFor(root bool, owner, name string, args []string) (string, []string) {
	if !root {
		return name, args
	}
	return "systemd-run", append([]string{"--machine=" + owner + "@", "--user", "--pipe", "--wait", "--quiet", "--collect",
		"--", name}, args...)
}

func checkSelf(owner string) error {
	if os.Geteuid() == 0 {
		return nil
	}
	if u, err := user.Current(); err != nil || u.Username != owner {
		return fmt.Errorf("root가 아니면 자기 계정 앱만: %s", owner)
	}
	return nil
}

// runner는 이 앱의 명령을 부를 Runner다: 계정 앱이면 그 계정으로.
func (p Project) runner(run Runner) Runner {
	if p.Owner == "" {
		return run
	}
	return func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if !ValidOwner(p.Owner) {
			return nil, errors.New("잘못된 계정 이름")
		}
		if err := checkSelf(p.Owner); err != nil {
			return nil, err
		}
		n, a := userCommand(p.Owner, name, args)
		return run(ctx, stdin, n, a...)
	}
}

func userCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

// read는 작은 일반 파일만 읽는다 (심볼릭 링크·1MB 넘는 파일은 거부). 권한 비트도 돌려준다.
func (p Project) read(path string) ([]byte, os.FileMode, error) {
	if p.Owner == "" {
		b, st, err := readSmall(path)
		if err != nil {
			return nil, 0, err
		}
		return b, st.Mode().Perm(), nil
	}
	if !ValidOwner(p.Owner) {
		return nil, 0, errors.New("잘못된 계정 이름")
	}
	if err := checkSelf(p.Owner); err != nil {
		return nil, 0, err
	}
	ctx, cancel := userCtx()
	defer cancel()
	out, err := UserExec(ctx, p.Owner, nil, "/bin/sh", "-c",
		`[ -f "$1" ] && [ ! -L "$1" ] || exit 3; s=$(stat -c %s -- "$1") || exit 3; [ "$s" -le 1048576 ] || exit 4; stat -c %a -- "$1" && exec cat -- "$1"`,
		"sh", path)
	if err != nil {
		return nil, 0, errors.New("일반 파일이 아님")
	}
	mode, data, ok := bytes.Cut(out, []byte("\n"))
	m, perr := strconv.ParseUint(string(mode), 8, 32)
	if !ok || perr != nil {
		return nil, 0, errors.New("파일 정보를 읽지 못함")
	}
	return data, os.FileMode(m).Perm(), nil
}

// write는 파일을 같은 권한으로 바꾼다 (같은 폴더의 임시 파일 → 이름 바꾸기). 계정 앱은 그 계정으로.
func (p Project) write(path string, data []byte, perm os.FileMode) error {
	if p.Owner == "" {
		return writeLike(path, data, perm)
	}
	if !ValidOwner(p.Owner) {
		return errors.New("잘못된 계정 이름")
	}
	if err := checkSelf(p.Owner); err != nil {
		return err
	}
	ctx, cancel := userCtx()
	defer cancel()
	_, err := UserExec(ctx, p.Owner, data, "/bin/sh", "-c",
		`umask 077; t="$(dirname -- "$1")/.$(basename -- "$1").douve-$$"; `+
			`if cat > "$t" && chmod "$2" "$t" && mv -f -- "$t" "$1"; then exit 0; fi; rm -f -- "$t"; exit 1`,
		"sh", path, fmt.Sprintf("%o", perm))
	return err
}

// writeOverrideFile은 배포 때 값이 든 덮어쓰기 파일을 만든다. 계정 앱은 그 계정의 런타임 폴더(/run/user/<uid>/douve)에
// 그 계정 소유 0600으로 (compose가 그 계정으로 읽는다). 돌려준 remove로 지운다.
func (p Project) writeOverrideFile(runtimeDir string, b []byte) (file string, remove func(), err error) {
	if p.Owner == "" {
		file, err = writeOverrideBytes(runtimeDir, b)
		return file, func() { os.Remove(file) }, err
	}
	if !ValidOwner(p.Owner) {
		return "", nil, errors.New("잘못된 계정 이름")
	}
	if err := checkSelf(p.Owner); err != nil {
		return "", nil, err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	ctx, cancel := userCtx()
	defer cancel()
	out, err := UserExec(ctx, p.Owner, b, "/bin/sh", "-c",
		`umask 077; d="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/douve"; mkdir -p -- "$d" && f="$d/override-$1.json" && cat > "$f" && echo "$f"`,
		"sh", hex.EncodeToString(rnd[:]))
	if err != nil {
		return "", nil, fmt.Errorf("덮어쓰기 파일: %v", err)
	}
	file = strings.TrimSpace(string(out))
	if !isOverride(file, runtimeDir) {
		return "", nil, fmt.Errorf("덮어쓰기 파일 위치가 이상합니다: %s", file)
	}
	return file, func() {
		ctx, cancel := userCtx()
		defer cancel()
		_, _ = UserExec(ctx, p.Owner, nil, "rm", "-f", "--", file)
	}, nil
}

// secretBase는 이 앱이 새로 만드는 보관함 이름의 앞부분이다 (계정 앱: "<계정>.<앱>").
func (p Project) secretBase() string {
	if p.Owner != "" {
		return p.Owner + "." + p.Name
	}
	return p.Name
}

// AllowedSecret: 이 앱이 쓸 수 있는 보관함 이름인가. 계정 앱은 "<계정>."으로 시작하는 것만.
func (p Project) AllowedSecret(name string) bool {
	return p.Owner == "" || strings.HasPrefix(name, p.Owner+".")
}
