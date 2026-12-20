package apps

// 앱 다시 시작·최근 로그 (앱 페이지의 웹 버튼). 둘 다 사람의 패스키 서명을 Agent가 확인한 뒤에만
// 도우미가 실행한다 (cmd/douve-agent/apps.go). 명령은 정해진 것뿐이다: Hub가 보낸 명령이나 경로를 쓰지 않고,
// 이 서버에서 찾은 앱(컨테이너 라벨·systemd 유닛)으로 명령을 만든다.

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"unicode/utf8"
)

// LogLines는 가져올 로그 줄 수다 (compose는 서비스마다).
const LogLines = 200

// LogMax는 돌려줄 로그의 최대 크기다 (끝부분만).
const LogMax = 64 << 10

// LogsResult는 최근 로그다.
type LogsResult struct {
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"` // 앞부분을 잘랐다
}

// lookupUID는 계정의 uid다 (시험에서 바꾼다).
var lookupUID = func(owner string) (string, error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return "", err
	}
	if _, err := strconv.Atoi(u.Uid); err != nil {
		return "", fmt.Errorf("uid를 읽을 수 없습니다: %s", owner)
	}
	return u.Uid, nil
}

func (p Project) checkControl() error {
	if p.Owner != "" && !ValidOwner(p.Owner) {
		return errors.New("잘못된 계정 이름")
	}
	if p.Kind == "quadlet" && !unitRe.MatchString(p.Unit) {
		return fmt.Errorf("잘못된 유닛 이름: %q", p.Unit)
	}
	return nil
}

// Restart는 앱을 다시 시작한다: compose 앱은 `compose restart`(컨테이너를 다시 만들지 않으므로 설정·보관함 값은
// 지난 배포 그대로), Quadlet 앱은 `systemctl restart <유닛>`. 계정 앱은 그 계정으로.
func Restart(ctx context.Context, run Runner, p Project) (*DeployResult, error) {
	if err := p.checkControl(); err != nil {
		return nil, err
	}
	r := p.runner(run)
	var out []byte
	var err error
	if p.Kind == "quadlet" {
		out, err = r(ctx, nil, "systemctl", p.systemctl("restart", p.Unit)...)
	} else {
		out, err = r(ctx, nil, p.Bin(), composeArgs(p, "restart")...)
	}
	res := &DeployResult{Secrets: []string{}, Output: tail(string(out), 1500)}
	if err != nil {
		return res, fmt.Errorf("다시 시작 실패: %v %s", err, lastLines(string(out), 3))
	}
	return res, nil
}

// Logs는 앱의 최근 로그다: compose 앱은 `compose logs --tail`, Quadlet 앱은 journalctl.
// 계정 Quadlet 앱의 로그는 root가 journal에서 그 계정·유닛으로 골라 읽는다 (계정 journal은 설정에 따라
// 그 계정이 못 읽을 수 있다).
func Logs(ctx context.Context, run Runner, p Project) (*LogsResult, error) {
	if err := p.checkControl(); err != nil {
		return nil, err
	}
	n := strconv.Itoa(LogLines)
	var out []byte
	var err error
	switch {
	case p.Kind == "quadlet" && p.Owner == "":
		out, err = run(ctx, nil, "journalctl", "--no-pager", "-o", "short-iso", "-n", n, "-u", p.Unit)
	case p.Kind == "quadlet":
		uid, lerr := lookupUID(p.Owner)
		if lerr != nil {
			return nil, lerr
		}
		out, err = run(ctx, nil, "journalctl", "--no-pager", "-o", "short-iso", "-n", n,
			"_UID="+uid, "_SYSTEMD_USER_UNIT="+p.Unit, "+", "_UID="+uid, "USER_UNIT="+p.Unit)
	default:
		out, err = p.runner(run)(ctx, nil, p.Bin(), composeArgs(p, "logs", "--no-color", "--timestamps", "--tail", n)...)
	}
	if err != nil {
		return nil, fmt.Errorf("로그를 읽지 못했습니다: %v %s", err, lastLines(string(out), 3))
	}
	return tailLog(string(out)), nil
}

// tailLog는 끝부분 LogMax바이트만 남긴다 (글자 중간에서 자르지 않는다).
func tailLog(s string) *LogsResult {
	if len(s) <= LogMax {
		return &LogsResult{Output: s}
	}
	i := len(s) - LogMax
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return &LogsResult{Output: s[i:], Truncated: true}
}
