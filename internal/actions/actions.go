// Package actions는 사람의 패스키로 서명하는 서버 작업의 이름이다. 서명 문장
// `douve-server-action:v1 · 서버 id · <작업> · 시각 · 1회용 값`의 <작업> 자리에 들어간다.
// Hub와 Agent가 이 패키지를 함께 써서 같은 문자열을 만든다.
package actions

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Uninstall은 그 서버의 Douve Agent 지우기다 (서버 삭제와 함께).
const Uninstall = "agent-uninstall"

// AppTarget은 앱 작업 이름에 들어가는 앱이다: root 앱은 프로젝트 이름, 계정(rootless Podman) 앱은 "계정/프로젝트".
// 프로젝트 이름에는 "/"가 없으므로 둘이 겹치지 않는다 (root 앱에 받은 서명을 같은 이름의 계정 앱에 쓰지 못한다).
func AppTarget(owner, project string) string {
	if owner == "" {
		return project
	}
	return owner + "/" + project
}

// Import는 compose 앱의 평문 비밀값을 보관함으로 옮기기다.
func Import(project string) string { return "app-import:" + project }

// Deploy는 보관함 값을 채워 compose 앱 배포하기다.
func Deploy(project string) string { return "app-deploy:" + project }

// Restart는 앱 다시 시작하기다 (compose restart · Quadlet 유닛 restart). 설정·비밀값은 바꾸지 않는다.
func Restart(project string) string { return "app-restart:" + project }

// Logs는 앱의 최근 로그 읽기다. 로그에 비밀값이 섞일 수 있어 사람의 서명을 받는다 (Hub 혼자서는 못 읽게).
func Logs(project string) string { return "app-logs:" + project }

// Reveal은 보관함 값 보기다. epk는 결과를 받을 브라우저 임시 공개키 (지문으로 묶어 Hub가 바꿔치지 못하게).
func Reveal(name, epk string) string { return "secret-reveal:" + name + ":" + KeyHash(epk) }

// SecretCopy는 보관함 값을 새 이름으로 복사하기다 (Agent가 풀어 새 이름으로 다시 봉인한다. 옛 값은 그대로).
// 계정 앱으로 옮길 때 이름을 "<계정>."으로 맞추는 데 쓴다.
func SecretCopy(from, to string) string { return "secret-copy:" + from + ":" + to }

// SecretCopyMany는 여러 값을 한 번의 승인으로 복사하기다: "secret-copy:<옛>:<새>,<옛>:<새>…" (하나면 SecretCopy와 같다).
// 이름에는 ":"·","가 없다 (보관함 이름 규칙).
func SecretCopyMany(pairs [][2]string) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p[0] + ":" + p[1]
	}
	return "secret-copy:" + strings.Join(parts, ",")
}

// EncodeCopyPairs·DecodeCopyPairs: "<옛>:<새>,…" 꼴 (Hub가 요청에 담아 두는 값).
func EncodeCopyPairs(pairs [][2]string) string {
	return strings.TrimPrefix(SecretCopyMany(pairs), "secret-copy:")
}

func DecodeCopyPairs(s string) [][2]string {
	var out [][2]string
	for _, p := range strings.Split(s, ",") {
		if from, to, ok := strings.Cut(p, ":"); ok && from != "" && to != "" {
			out = append(out, [2]string{from, to})
		}
	}
	return out
}

// KeyHash는 공개키 문자열의 짧은 지문이다: base64url(SHA-256).
func KeyHash(pub string) string {
	s := sha256.Sum256([]byte(pub))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// Fix는 보안 점검표 고치기다.
func Fix(check string) string { return "fix:" + check }

// Fixable은 고칠 수 있는 점검 항목 id다 (Hub는 이 목록만 서명을 받고, Agent는 이 목록만 고친다).
// ssh_scope_internal·ssh_scope_any는 점검 항목 ssh_scope(SSH 접속 범위)를 어느 쪽으로 바꿀지다.
var Fixable = map[string]bool{"ssh_password": true, "ssh_root": true, "auto_updates": true, "time_sync": true,
	"ssh_scope_internal": true, "ssh_scope_any": true}

// FilePut은 파일 올리기다 (크기·SHA-256까지 서명해 Hub가 내용을 바꿔치지 못하게).
func FilePut(user string, size int64, sha256hex, path string) string {
	return "file-put:" + user + ":" + strconv.FormatInt(size, 10) + ":" + sha256hex + ":" + path
}

// BackupRestore는 백업 사본 되돌리기다. 사본(만든 시각·SHA-256)과 무엇을 되돌릴지(RestoreSelection)까지
// 서명해, 장악된 Hub가 다른(옛) 사본이나 더 많은 것으로 바꿔치지 못하게 한다.
func BackupRestore(name string, created int64, sha256hex, selection string) string {
	return "backup-restore:" + name + ":" + strconv.FormatInt(created, 10) + ":" + sha256hex + ":" + KeyHash(selection)
}

// RestoreSelection은 되돌릴 것의 정해진 글자 표현이다: 서비스 이름(정렬, 중복 없음)과 서버 경로 여부.
func RestoreSelection(services []string, host bool) string {
	ss := append([]string{}, services...)
	sort.Strings(ss)
	ss = slices.Compact(ss)
	h := "0"
	if host {
		h = "1"
	}
	return "services=" + strings.Join(ss, ",") + ";host=" + h
}

// SSHKey는 douve ssh 접속 한 번을 임시 공개키에 허락하기다 (키까지 서명해 Hub가 자기 키로 바꿔치지 못하게).
func SSHKey(account, publicKey string) string { return "ssh-key:" + account + ":" + KeyHash(publicKey) }

// Desktop은 원격 화면 열기의 작업 이름이다 (docs/desktop.md). 계정까지 서명한다.
func Desktop(account string) string { return "desktop:" + account }

// FileGet은 파일 내려받기다.
func FileGet(user, path string) string { return "file-get:" + user + ":" + path }

// ValidFilePath는 전송 경로 형식이다: 1~4096바이트, 제어 문자 없음, 디렉터리(/로 끝남) 아님, ~로 시작하지
// 않음 (셸이 펼치지 않으므로 화면이 "~/a"를 "a"로 바꿔 보낸다). 상대 경로는 홈 기준.
func ValidFilePath(p string) bool {
	if p == "" || len(p) > 4096 || strings.HasPrefix(p, "~") || strings.HasSuffix(p, "/") ||
		strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") || p == "." || p == ".." {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
