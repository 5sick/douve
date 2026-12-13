// Package termauth는 터미널을 열기 전에 Agent가 직접 하는 확인이다. Hub를 믿지 않아도 되게 한다.
//
// 터미널을 열 때마다 사용자는 패스키로 "이 서버(node), 이 계정(user), 지금(ts), 1회용 값(nonce)"에
// 서명한다 (WebAuthn assertion, challenge = SHA-256(문장)). Agent는 자기가 믿는 패스키 목록(신뢰 목록)으로
// 서명을 검증한 뒤에만 셸을 띄운다. Hub가 장악돼도 사용자의 패스키 없이는 터미널을 열 수 없다.
//
// 신뢰 목록은 Agent가 처음 받을 때(그리고 관리자 패스키가 아직 하나도 없는 동안)만 그대로 믿는다
// (등록과 같은 시점의 신뢰, TOFU). 그다음부터는 지금 목록에 있는 관리자 패스키의 서명이 있어야
// 바꾼다. 버전은 늘기만 한다 (옛 목록 재전송 방지).
// 목록은 Agent 상태 디렉터리에 있어 Hub가 직접 고칠 수 없다. 처음부터 다시 받으려면 서버에서
// root로 `douve-agent terminal-trust reset`.
package termauth

import (
	"strings"

	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/5sick/douve/internal/webauthn"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/5sick/douve/internal/vault"
)

// 서명하는 문장의 머리말. Hub(cluster/term_trust.cc)와 같아야 한다.
const (
	openPrefix   = "douve-terminal-open:v1\n"
	trustPrefix  = "douve-terminal-trust:v1\n"
	actionPrefix = "douve-server-action:v1\n" // 서버를 바꾸는 작업 (보안 점검표 고치기 등)
	// Agent 업데이트 승인. 터치 한 번으로 여러 서버를 승인하므로 서버 목록까지 서명한다.
	releasePrefix = "douve-agent-release:v1\n"
)

// 서명 시각 허용 범위 (Hub·Agent 시계 차이 + 패스키 터치 시간)
const MaxSkew = 2 * time.Minute

// COSE 알고리즘 (WebAuthn에서 쓰는 것만)
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// FileName은 상태 디렉터리 안의 신뢰 목록 파일이다.
const FileName = "terminal-trust.json"

var b64 = base64.RawURLEncoding

// Key는 터미널을 열 수 있는 패스키 하나.
type Key struct {
	ID    string  `json:"id"` // credential id (base64url)
	Alg   int     `json:"alg"`
	X     string  `json:"x,omitempty"` // ES256: x, y / EdDSA: x
	Y     string  `json:"y,omitempty"`
	N     string  `json:"n,omitempty"` // RS256
	E     string  `json:"e,omitempty"`
	User  string  `json:"user"`            // 표시용 (이메일)
	Admin bool    `json:"admin,omitempty"` // 모든 서버 + 신뢰 목록 변경 서명
	Nodes []int64 `json:"nodes,omitempty"` // 관리자가 아니면 이 서버들만
	// Logins는 일반 사용자의 서버 계정이다: 그 서버에 그 계정으로 들어가는 일(터미널·원격 화면·ssh)만 된다.
	// 파일 전송·고치기 같은 서버 작업(root로 도는 일)에는 쓸 수 없다.
	Logins []Login `json:"logins,omitempty"`
}

// Login은 일반 사용자가 들어갈 수 있는 서버와 계정 하나.
type Login struct {
	Node    int64  `json:"node"`
	Account string `json:"account"`
}

// Trust는 신뢰 목록 내용이다 (Hub가 만든 문자열을 그대로 서명·저장한다).
type Trust struct {
	V       int    `json:"v"`
	Version int64  `json:"version"`
	Origin  string `json:"origin"` // 패스키 서명이 나온 웹 주소 (https://douve.example.com)
	RPID    string `json:"rp_id"`
	Keys    []Key  `json:"keys"`
	// BackupKey는 앱 데이터 백업의 복구 공개키다 (vault 형식, 관리자가 서버 밖에 개인키를 둔다).
	// 신뢰 목록에 넣어 관리자 서명 없이는 바꿀 수 없게 한다 (Hub가 자기 키로 바꿔치기 못 하게).
	BackupKey string `json:"backup_key,omitempty"`
}

// Assertion은 WebAuthn 서명 결과 (모두 base64url).
type Assertion struct {
	ID         string `json:"id"`
	ClientData string `json:"client_data"`
	AuthData   string `json:"auth_data"`
	Signature  string `json:"sig"`
}

// Record는 Hub가 보내는 신뢰 목록 한 판. 첫 판은 서명이 없을 수 있다.
type Record struct {
	Snapshot string     `json:"snapshot"`
	Sig      *Assertion `json:"sig,omitempty"`
}

// OpenAuth는 터미널 열기 요청에 붙는 서명.
type OpenAuth struct {
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
	Assertion
}

type stored struct {
	Snapshot string     `json:"snapshot"`
	Sig      *Assertion `json:"sig,omitempty"`
	Received int64      `json:"received"`
}

// Store는 신뢰 목록과 최근 쓴 1회용 값을 가진다. 스레드 안전.
type Store struct {
	path    string
	now     func() time.Time
	started time.Time // 이보다 먼저 만든 서명은 받지 않는다 (1회용 값 기록은 메모리라 재시작 후 재사용 방지)

	mu     sync.Mutex
	locked error // 신뢰 목록을 읽을 수 없음: 터미널도, 목록 변경도 거부 (처음처럼 믿지 않는다)
	cur    *Trust
	seen   map[string]time.Time // nonce → 만료
	keyed  map[string]*Key
}

// Open은 상태 디렉터리의 신뢰 목록을 읽는다 (없으면 빈 상태: 처음 받는 목록을 믿는다).
func Open(stateDir string) (*Store, error) {
	s := &Store{path: filepath.Join(stateDir, FileName), now: time.Now, started: time.Now(), seen: map[string]time.Time{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var st stored
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	t, err := Parse(st.Snapshot)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.path, err)
	}
	s.set(t)
	return s, nil
}

// Locked는 신뢰 목록 파일을 읽을 수 없을 때 쓴다. 이때 빈 목록으로 시작하면 Hub가 보내는 목록을
// 처음처럼 믿게 되므로, 터미널 열기와 목록 변경을 모두 거부한다 (Agent의 다른 기능은 그대로).
func Locked(stateDir string, err error) *Store {
	return &Store{path: filepath.Join(stateDir, FileName), now: time.Now, seen: map[string]time.Time{},
		locked: fmt.Errorf("터미널 신뢰 목록을 읽을 수 없어 터미널을 열지 않습니다: %w", err)}
}

// Reset은 신뢰 목록을 지운다 (다음에 Hub가 보내는 목록을 처음처럼 믿는다). root만 쓰는 명령.
func Reset(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Current는 지금 신뢰 목록 (없으면 nil).
func (s *Store) Current() *Trust {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

func (s *Store) set(t *Trust) {
	s.cur = t
	s.keyed = map[string]*Key{}
	for i := range t.Keys {
		s.keyed[t.Keys[i].ID] = &t.Keys[i]
	}
}

// Parse는 신뢰 목록 문자열을 읽고 형식을 확인한다.
func Parse(snapshot string) (*Trust, error) {
	if len(snapshot) > 1<<20 {
		return nil, errors.New("신뢰 목록이 너무 큽니다")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(snapshot)))
	dec.DisallowUnknownFields()
	var t Trust
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("신뢰 목록 형식: %w", err)
	}
	if t.V != 1 || t.Version <= 0 || t.Origin == "" || t.RPID == "" {
		return nil, errors.New("신뢰 목록 형식: v·version·origin·rp_id 필요")
	}
	if t.BackupKey != "" {
		if _, err := vault.ParsePublicKey(t.BackupKey); err != nil {
			return nil, errors.New("신뢰 목록: 백업 복구 키 형식 오류")
		}
	}
	ids := map[string]bool{}
	for i := range t.Keys {
		k := &t.Keys[i]
		if ids[k.ID] {
			return nil, fmt.Errorf("신뢰 목록: 같은 패스키가 두 번 (%s)", k.ID)
		}
		ids[k.ID] = true
		if _, err := k.publicKey(); err != nil {
			return nil, fmt.Errorf("신뢰 목록: %s: %w", k.User, err)
		}
		for _, l := range k.Logins {
			if l.Node <= 0 || !ValidAccount(l.Account) {
				return nil, fmt.Errorf("신뢰 목록: %s: 서버 계정 형식 오류", k.User)
			}
		}
	}
	return &t, nil
}

func decodeField(s string, want int) ([]byte, error) {
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if want > 0 && len(b) != want {
		return nil, fmt.Errorf("길이 %d (기대 %d)", len(b), want)
	}
	return b, nil
}

func (k *Key) publicKey() (crypto.PublicKey, error) {
	if _, err := b64.DecodeString(k.ID); err != nil || k.ID == "" {
		return nil, errors.New("잘못된 패스키 id")
	}
	switch k.Alg {
	case AlgES256:
		x, err1 := decodeField(k.X, 32)
		y, err2 := decodeField(k.Y, 32)
		if err1 != nil || err2 != nil {
			return nil, errors.New("잘못된 P-256 키")
		}
		// 곡선 위의 점인지까지 확인한다
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	case AlgEdDSA:
		x, err := decodeField(k.X, ed25519.PublicKeySize)
		if err != nil {
			return nil, errors.New("잘못된 Ed25519 키")
		}
		return ed25519.PublicKey(x), nil
	case AlgRS256:
		n, err1 := decodeField(k.N, 0)
		e, err2 := decodeField(k.E, 0)
		if err1 != nil || err2 != nil || len(n) < 256 || len(n) > 1024 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("잘못된 RSA 키")
		}
		ev := 0
		for _, c := range e {
			ev = ev<<8 | int(c)
		}
		if ev < 3 || ev%2 == 0 {
			return nil, errors.New("잘못된 RSA 지수")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}, nil
	}
	return nil, fmt.Errorf("지원하지 않는 알고리즘 %d", k.Alg)
}

func (t *Trust) hasAdmin() bool {
	for _, k := range t.Keys {
		if k.Admin {
			return true
		}
	}
	return false
}

func (k *Key) allows(nodeID int64) bool {
	if k.Admin {
		return true
	}
	for _, n := range k.Nodes {
		if n == nodeID {
			return true
		}
	}
	return false
}

// login: 일반 사용자 키가 이 서버에서 account 계정으로 들어갈 수 있는가
func (k *Key) login(nodeID int64, account string) bool {
	for _, l := range k.Logins {
		if l.Node == nodeID && l.Account == account && account != "" {
			return true
		}
	}
	return false
}

// ValidAccount는 서버 계정 이름 형식이다 (Agent의 원격 화면·ssh가 받는 형식과 같다. root는 받지 않는다).
func ValidAccount(name string) bool {
	if name == "" || len(name) > 32 || name == "root" {
		return false
	}
	for i, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c == '_':
		case i > 0 && (c >= '0' && c <= '9' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// verify는 WebAuthn 서명(§7.2)을 확인한다: 형식(webauthn.get), challenge, origin, rpIdHash, 사용자 확인(UP·UV),
// 서명. 검증은 Hub 로그인과 같은 internal/webauthn이 하고, 여기서는 실패 이유를 화면에 보일 문구로 바꾼다.
func verify(k *Key, t *Trust, a *Assertion, challenge []byte) error {
	pub, err := k.publicKey()
	if err != nil {
		return err
	}
	cd, err1 := b64.DecodeString(a.ClientData)
	ad, err2 := b64.DecodeString(a.AuthData)
	sig, err3 := b64.DecodeString(a.Signature)
	if err1 != nil || err2 != nil || err3 != nil || len(cd) > 8192 || len(ad) > 8192 || len(sig) > 1024 {
		return errors.New("서명 형식 오류")
	}
	_, err = webauthn.VerifyAssertionKey(cd, ad, sig, pub,
		webauthn.Expectations{Challenge: challenge, Origin: t.Origin, RPID: t.RPID, RequireUV: true})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, webauthn.ErrType):
		return errors.New("서명 종류가 다릅니다")
	case errors.Is(err, webauthn.ErrChallenge):
		return errors.New("서명한 내용이 요청과 다릅니다")
	case errors.Is(err, webauthn.ErrOrigin):
		return fmt.Errorf("다른 주소에서 만든 서명입니다 (%s)", strings.TrimPrefix(err.Error(), webauthn.ErrOrigin.Error()+": "))
	case errors.Is(err, webauthn.ErrRPID):
		return errors.New("rpId가 다릅니다")
	case errors.Is(err, webauthn.ErrUP), errors.Is(err, webauthn.ErrUV):
		return errors.New("패스키 사용자 확인(UV)이 없습니다")
	case errors.Is(err, webauthn.ErrSignature):
		return errors.New("서명이 맞지 않습니다")
	}
	return fmt.Errorf("서명 형식 오류: %w", err)
}

// OpenStatement는 터미널 열기에 서명하는 문장이다.
func OpenStatement(nodeID int64, user string, ts int64, nonce string) string {
	return openPrefix + strconv.FormatInt(nodeID, 10) + "\n" + user + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce
}

// ActionStatement는 서버를 바꾸는 작업(action, 예: "fix:ssh_password")에 서명하는 문장이다.
func ActionStatement(nodeID int64, action string, ts int64, nonce string) string {
	return actionPrefix + strconv.FormatInt(nodeID, 10) + "\n" + action + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce
}

// ReleaseApprovalMaxAge는 업데이트 승인의 유효 기간이다. 한 대씩 올리는 데 시간이 걸리고 그사이 Agent가
// 재시작하므로, 터미널 서명처럼 2분·재시작 전 서명 거부를 쓰지 않는다. 같은 승인을 다시 써도 같은 판을
// 다시 설치할 뿐이고 이전 판으로 내리는 것은 Agent가 따로 막는다.
const ReleaseApprovalMaxAge = 24 * time.Hour

// ReleaseApproval은 관리자 패스키의 Agent 업데이트 승인이다.
type ReleaseApproval struct {
	Nodes []int64 `json:"nodes"` // 승인한 서버 id (오름차순, 중복 없음)
	OpenAuth
}

// ReleaseStatement는 Agent 업데이트 승인에 서명하는 문장이다. sumsSHA256은 SHA256SUMS 원문의 SHA-256(16진수)이다.
func ReleaseStatement(version, sumsSHA256 string, nodes []int64, ts int64, nonce string) string {
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = strconv.FormatInt(n, 10)
	}
	return releasePrefix + version + "\n" + sumsSHA256 + "\n" + strings.Join(ids, ",") + "\n" +
		strconv.FormatInt(ts, 10) + "\n" + nonce
}

func validReleaseInput(version, sumsSHA256 string, nodes []int64) error {
	if version == "" || len(version) > 64 || strings.ContainsAny(version, "\n\r") {
		return errors.New("잘못된 버전")
	}
	if len(sumsSHA256) != 64 || strings.Trim(sumsSHA256, "0123456789abcdef") != "" {
		return errors.New("잘못된 체크섬")
	}
	if len(nodes) == 0 || len(nodes) > 1000 {
		return errors.New("승인한 서버 목록이 비어 있거나 너무 깁니다")
	}
	for i, n := range nodes {
		if n <= 0 || (i > 0 && n <= nodes[i-1]) {
			return errors.New("승인한 서버 목록 형식이 잘못되었습니다")
		}
	}
	return nil
}

// CheckRelease는 이 서버(nodeID)가 version(체크섬 목록 sumsSHA256)으로 업데이트해도 되는지 관리자 패스키 승인으로
// 확인한다. 성공하면 승인한 사람을 돌려준다.
func (s *Store) CheckRelease(nodeID int64, version, sumsSHA256 string, a *ReleaseApproval) (string, error) {
	if a == nil {
		return "", errors.New("업데이트 승인이 없습니다")
	}
	if err := validReleaseInput(version, sumsSHA256, a.Nodes); err != nil {
		return "", err
	}
	if !slices.Contains(a.Nodes, nodeID) {
		return "", errors.New("이 서버는 승인 대상이 아닙니다")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked != nil {
		return "", s.locked
	}
	if s.cur == nil {
		return "", errors.New("이 서버가 아직 터미널 신뢰 목록을 받지 못했습니다")
	}
	now := s.now()
	ts := time.Unix(a.TS, 0)
	if ts.After(now.Add(MaxSkew)) || ts.Before(now.Add(-ReleaseApprovalMaxAge)) {
		return "", errors.New("업데이트 승인 시각이 유효 기간 밖입니다")
	}
	if len(a.Nonce) < 16 || len(a.Nonce) > 64 {
		return "", errors.New("잘못된 1회용 값")
	}
	k := s.keyed[a.ID]
	if k == nil {
		return "", errors.New("이 서버가 모르는 패스키입니다 (관리자가 신뢰 목록 변경을 승인해야 합니다)")
	}
	if !k.Admin {
		return "", errors.New("업데이트는 관리자 패스키만 승인할 수 있습니다")
	}
	sum := sha256.Sum256([]byte(ReleaseStatement(version, sumsSHA256, a.Nodes, a.TS, a.Nonce)))
	if err := verify(k, s.cur, &a.Assertion, sum[:]); err != nil {
		return "", err
	}
	return k.User, nil
}

// TrustChallenge는 신뢰 목록 변경에 서명하는 challenge다.
func TrustChallenge(snapshot string) []byte {
	h := sha256.Sum256([]byte(trustPrefix + snapshot))
	return h[:]
}

// CheckOpen은 이 서버(nodeID)에서 user 계정 터미널을 열어도 되는지 사용자의 패스키 서명으로 확인한다.
// 성공하면 서명한 사람(신뢰 목록의 user)과, 그 키가 일반 사용자 키(그 계정으로만 들어갈 수 있음)인지 돌려준다.
// member가 true면 부르는 쪽은 그 계정이 sudo 없는 일반 계정인지 확인해야 한다.
func (s *Store) CheckOpen(nodeID int64, user string, a *OpenAuth) (who string, member bool, err error) {
	if a == nil {
		return "", false, errors.New("패스키 서명이 없는 요청입니다 (Hub를 업데이트하세요)")
	}
	return s.check(nodeID, OpenStatement(nodeID, user, a.TS, a.Nonce), user, a)
}

// CheckAction은 이 서버(nodeID)에서 action을 해도 되는지 사용자의 패스키 서명으로 확인한다 (터미널과 같은 권한).
// 일반 사용자 키는 받지 않는다.
func (s *Store) CheckAction(nodeID int64, action string, a *OpenAuth) (string, error) {
	if a == nil {
		return "", errors.New("패스키 서명이 없는 요청입니다 (Hub를 업데이트하세요)")
	}
	who, _, err := s.check(nodeID, ActionStatement(nodeID, action, a.TS, a.Nonce), "", a)
	return who, err
}

// CheckAccountAction은 account 계정으로 들어가는 action(원격 화면, ssh 키)의 서명을 확인한다.
// action 문자열에 그 계정이 들어 있어야 한다 (부르는 쪽이 internal/actions로 만든다). 반환값은 CheckOpen과 같다.
func (s *Store) CheckAccountAction(nodeID int64, account, action string, a *OpenAuth) (who string, member bool, err error) {
	if a == nil {
		return "", false, errors.New("패스키 서명이 없는 요청입니다 (Hub를 업데이트하세요)")
	}
	return s.check(nodeID, ActionStatement(nodeID, action, a.TS, a.Nonce), account, a)
}

// check: account가 비어 있지 않으면 "그 계정으로 들어가는 일"이라 일반 사용자 키(Logins)도 받는다.
func (s *Store) check(nodeID int64, statement, account string, a *OpenAuth) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked != nil {
		return "", false, s.locked
	}
	if s.cur == nil {
		return "", false, errors.New("이 서버가 아직 터미널 신뢰 목록을 받지 못했습니다")
	}
	now := s.now()
	for n, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, n)
		}
	}
	ts := time.Unix(a.TS, 0)
	if ts.Before(now.Add(-MaxSkew)) || ts.After(now.Add(MaxSkew)) {
		return "", false, errors.New("서명 시각이 맞지 않습니다 (서버 시계를 확인하세요)")
	}
	if a.TS < s.started.Unix()-1 {
		return "", false, errors.New("이 서버가 다시 시작하기 전에 만든 서명입니다. 다시 여세요")
	}
	if len(a.Nonce) < 16 || len(a.Nonce) > 64 {
		return "", false, errors.New("잘못된 1회용 값")
	}
	if _, used := s.seen[a.Nonce]; used {
		return "", false, errors.New("이미 쓴 서명입니다")
	}
	k := s.keyed[a.ID]
	if k == nil {
		return "", false, errors.New("이 서버가 모르는 패스키입니다 (관리자가 신뢰 목록 변경을 승인해야 합니다)")
	}
	member := false
	if !k.allows(nodeID) {
		if !k.login(nodeID, account) {
			return "", false, errors.New("이 패스키는 이 서버의 터미널 권한이 없습니다")
		}
		member = true
	}
	sum := sha256.Sum256([]byte(statement))
	if err := verify(k, s.cur, &a.Assertion, sum[:]); err != nil {
		return "", false, err
	}
	s.seen[a.Nonce] = ts.Add(MaxSkew + time.Minute)
	return k.User, member, nil
}

// ErrUntrustedChange는 지금 목록의 관리자 서명이 없는 변경이다 (Hub가 아직 승인받지 않음).
var ErrUntrustedChange = errors.New("관리자 패스키 서명이 없는 신뢰 목록 변경")

// Apply는 Hub가 보낸 신뢰 목록들을 버전 순서로 적용한다. 바뀌었으면 changed=true.
func (s *Store) Apply(recs []Record) (changed bool, err error) {
	parsed := make([]struct {
		t *Trust
		r Record
	}, 0, len(recs))
	for _, r := range recs {
		t, e := Parse(r.Snapshot)
		if e != nil {
			return false, e
		}
		parsed = append(parsed, struct {
			t *Trust
			r Record
		}{t, r})
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].t.Version < parsed[j].t.Version })
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked != nil {
		return false, s.locked
	}
	if len(parsed) == 0 {
		return false, nil
	}
	// 처음이거나 아직 관리자 패스키가 하나도 없으면 (설치 직후 등, 아무도 터미널을 열 수 없는 상태)
	// 가장 새 판을 서명 없이 믿는다. 관리자 키가 생긴 뒤부터는 그 키의 서명이 있어야 바뀐다.
	if s.cur == nil || !s.cur.hasAdmin() {
		last := parsed[len(parsed)-1]
		if s.cur != nil && last.t.Version <= s.cur.Version {
			return false, nil
		}
		if e := s.save(last.r); e != nil {
			return false, e
		}
		s.set(last.t)
		return true, nil
	}
	for _, p := range parsed {
		if p.t.Version <= s.cur.Version {
			continue
		}
		if p.r.Sig == nil {
			err = ErrUntrustedChange
			continue
		}
		signer := s.keyed[p.r.Sig.ID]
		if signer == nil || !signer.Admin {
			err = fmt.Errorf("버전 %d: 이 서버가 믿는 관리자 패스키의 서명이 아닙니다", p.t.Version)
			continue
		}
		if e := verify(signer, s.cur, p.r.Sig, TrustChallenge(p.r.Snapshot)); e != nil {
			err = fmt.Errorf("버전 %d: %w", p.t.Version, e)
			continue
		}
		if e := s.save(p.r); e != nil {
			return changed, e
		}
		s.set(p.t)
		changed, err = true, nil
	}
	return changed, err
}

func (s *Store) save(r Record) error {
	b, _ := json.MarshalIndent(stored{Snapshot: r.Snapshot, Sig: r.Sig, Received: s.now().Unix()}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
