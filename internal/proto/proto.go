// Package proto는 Hub⇄Agent 웹소켓 메시지 형식이다. 양쪽이 같은 struct를 써서 필드 이름이 어긋나면
// 컴파일이나 시험에서 드러나게 한다 (docs/hub-go.md "Hub↔Agent 메시지").
//
// 선은 그대로 JSON이다 — 옛 Hub·옛 Agent와 섞여도 동작해야 하므로 필드 이름을 바꾸지 않는다.
// 값이 0이거나 빈 필드는 보내지 않는다(omitempty). 받는 쪽은 없는 필드를 0으로 읽으므로 예전과 같다.
// 한 struct가 한 갈래(파일 전송, 터미널 등)의 메시지를 담고, 메시지마다 쓰는 필드는 상수 옆 주석에 적는다.
// 다만 "ok"처럼 빠지면 받는 쪽이 다르게 읽는 필드(옛 Hub의 backup_sent는 ok가 없으면 성공으로 본다)는
// omitempty를 붙이지 않고, 그런 필드가 있는 답 메시지는 따로 struct를 둔다 (AppDone, BackupResult 등).
//
// 안의 내용이 큰 목록(점검 결과·보안 사건·앱 보고 등)은 Agent 쪽 타입을 그대로 보내고 Hub는 any로 받아
// 예전처럼 한 항목씩 걸러 저장한다 (Hub가 Agent 패키지를 가져오지 않게).
//
// 아직 이 패키지로 옮기지 않은 것: 접속·상태(challenge·auth·welcome·update·error·metrics·inventory·config),
// 라우팅 표(edge.Table을 그대로 씀), CLI 요청(expose_req·expose_res — 답의 모양이 요청마다 다름).
// 새 메시지를 옮길 때는 proto_test.go의 고정 JSON에 더해, 선 위 모양이 바뀌지 않았음을 시험으로 남긴다.
package proto

import "github.com/5sick/douve/internal/termauth"

// Msg는 type을 돌려준다 (Hub가 struct로 읽은 진짜 type을 확인할 때).
type Msg interface{ MsgType() string }

func (m *File) MsgType() string { return m.Type }
func (m *Term) MsgType() string { return m.Type }

// 파일 전송 (웹 터미널의 올리기·내려받기)
const (
	// Hub → Agent
	FilePut    = "file_put"    // sid user path size sha256 auth ack_every
	FileGet    = "file_get"    // sid user path auth window
	FileChunk  = "file_chunk"  // sid data
	FileEnd    = "file_end"    // sid
	FileCancel = "file_cancel" // sid
	FileWindow = "file_window" // sid bytes (내려받기: Hub가 브라우저에 넘긴 양)
	// Agent → Hub
	FileReady = "file_ready" // sid ack_every (올리기 준비됨)
	FileAck   = "file_ack"   // sid bytes (올리기: 받아 쓴 양)
	FileData  = "file_data"  // sid data
	FileDone  = "file_done"  // sid size sha256
	FileError = "file_error" // sid error
)

// File은 파일 전송 메시지 하나다. data는 표준 base64.
type File struct {
	Type     string             `json:"type"`
	SID      string             `json:"sid"`
	User     string             `json:"user,omitempty"`
	Path     string             `json:"path,omitempty"`
	Size     int64              `json:"size,omitempty"`
	SHA256   string             `json:"sha256,omitempty"`
	Data     string             `json:"data,omitempty"`
	Window   int64              `json:"window,omitempty"`    // 내려받기 흐름 제어 (새 Hub만 보냄)
	AckEvery int64              `json:"ack_every,omitempty"` // 올리기: 받았다고 알리는 간격 (Hub가 바라는 값 → Agent가 정한 값)
	Bytes    int64              `json:"bytes,omitempty"`
	Error    string             `json:"error,omitempty"`
	Auth     *termauth.OpenAuth `json:"auth,omitempty"`
}

// 웹 터미널
const (
	// Hub → Agent
	TermOpen   = "term_open"   // sid user cols rows auth
	TermIn     = "term_in"     // sid data (키 입력, 그대로의 문자열)
	TermResize = "term_resize" // sid cols rows
	TermClose  = "term_close"  // sid
	TermPause  = "term_pause"  // sid (흐름 제어: 브라우저 쪽에 출력이 쌓임)
	TermResume = "term_resume" // sid
	TermCwd    = "term_cwd"    // sid (Hub → Agent: 지금 셸 폴더를 물음), sid path (Agent → Hub: 답)
	// Agent → Hub
	TermOpened = "term_opened" // sid
	TermOut    = "term_out"    // sid data (표준 base64)
	TermExit   = "term_exit"   // sid code error
)

// Term은 웹 터미널 메시지 하나다.
type Term struct {
	Type  string             `json:"type"`
	SID   string             `json:"sid"`
	User  string             `json:"user,omitempty"`
	Data  string             `json:"data,omitempty"`
	Cols  int                `json:"cols,omitempty"`
	Rows  int                `json:"rows,omitempty"`
	Path  string             `json:"path,omitempty"`
	Code  int                `json:"code,omitempty"`
	Error string             `json:"error,omitempty"`
	Auth  *termauth.OpenAuth `json:"auth,omitempty"`
}
