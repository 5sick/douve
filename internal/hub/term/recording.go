// Package term은 웹 터미널 녹화(asciicast v2)다. 화면 출력만 기록하고 입력(비밀번호 등)은 기록하지 않는다.
// 형식은 C++ Hub(cluster/recording)와 같다.
package term

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"strconv"
)

// MaxBytes는 녹화 파일 하나의 한도다.
const MaxBytes = 20 << 20

// TakeCompleteUTF8은 바이트 조각을 UTF-8 경계에서 자른다. 끝의 불완전한 문자는 carry에 남겨 다음 조각
// 앞에 붙인다.
func TakeCompleteUTF8(carry *[]byte, chunk []byte) []byte {
	s := append(append([]byte{}, *carry...), chunk...)
	*carry = nil
	n := len(s)
	// 끝에서 최대 3바이트를 보고 시작 바이트가 요구하는 길이보다 짧으면 잘라 둔다
	for back := 1; back <= 3 && back <= n; back++ {
		c := s[n-back]
		if c&0xC0 == 0x80 {
			continue // 이어지는 바이트
		}
		need := 1
		switch {
		case c&0xE0 == 0xC0:
			need = 2
		case c&0xF0 == 0xE0:
			need = 3
		case c&0xF8 == 0xF0:
			need = 4
		}
		if need > back {
			*carry = append([]byte{}, s[n-back:]...)
			s = s[:n-back]
		}
		break
	}
	return s
}

func compact(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

// Recorder는 한 세션의 녹화다. 고루틴 하나에서만 쓴다.
type Recorder struct {
	f         *os.File
	w         *bufio.Writer
	carry     []byte
	written   int
	truncated bool
}

// NewRecorder는 path에 헤더를 쓴다. 실패하면 nil (녹화 없이 터미널은 계속).
func NewRecorder(path string, cols, rows int, startUnix int64, title string) *Recorder {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil
	}
	r := &Recorder{f: f, w: bufio.NewWriter(f)}
	r.line(compact(map[string]any{"version": 2, "width": cols, "height": rows, "timestamp": startUnix,
		"title": title, "env": map[string]string{"TERM": "xterm-256color"}}))
	return r
}

func (r *Recorder) line(js []byte) {
	if r == nil || r.truncated {
		return
	}
	if r.written+len(js)+1 > MaxBytes {
		r.truncated = true
		r.w.WriteString("[0, \"o\", \"\\r\\n[Douve: 녹화 용량 한도(20MB)에 도달해 이후는 기록하지 않음]\\r\\n\"]\n")
		r.w.Flush()
		return
	}
	r.w.Write(js)
	r.w.WriteByte('\n')
	r.written += len(js) + 1
}

// Output은 화면 출력이다 (t: 시작 후 초).
func (r *Recorder) Output(data []byte, t float64) {
	if r == nil {
		return
	}
	text := TakeCompleteUTF8(&r.carry, data)
	if len(text) == 0 {
		return
	}
	r.line(compact([]any{t, "o", string(text)}))
}

func (r *Recorder) Resize(cols, rows int, t float64) {
	r.line(compact([]any{t, "r", strconv.Itoa(cols) + "x" + strconv.Itoa(rows)}))
}

func (r *Recorder) Bytes() int {
	if r == nil {
		return 0
	}
	return r.written
}

func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.w.Flush()
	r.f.Close()
}
