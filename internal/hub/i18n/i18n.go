// Package i18n은 Hub 문구 번역이다 (알림·CLI). 원문은 한국어, 영어는 web/i18n-en.json 사전 — 웹 화면
// (web/i18n.js)과 C++ Hub(util/i18n.cc)와 같은 규칙: 정확히 같은 키, {이름} 패턴({n}·{m}은 숫자만,
// 값의 {n|단수|복수}), 줄 단위·" · " 단위로 나눠 번역, 앞뒤 공백·가운뎃점은 그대로.
package i18n

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/5sick/douve/web"
)

type piece struct {
	hole bool
	text string // hole이면 이름
}

type pattern struct {
	pieces []piece
	names  []string
	out    string
	len    int
}

type dictionary struct {
	exact    map[string]string
	patterns []pattern
}

var (
	mu  sync.Mutex
	cur *dictionary
)

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// split은 "{이름}" 위치로 나눈다. 자리가 없으면 nil.
func split(k string) []piece {
	var out []piece
	i, lit, any := 0, 0, false
	for i < len(k) {
		if k[i] == '{' {
			j := i + 1
			for j < len(k) && isAlnum(k[j]) {
				j++
			}
			if j < len(k) && k[j] == '}' && j > i+1 {
				if i > lit {
					out = append(out, piece{false, k[lit:i]})
				}
				out = append(out, piece{true, k[i+1 : j]})
				any = true
				i, lit = j+1, j+1
				continue
			}
		}
		i++
	}
	if !any {
		return nil
	}
	if lit < len(k) {
		out = append(out, piece{false, k[lit:]})
	}
	return out
}

func build(data []byte) *dictionary {
	d := &dictionary{exact: map[string]string{}}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil {
		return d
	}
	for k, v := range m {
		s, ok := v.(string)
		if k == "" || k[0] == '_' || !ok {
			continue
		}
		ps := split(k)
		if ps == nil {
			d.exact[k] = s
			continue
		}
		p := pattern{pieces: ps, out: s, len: len(k)}
		for _, pc := range ps {
			if pc.hole {
				p.names = append(p.names, pc.text)
			}
		}
		d.patterns = append(d.patterns, p)
	}
	// 구체적인(긴) 패턴 먼저, 같은 길이는 키 순서로 (실행마다 같게)
	sort.SliceStable(d.patterns, func(i, j int) bool {
		if d.patterns[i].len != d.patterns[j].len {
			return d.patterns[i].len > d.patterns[j].len
		}
		return joinPieces(d.patterns[i].pieces) < joinPieces(d.patterns[j].pieces)
	})
	return d
}

func joinPieces(ps []piece) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(p.text)
	}
	return b.String()
}

func dict() *dictionary {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		data, _, _ := web.Asset("i18n-en.json")
		cur = build(data)
	}
	return cur
}

// LoadDictionary는 사전을 바꾼다 (시험용).
func LoadDictionary(data []byte) {
	d := build(data)
	mu.Lock()
	cur = d
	mu.Unlock()
}

func isDigits(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && c != '.' && c != ',' {
			return false
		}
	}
	return true
}

// matchFrom은 앞에서부터 짧은 것 먼저 맞춰 보는 백트래킹이다 (자바스크립트 정규식 (.+?)와 같은 결과).
func matchFrom(ps []piece, pi int, s string, si int, caps *[]string) bool {
	if pi == len(ps) {
		return si == len(s)
	}
	p := ps[pi]
	if !p.hole {
		if !strings.HasPrefix(s[si:], p.text) {
			return false
		}
		return matchFrom(ps, pi+1, s, si+len(p.text), caps)
	}
	numeric := p.text == "n" || p.text == "m"
	for end := si + 1; end <= len(s); end++ {
		if end < len(s) && !utf8.RuneStart(s[end]) {
			continue // UTF-8 글자 중간에서 자르지 않는다
		}
		c := s[si:end]
		if numeric && !isDigits(c) {
			continue
		}
		*caps = append(*caps, c)
		if matchFrom(ps, pi+1, s, end, caps) {
			return true
		}
		*caps = (*caps)[:len(*caps)-1]
	}
	return false
}

func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			return true
		}
	}
	return false
}

func tr(d *dictionary, s string, depth int) string {
	if depth > 5 || !hasHangul(s) {
		return s
	}
	// 앞뒤 공백·가운뎃점은 그대로 두고 가운데만
	isDecor := func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '·' }
	core := strings.TrimLeftFunc(s, isDecor)
	lead := s[:len(s)-len(core)]
	core = strings.TrimRightFunc(core, isDecor)
	tail := s[len(lead)+len(core):]
	if core == "" {
		return s
	}
	splitJoin := func(sep string) string {
		parts := strings.Split(core, sep)
		for i := range parts {
			parts[i] = tr(d, parts[i], depth+1)
		}
		return strings.Join(parts, sep)
	}
	r, ok := d.exact[core]
	if !ok && strings.Contains(core, "\n") {
		r, ok = splitJoin("\n"), true
	}
	if !ok {
		for _, p := range d.patterns {
			var caps []string
			if !matchFrom(p.pieces, 0, core, 0, &caps) {
				continue
			}
			var out strings.Builder
			v := p.out
			for i := 0; i < len(v); {
				if v[i] == '{' {
					if close := strings.IndexByte(v[i:], '}'); close >= 0 {
						inner := v[i+1 : i+close]
						name, rest, plural := strings.Cut(inner, "|")
						if idx := indexOf(p.names, name); idx >= 0 {
							c := caps[idx]
							if !plural {
								out.WriteString(tr(d, c, depth+1))
							} else {
								one, many, two := strings.Cut(rest, "|")
								if !two {
									many = one
								}
								if c == "1" {
									out.WriteString(one)
								} else {
									out.WriteString(many)
								}
							}
							i += close + 1
							continue
						}
					}
				}
				out.WriteByte(v[i])
				i++
			}
			r, ok = out.String(), true
			break
		}
	}
	if !ok && strings.Contains(core, " · ") {
		r, ok = splitJoin(" · "), true
	}
	if !ok {
		return s
	}
	return lead + r + tail
}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

// Translate는 lang이 "en"이면 영어로, 아니면 그대로.
func Translate(text, lang string) string {
	if lang != "en" {
		return text
	}
	return tr(dict(), text, 0)
}

// CLILang은 명령줄 언어다: DOUVE_LANG → LC_ALL → LC_MESSAGES → LANG이 ko로 시작하면 ko, 아니면 en.
func CLILang() string {
	for _, k := range []string{"DOUVE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v := os.Getenv(k)
		if v == "" || v == "C" || v == "POSIX" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(v), "ko") {
			return "ko"
		}
		return "en"
	}
	return "en"
}

// T는 명령줄 문구 번역이다.
func T(ko string) string { return Translate(ko, CLILang()) }
