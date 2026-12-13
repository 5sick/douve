package desk

import (
	"io"
	"net"
	"sync"
	"time"
)

// GrantTTL은 서명을 확인한 뒤 Hub가 그 접속을 이을 수 있는 시간이다.
const GrantTTL = 90 * time.Second

// Grants는 패스키 서명을 확인해 둔 접속이다. Hub는 화면을 준비시킨 뒤(서명 전달) 브라우저가 붙으면 잇기를 요청하는데,
// 그 사이에 서명을 다시 쓸 수는 없으므로 Agent가 "이 접속(sid)은 이 계정으로 확인됨"을 잠깐 기억한다.
// 한 번만, 짧은 시간 안에만 쓸 수 있다 — Hub가 서명 하나로 여러 번 잇지 못하게.
type Grants struct {
	mu  sync.Mutex
	m   map[string]grant
	Now func() time.Time
}

type grant struct {
	account string
	until   time.Time
}

func NewGrants() *Grants { return &Grants{m: map[string]grant{}, Now: time.Now} }

func (g *Grants) Put(sid, account string) {
	if sid == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.Now()
	for k, v := range g.m { // 쓰지 않은 것 정리
		if now.After(v.until) {
			delete(g.m, k)
		}
	}
	g.m[sid] = grant{account: account, until: now.Add(GrantTTL)}
}

// Take는 sid의 계정을 돌려주고 지운다 (없거나 만료됐으면 false).
func (g *Grants) Take(sid string) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.m[sid]
	delete(g.m, sid)
	if !ok || g.Now().After(v.until) {
		return "", false
	}
	return v.account, true
}

// Pipe는 두 연결을 한쪽이 끝날 때까지 잇고 둘 다 닫는다.
func Pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}
