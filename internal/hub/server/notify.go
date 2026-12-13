package server

import (
	"context"
	"github.com/5sick/douve/internal/hub/channels"
	"github.com/5sick/douve/internal/version"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5sick/douve/internal/hub/i18n"
	"github.com/5sick/douve/internal/hub/store"
)

var notifyClient = &http.Client{Timeout: 10 * time.Second}

// language는 알림 언어다 (웹에서 저장한 값 → 설정 파일).
func (s *Server) language() string {
	if v, ok := store.GetSetting(s.db, "language"); ok {
		return v
	}
	return s.cfg.Language
}

// notify는 알림을 보낸다: 기록 + 텔레그램 (+ 알림 채널, 5단계). 보내기는 기다리지 않는다.
func (s *Server) notify(text string) {
	s.log.Info("알림: " + text)
	msg := i18n.Translate(text, s.language())
	c := s.settings.Get()
	if c.TelegramEnabled() {
		go func() {
			if err := s.sendTelegram(c.TelegramBotToken, c.TelegramChatID, "[Douve] "+msg); err != nil {
				s.log.Warn("텔레그램 발송 실패: " + err.Error())
			}
		}()
	}
	// 그 밖의 알림 채널 (ntfy, Discord, Slack, 웹훅)
	list, _ := channels.List(s.db)
	now := s.now()
	for _, ch := range list {
		if !ch.Enabled {
			continue
		}
		go func(ch channels.Channel) {
			if err := post(ch.Request(msg, now)); err != nil {
				s.log.Warn("알림 채널 발송 실패 (" + ch.Name + "): " + err.Error())
			}
		}(ch)
	}
}

// post는 채널 요청을 보낸다. 2xx가 아니면 "HTTP n".
func post(p channels.Post) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, "POST", p.URL, strings.NewReader(p.Body))
	if err != nil {
		return err
	}
	rq.Header.Set("Content-Type", p.ContentType)
	rq.Header.Set("User-Agent", "douve-hub/"+version.Version)
	for _, h := range p.Headers {
		rq.Header.Set(h[0], h[1])
	}
	resp, err := notifyClient.Do(rq)
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			return ue.Err
		}
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return httpStatusError(resp.StatusCode)
	}
	return nil
}

const auditBatch = 200

// exportAudit는 감사 기록을 웹훅 채널로 보낸다 (변조 방지용 외부 사본). 채널마다 한 번에 하나만 돈다.
func (s *Server) exportAudit(channelID int64) {
	s.auditMu.Lock()
	if s.auditSending[channelID] {
		s.auditMu.Unlock()
		return // 앞 묶음 응답 대기 중
	}
	s.auditSending[channelID] = true
	s.auditMu.Unlock()
	defer func() {
		s.auditMu.Lock()
		delete(s.auditSending, channelID)
		s.auditMu.Unlock()
	}()
	for {
		c, err := channels.Find(s.db, channelID)
		if err != nil || !c.SendsAudit() {
			return
		}
		key := channels.ExportKey(channelID)
		var after int64
		if v, ok := store.GetSetting(s.db, key); ok {
			after, _ = strconv.ParseInt(v, 10, 64)
		}
		rows, err := store.AuditRowsAfter(s.db, after, auditBatch)
		if err != nil {
			return
		}
		more := len(rows) == auditBatch
		// 해시가 아직 없는 행(다른 프로세스가 쓰는 중)부터는 다음 차례에
		for i, r := range rows {
			if len(r.Hash) == 0 {
				rows, more = rows[:i], false
				break
			}
		}
		if len(rows) == 0 {
			return
		}
		if err := post(c.AuditRequest(rows, store.AuditHashAt(s.db, after), s.now())); err != nil {
			s.log.Warn("감사 기록 내보내기 실패 (" + c.Name + "): " + err.Error())
			return
		}
		if err := store.PutSetting(s.db, key, itoa(rows[len(rows)-1].ID), s.now()); err != nil {
			s.log.Error("감사 기록 내보내기 상태 저장 실패", "err", err)
			return
		}
		if !more { // 밀린 기록은 이어서
			return
		}
	}
}

func (s *Server) tickAuditExport(int64) {
	list, _ := channels.List(s.db)
	for _, c := range list {
		if c.SendsAudit() {
			go s.exportAudit(c.ID)
		}
	}
}

// checkAuditChain은 해시 체인을 확인하고, 끊긴 곳은 한 번만 알린다.
func (s *Server) checkAuditChain(int64) {
	c, err := store.VerifyAuditChain(s.db)
	if err != nil {
		s.log.Error("감사 기록 확인 실패", "err", err)
		return
	}
	if c.OK {
		s.log.Info("감사 기록 체인 확인: " + itoa(c.Rows) + "건 정상")
		return
	}
	at := itoa(c.BrokenAt)
	s.log.Error("감사 기록 체인이 끊김: #" + at)
	if v, _ := store.GetSetting(s.db, "audit.broken_reported"); v == at {
		return
	}
	_ = store.PutSetting(s.db, "audit.broken_reported", at, s.now())
	s.notify("🚨 감사 기록이 바뀌었거나 지워졌습니다 (#" + at + "부터 해시 체인 불일치). douve-hub audit-verify로 확인하세요")
}

type httpStatusError int

func (e httpStatusError) Error() string { return "HTTP " + itoa(int64(e)) }

// sendTelegram은 메시지 하나를 보낸다. 오류 문구에 토큰(URL)이 들어가지 않게 한다.
func (s *Server) sendTelegram(token, chat, text string) error {
	form := url.Values{"chat_id": {chat}, "text": {text}, "disable_web_page_preview": {"true"}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, "POST", s.cfg.TelegramAPIURL+"/bot"+token+"/sendMessage",
		strings.NewReader(form.Encode()))
	if err != nil {
		return httpStatusError(0)
	}
	rq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := notifyClient.Do(rq)
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			return ue.Err
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return httpStatusError(resp.StatusCode)
	}
	return nil
}
