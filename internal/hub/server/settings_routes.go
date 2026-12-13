package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/5sick/douve/internal/hub/auth"
	"github.com/5sick/douve/internal/hub/channels"
	"github.com/5sick/douve/internal/hub/i18n"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/version"
)

// 웹 설정: Google 로그인·텔레그램 알림(비밀값은 돌려주지 않음), 텔레그램 테스트 발송, 초대 링크, 알림 채널.

// mask는 비밀값 일부만 보여준다 (무엇이 들어 있는지 확인용).
func mask(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "••••"
	}
	return s[:4] + "••••" + s[len(s)-2:]
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	}
	return false
}

func (s *Server) settingsRoutes() {
	s.route("GET /api/settings", Admin, 0, func(w http.ResponseWriter, r *req) {
		c := s.settings.Get()
		expose, _ := store.GetSetting(s.db, "agent.expose")
		writeJSON(w, 200, map[string]any{"version": version.Version, "public_url": s.cfg.PublicURL,
			"google": map[string]any{"client_id": c.GoogleClientID, "secret_hint": mask(c.GoogleClientSecret),
				"enabled": c.GoogleEnabled(), "redirect_uri": auth.RedirectURI(s.cfg)},
			"telegram": map[string]any{"token_hint": mask(c.TelegramBotToken), "chat_id": c.TelegramChatID,
				"enabled": c.TelegramEnabled()},
			"agent_expose": expose != "off", "features": s.settings.Features(), "language": s.language()})
	})

	// 저장: 비밀값 칸을 비워 보내면 기존 값 유지, clear가 true면 지움
	s.route("POST /api/settings/save", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		c := s.settings.Get()
		changed := ""
		take := func(sec obj, key string, field *string, label string) {
			if truthy(sec["clear"]) {
				*field = ""
				changed += label + "(삭제) "
			} else if _, has := sec[key]; has {
				v := strings.Trim(sec.str(key), " \t")
				if v != "" && v != *field {
					*field = v
					changed += label + " "
				}
			}
		}
		if g := b.obj("google"); g != nil {
			take(g, "client_id", &c.GoogleClientID, "google.client_id")
			take(g, "client_secret", &c.GoogleClientSecret, "google.secret")
		}
		if t := b.obj("telegram"); t != nil {
			take(t, "bot_token", &c.TelegramBotToken, "telegram.token")
			take(t, "chat_id", &c.TelegramChatID, "telegram.chat_id")
		}
		if lang, has := b["language"]; has {
			if l, _ := lang.(string); l != "ko" && l != "en" {
				writeError(w, 400, "언어는 ko 또는 en 입니다")
				return
			}
		}
		if why := ValidateGoogle(c.GoogleClientID, c.GoogleClientSecret); why != "" {
			writeError(w, 400, why)
			return
		}
		if why := ValidateTelegram(c.TelegramBotToken, c.TelegramChatID); why != "" {
			writeError(w, 400, why)
			return
		}
		if f, has := b["features"]; has {
			raw, _ := json.Marshal(f)
			if err := s.settings.SaveFeatures(s.db, ParseFeatures(raw), r.Now); err != nil {
				writeError(w, 500, "서버 오류")
				return
			}
			// 접속 중인 Agent에 바로 반영
			s.broadcastAgents(map[string]any{"type": "config", "features": s.settings.Features()})
			s.pushPortmaps() // 공유기 포트 자동 열기를 끄면 연 포트를 닫는다
			changed += "features "
		}
		if lang, has := b["language"]; has {
			_ = store.PutSetting(s.db, "language", lang.(string), r.Now)
			changed += "language=" + lang.(string) + " "
		}
		if v, has := b["agent_expose"]; has {
			on := "off"
			if truthy(v) {
				on = "on"
			}
			_ = store.PutSetting(s.db, "agent.expose", on, r.Now)
			changed += "agent.expose=" + on + " "
		}
		if err := s.settings.Save(s.db, s.cfg, c, r.Now); err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "settings_changed", s.clientIP(r.Request), changed, r.Now)
		ok(w)
	})

	s.route("POST /api/settings/telegram-test", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		c := s.settings.Get()
		if !c.TelegramEnabled() {
			writeError(w, 400, "텔레그램 봇 토큰과 chat id를 먼저 저장하세요")
			return
		}
		err := s.sendTelegram(c.TelegramBotToken, c.TelegramChatID,
			i18n.Translate("[Douve] 테스트 알림입니다. 알림이 잘 연결되었습니다.", s.language()))
		if err == nil {
			ok(w)
			return
		}
		why := err.Error()
		var st httpStatusError
		if errors.As(err, &st) {
			switch st {
			case 401:
				why = "봇 토큰이 올바르지 않습니다"
			case 400, 403:
				why = "chat id가 올바르지 않거나 봇과 대화를 시작하지 않았습니다 (봇에게 먼저 /start)"
			}
		}
		writeError(w, 502, "텔레그램 발송 실패: "+why)
	})

	// 초대 링크 만들기 (다른 사람 또는 내 새 기기). 사람을 들이는 일이라 패스키 재확인.
	s.route("POST /api/invites/create", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		email := b.str("email")
		if !strings.Contains(email, "@") || len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>") {
			writeError(w, 400, "이메일 주소를 확인하세요")
			return
		}
		// 역할: 정하지 않으면 가장 좁은 권한(app)
		roleName := "app"
		if v, has := b["role"].(string); has {
			roleName = v
		}
		role, okRole := store.ParseRole(roleName)
		if !okRole {
			writeError(w, 400, "역할은 admin, operator, app 중 하나입니다")
			return
		}
		acc := store.InviteAccess{Role: role}
		for _, n := range b.ids("nodes") {
			if _, err := store.FindNode(s.db, n); err == nil {
				acc.Nodes = append(acc.Nodes, n)
			}
		}
		for _, sv := range b.ids("services") {
			var one int
			if s.db.QueryRow("SELECT 1 FROM services WHERE id = ?", sv).Scan(&one) == nil {
				acc.Services = append(acc.Services, sv)
			}
		}
		inv, err := store.CreateInvite(s.db, email, uid(r.Session.UserID), 24*3600, r.Now, acc)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "invite_created", s.clientIP(r.Request), inv.Email+" role="+role.String(), r.Now)
		writeJSON(w, 200, map[string]any{"link": s.cfg.PublicURL + "/invite#" + inv.Token, "email": inv.Email,
			"expires_at": inv.ExpiresAt})
	})

	s.channelRoutes()
}

// 알림 채널 API: 목록(비밀은 일부만), 추가·삭제·켜고 끄기(패스키 재확인), 테스트 발송.
func (s *Server) channelRoutes() {
	s.route("GET /api/channels", Admin, 0, func(w http.ResponseWriter, r *req) {
		list, err := channels.List(s.db)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		arr := []any{}
		for _, c := range list {
			arr = append(arr, c.JSON())
		}
		writeJSON(w, 200, map[string]any{"channels": arr})
	})

	s.route("POST /api/channels/create", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		c := channels.Channel{Kind: b.str("kind"), Name: b.str("name"), Config: b.obj("config"), Enabled: true}
		if why := channels.Validate(&c); why != "" {
			writeError(w, 400, why)
			return
		}
		id, err := channels.Create(s.db, c, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		c.ID, c.CreatedAt = id, r.Now
		s.audit(uid(r.Session.UserID), "channel_created", s.clientIP(r.Request), c.Kind+" "+c.Name, r.Now)
		writeJSON(w, 200, map[string]any{"ok": true, "channel": c.JSON()})
		if c.SendsAudit() { // 밀린 기록을 30초 기다리지 않고 바로
			go s.exportAudit(c.ID)
		}
	})

	find := func(w http.ResponseWriter, b obj) (channels.Channel, bool) {
		c, err := channels.Find(s.db, b.int("id"))
		if err != nil {
			writeError(w, 404, "알림 채널을 찾을 수 없습니다")
			return c, false
		}
		return c, true
	}

	s.route("POST /api/channels/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		c, found := find(w, body(r))
		if !found {
			return
		}
		if done, _ := channels.Delete(s.db, c.ID); !done {
			writeError(w, 404, "알림 채널을 찾을 수 없습니다")
			return
		}
		s.audit(uid(r.Session.UserID), "channel_deleted", s.clientIP(r.Request), c.Kind+" "+c.Name, r.Now)
		ok(w)
	})

	s.route("POST /api/channels/toggle", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		c, found := find(w, b)
		if !found {
			return
		}
		on, _ := b["enabled"].(bool)
		if done, _ := channels.SetEnabled(s.db, c.ID, on); !done {
			writeError(w, 404, "알림 채널을 찾을 수 없습니다")
			return
		}
		ev := "channel_disabled"
		if on {
			ev = "channel_enabled"
		}
		s.audit(uid(r.Session.UserID), ev, s.clientIP(r.Request), c.Kind+" "+c.Name, r.Now)
		ok(w)
	})

	// 테스트 발송: 결과(상태 코드)를 그대로 알려 준다
	s.route("POST /api/channels/test", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		c, found := find(w, body(r))
		if !found {
			return
		}
		text := i18n.Translate("✅ 테스트 알림입니다. 알림이 잘 연결되었습니다.", s.language())
		if err := post(c.Request(text, r.Now)); err != nil {
			writeError(w, 502, "발송 실패: "+err.Error())
			return
		}
		ok(w)
	})
}
