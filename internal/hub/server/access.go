package server

import (
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/hub/store"
)

// 출입 기록 (GET /api/access, 관리자): 서버에 누가 언제 들어와 무엇을 했나를 한 목록으로.
// Douve로 들어온 일(감사 기록: 웹 터미널·douve ssh·원격 화면·파일·앱 작업)과 서버에서 직접 일어난 일
// (보안 사건: SSH·sudo·계정·파일·포트), Douve 로그인을 시간순으로 합친다.
//
//	?node=<id>&who=<email>&kind=douve|file|change|server|login&days=1|7|30&q=<찾기>&before=<유닉스 초>&skip=<n>
//
// 한 번에 200건. 더 있으면 more=true, 다음 요청은 before=next&skip=skip (같은 초에 여러 건이 있어도 빠짐없이:
// before 초까지 포함하고, 그 초의 앞 skip건은 이미 보여 준 것).

// 감사 기록 중 출입 기록에 넣는 것: 사건 → 종류
var accessAuditKind = map[string]string{
	"terminal_opened": "douve", "terminal_resumed": "douve", "terminal_closed": "douve",
	"ssh_approved": "douve", "ssh_opened": "douve", "ssh_closed": "douve",
	"desktop_opened": "douve", "desktop_closed": "douve", "desktop_stopped": "douve", "desktop_failed": "douve",
	"file_uploaded": "file", "file_downloaded": "file", "file_transfer_failed": "file",
	"app_action_requested": "change", "app_restart": "change", "app_restart_failed": "change",
	"app_logs": "change", "app_logs_failed": "change", "app_deploy": "change", "app_deploy_failed": "change",
	"app_import": "change", "app_import_failed": "change", "app_deploy_cli": "change",
	"agent_uninstall": "change", "agent_uninstall_failed": "change",
	"secret_reveal": "change", "secret_reveal_failed": "change", "secret_copy": "change", "secret_copy_failed": "change",
	"vault_put": "change", "vault_delete": "change",
	"checkup_fix_requested": "change", "checkup_fixed": "change", "checkup_fix_failed": "change",
	"login": "login", "logout": "login", "login_failed": "login", "login_denied": "login", "recovery_login": "login",
	"recovery_failed": "login", "cli_login_approved": "login",
}

const accessPage = 200

type accessItem struct {
	TS       int64  `json:"ts"`
	Kind     string `json:"kind"`  // douve | file | change | server | login
	Event    string `json:"event"` // 감사 사건 이름 또는 보안 사건 종류
	NodeID   int64  `json:"node_id,omitempty"`
	Node     string `json:"node,omitempty"`
	Who      string `json:"who,omitempty"` // Douve 사용자 (서버 사건은 Douve 터미널에서 한 경우만)
	IP       string `json:"ip,omitempty"`
	Text     string `json:"text"`               // 서버 이름을 뺀 나머지
	Severity string `json:"severity,omitempty"` // 서버 사건
	Status   string `json:"status,omitempty"`   // 서버 사건: auto(Douve 터미널) | info | open | acked | ignored
	Rec      string `json:"recording,omitempty"`
}

// splitNode는 감사 기록의 내용 앞에 붙은 서버 이름을 찾는다 ("이름 …" 또는 "이름/…"). 긴 이름부터.
func splitNode(detail string, nodes []store.Node) (store.Node, string, bool) {
	best := -1
	for i, n := range nodes {
		if n.Name == "" || len(detail) < len(n.Name) || !strings.HasPrefix(detail, n.Name) {
			continue
		}
		if len(detail) > len(n.Name) && detail[len(n.Name)] != ' ' && detail[len(n.Name)] != '/' {
			continue
		}
		if best < 0 || len(n.Name) > len(nodes[best].Name) {
			best = i
		}
	}
	if best < 0 {
		return store.Node{}, detail, false
	}
	rest := strings.TrimLeft(detail[len(nodes[best].Name):], " /")
	return nodes[best], rest, true
}

// recordingsBySID: 녹화 파일 이름의 끝(지금 형식의 세션 ID 16글자) → 이름
func (s *Server) recordingsBySID() map[string]string {
	out := map[string]string{}
	entries, _ := os.ReadDir(s.recordingsDir())
	for _, e := range entries {
		n := e.Name()
		if recNameRe.MatchString(n) && len(n) > 21 {
			out[n[len(n)-21:len(n)-5]] = n
		}
	}
	return out
}

func (s *Server) accessRoutes() {
	s.route("GET /api/access", Admin, 0, func(w http.ResponseWriter, r *req) {
		qs := r.URL.Query()
		nodeID, _ := strconv.ParseInt(qs.Get("node"), 10, 64)
		who := strings.ToLower(strings.TrimSpace(qs.Get("who")))
		kind := qs.Get("kind")
		text := strings.ToLower(strings.TrimSpace(qs.Get("q")))
		days, _ := strconv.ParseInt(qs.Get("days"), 10, 64)
		if days != 1 && days != 30 {
			days = 7
		}
		before, _ := strconv.ParseInt(qs.Get("before"), 10, 64)
		skip, _ := strconv.Atoi(qs.Get("skip"))
		if before <= 0 || before > r.Now {
			before, skip = r.Now, 0
		}
		since := r.Now - days*86400
		nodes, _ := store.ListNodes(s.db)
		names := map[int64]string{}
		for _, n := range nodes {
			names[n.ID] = n.Name
		}
		// 넉넉히 읽고 거른 뒤 200건 (거르기는 서버 이름·사람·찾기가 문자열이라 여기서)
		const scan = 2000
		var items []accessItem
		// 읽은 줄이 scan에 닿으면 그보다 오래된 기록은 덜 읽은 것: floor 초 이하는 다음 페이지로
		floor := int64(-1)
		lastTS := int64(0)
		if kind != "server" {
			evs := make([]string, 0, len(accessAuditKind))
			for ev, k := range accessAuditKind {
				if kind == "" || k == kind {
					evs = append(evs, ev)
				}
			}
			args := []any{since, before}
			ph := make([]string, len(evs))
			for i, ev := range evs {
				ph[i] = "?"
				args = append(args, ev)
			}
			args = append(args, scan)
			rows, err := s.db.QueryContext(r.Context(), "SELECT a.ts, a.event, a.ip, a.detail, COALESCE(u.email, '') FROM audit_log a "+
				"LEFT JOIN users u ON u.id = a.user_id WHERE a.ts >= ? AND a.ts <= ? AND a.event IN ("+strings.Join(ph, ",")+") "+
				"ORDER BY a.ts DESC, a.id DESC LIMIT ?", args...)
			if err == nil {
				n := 0
				for rows.Next() {
					var it accessItem
					var detail string
					if rows.Scan(&it.TS, &it.Event, &it.IP, &detail, &it.Who) != nil {
						continue
					}
					n++
					lastTS = it.TS
					it.Kind = accessAuditKind[it.Event]
					if it.Event == "app_deploy_cli" { // 서버에서 douve-agent deploy: 서버 이름이 ip 칸에
						detail, it.IP = it.IP+" "+detail, ""
					}
					if nd, rest, ok := splitNode(detail, nodes); ok {
						it.NodeID, it.Node, it.Text = nd.ID, nd.Name, rest
					} else {
						it.Text = detail
					}
					items = append(items, it)
				}
				rows.Close()
				if n >= scan {
					floor = max(floor, lastTS)
				}
			}
		}
		if kind == "" || kind == "server" {
			rows, err := s.db.QueryContext(r.Context(), "SELECT node_id, ts, kind, severity, summary, via, status FROM security_events "+
				"WHERE ts >= ? AND ts <= ? AND (? = 0 OR node_id = ?) ORDER BY ts DESC, id DESC LIMIT ?", since, before, nodeID, nodeID, scan)
			if err == nil {
				n := 0
				for rows.Next() {
					it := accessItem{Kind: "server"}
					if rows.Scan(&it.NodeID, &it.TS, &it.Event, &it.Severity, &it.Text, &it.Who, &it.Status) != nil {
						continue
					}
					n++
					lastTS = it.TS
					it.Node = names[it.NodeID]
					items = append(items, it)
				}
				rows.Close()
				if n >= scan {
					floor = max(floor, lastTS)
				}
			}
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].TS > items[j].TS })
		out := []accessItem{}
		more := false
		var recs map[string]string
		if floor == before { // 한 초에 scan건 넘게: 그대로 보여 준다 (드묾)
			floor = -1
		}
		for _, it := range items {
			if it.TS <= floor {
				more = true
				break
			}
			if nodeID != 0 && it.NodeID != nodeID || who != "" && strings.ToLower(it.Who) != who {
				continue
			}
			if text != "" && !strings.Contains(strings.ToLower(it.Text+" "+it.Node+" "+it.Who+" "+it.IP), text) {
				continue
			}
			if it.TS == before && skip > 0 { // 앞 페이지에서 보여 준 것
				skip--
				continue
			}
			if len(out) == accessPage {
				more = true
				break
			}
			// 웹 터미널: 녹화 찾기 (내용 "계정 세션ID …")
			if strings.HasPrefix(it.Event, "terminal_") {
				if f := strings.Fields(it.Text); len(f) >= 2 {
					if recs == nil {
						recs = s.recordingsBySID()
					}
					it.Rec = recs[f[1]]
				}
			}
			out = append(out, it)
		}
		next, nextSkip := int64(0), 0
		if more && len(out) < accessPage && floor >= 0 { // 덜 읽은 데서 끊김: floor 초부터 다시
			next = floor
		} else if more && len(out) > 0 {
			next = out[len(out)-1].TS
			for _, it := range out {
				if it.TS == next {
					nextSkip++
				}
			}
			if next == before {
				nextSkip += atoiDefault(qs.Get("skip"))
			}
		}
		people := []string{}
		if us, err := store.ListUsers(s.db); err == nil {
			for _, u := range us {
				people = append(people, u.Email)
			}
		}
		nl := []map[string]any{}
		for _, n := range nodes {
			nl = append(nl, map[string]any{"id": n.ID, "name": n.Name})
		}
		writeJSON(w, 200, map[string]any{"items": out, "more": more, "next": next, "skip": nextSkip, "nodes": nl, "people": people})
	})
}

func atoiDefault(v string) int {
	n, _ := strconv.Atoi(v)
	return n
}
