package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/proto"
	"github.com/5sick/douve/internal/termauth"
)

// 앱(docker compose)·비밀값 보관함 API (관리자 전용).
//
//	GET  /api/compose                 서버별 compose 앱·비밀값 찾기 결과, 보관함 목록(값 없음)
//	POST /api/compose/scan            다시 찾기
//	POST /api/vault/put               값 넣기·바꾸기 (브라우저가 그 서버 보관함 키로 암호화한 것)
//	POST /api/vault/delete            값 지우기
//	POST /api/compose/action/options  가져오기·배포·다시 시작·최근 로그·값 보기·Agent 지우기: 서명할 문장 (그 서버가 믿는 내 패스키)
//	POST /api/compose/action          Hub도 서명을 확인하고 Agent에 그대로 넘긴다
//	GET  /api/compose/action/status   결과 (값 보기는 브라우저 임시 키로 암호화된 값, 값 보기·로그는 한 번만)
//
// Hub는 비밀값을 풀 수 없다. 값을 푸는 것은 사람의 패스키 서명을 직접 확인한 Agent뿐이다.

var projectRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// appAction은 서명 문장의 작업 이름이다 (Agent와 같은 internal/actions).
// owner는 계정(rootless Podman) 앱의 계정이다 (root 앱은 빈 값). 서명 문장에 들어가 root 앱 서명을 계정 앱에 못 쓴다.
func appAction(op, owner, project, name, epk, to string) string {
	switch op {
	case "copy":
		return actions.SecretCopyMany(actions.DecodeCopyPairs(to))
	case "import":
		return actions.Import(actions.AppTarget(owner, project))
	case "deploy":
		return actions.Deploy(actions.AppTarget(owner, project))
	case "restart":
		return actions.Restart(actions.AppTarget(owner, project))
	case "logs":
		return actions.Logs(actions.AppTarget(owner, project))
	case "uninstall":
		return actions.Uninstall // 그 서버의 Douve Agent 지우기 (서버 삭제와 함께)
	}
	return actions.Reveal(name, epk)
}

var appOwnerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`) // Agent apps.ValidOwner와 같다

var appMsgType = map[string]string{"import": proto.AppImport, "deploy": proto.AppDeploy, "restart": proto.AppRestart,
	"logs": proto.AppLogs, "uninstall": proto.Uninstall, "reveal": proto.SecretReveal, "copy": proto.SecretCopy}

var appAuditKind = map[string]string{"import": "app_import", "deploy": "app_deploy", "restart": "app_restart", "logs": "app_logs",
	"uninstall": "agent_uninstall", "reveal": "secret_reveal", "copy": "secret_copy"}

// appOperatorOp는 그 서버 권한이 있는 운영자도 할 수 있는 작업이다 (12-13 사용자 결정: 서버 관리자에게도 연다).
// 패스키 서명·Agent 확인·감사 기록은 관리자와 같다. Agent는 원래 터미널과 같은 권한(그 서버가 허락된 키)으로 확인한다.
// 가져오기·배포·값 보기·복사·Agent 지우기는 보관함·비밀값을 다루므로 관리자만.
func appOperatorOp(op string) bool { return op == "restart" || op == "logs" }

// appOpAllowed: 이 사람이 이 서버에서 이 작업을 할 수 있는가
func appOpAllowed(a store.Access, nodeID int64, op string) bool {
	return a.Admin() || (appOperatorOp(op) && a.Node(nodeID))
}

// appOnProject는 앱 하나(프로젝트·계정)를 다루는 작업이다.
func appOnProject(op string) bool {
	return op == "import" || op == "deploy" || op == "restart" || op == "logs"
}

// appLogMax는 Hub가 받아 두는 로그의 최대 크기다 (Agent apps.LogMax와 같다). 끝부분만 남긴다.
const appLogMax = 64 << 10

func clipTail(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:], true
}

func clipList(v any, maxItems, maxLen int) []string {
	out := []string{}
	for _, x := range cluster.A(v) {
		if s, ok := x.(string); ok && len(out) < maxItems {
			out = append(out, store.Clip(s, maxLen))
		}
	}
	return out
}

// boxesFor는 이 서버의 보관함 값 중 지금 보관함 키로 암호화된 것이다 (키가 바뀌면 옛 값은 풀 수 없다).
func (s *Server) boxesFor(nodeID int64) map[string]string {
	boxes := map[string]string{}
	rep, err := store.FindAppReport(s.db, nodeID)
	if err != nil {
		return boxes
	}
	list, _ := store.ListSecretsOf(s.db, nodeID)
	for _, sec := range list {
		if sec.Pubkey == rep.VaultPubkey {
			boxes[sec.Name] = sec.Box
		}
	}
	return boxes
}

func (s *Server) ingestAppDone(nodeID int64, msg *proto.AppDone) any {
	rid := msg.RID
	st, found := s.jobs.get(rid)
	if !found || st["node_id"] != nodeID || st["done"] == true || st["kind"] != "app" {
		return nil // 이 노드에 보낸 요청이 아니다
	}
	ok := msg.OK
	op, _ := st["op"].(string)
	userID, _ := st["user_id"].(int64)
	project, _ := st["project"].(string) // 계정 앱은 "계정/앱"
	owner, _ := st["owner"].(string)
	name, _ := st["name"].(string)
	errText := store.Clip(msg.Error, 300)
	r := cluster.M(msg.Result)
	result := map[string]any{}
	now := s.now()
	switch {
	case ok && op == "import":
		pub := ""
		if rep, err := store.FindAppReport(s.db, nodeID); err == nil {
			pub = rep.VaultPubkey
		}
		if pub == "" && store.ValidVaultPubkey(msg.VaultPubkey) {
			pub = msg.VaultPubkey // 앱 보고보다 먼저 온 경우
		}
		names := []string{}
		for _, sv := range cluster.A(r["secrets"]) {
			sm := cluster.M(sv)
			n, box := cluster.S(sm["name"]), cluster.S(sm["box"])
			if !store.ValidSecretName(n) || !store.ValidSecretBox(box) || pub == "" {
				continue
			}
			if owner != "" && !strings.HasPrefix(n, owner+".") { // 계정 앱은 자기 이름의 값만 (Agent도 확인한다)
				continue
			}
			if _, err := store.PutSecret(s.db, nodeID, n, box, pub, "", "import:"+project, &userID, now); err == nil {
				names = append(names, n)
			}
		}
		result["secrets"], result["files"], result["copies"] = names, clipList(r["files"], 20, 300), clipList(r["copies"], 20, 300)
	case ok && op == "deploy":
		result["secrets"], result["output"] = clipList(r["secrets"], 200, 64), store.Clip(cluster.S(r["output"]), 1500)
	case ok && op == "restart":
		result["output"] = store.Clip(cluster.S(r["output"]), 1500)
	case ok && op == "logs":
		out, cut := clipTail(cluster.S(r["output"]), appLogMax)
		result["output"], result["truncated"] = out, cut || cluster.B(r["truncated"])
	case ok && op == "copy":
		to, _ := st["to"].(string)
		pub := ""
		if rep, err := store.FindAppReport(s.db, nodeID); err == nil {
			pub = rep.VaultPubkey
		}
		boxes := cluster.M(r["boxes"])
		names := []string{}
		for _, pr := range actions.DecodeCopyPairs(to) { // 요청한 이름만 (Agent가 다른 이름을 보내도 저장하지 않는다)
			if box := cluster.S(boxes[pr[1]]); store.ValidSecretBox(box) && store.ValidSecretName(pr[1]) && pub != "" {
				if _, err := store.PutSecret(s.db, nodeID, pr[1], box, pub, "", "copy:"+pr[0], &userID, now); err == nil {
					names = append(names, pr[1])
				}
			}
		}
		result["names"] = names
	case ok && op == "reveal":
		if box := cluster.S(r["box"]); store.ValidSecretBox(box) {
			result["box"] = box
		}
	}
	s.jobs.finish(rid, nodeID, map[string]any{"ok": ok, "error": errText, "result": result})
	where := itoa(nodeID)
	if n, err := store.FindNode(s.db, nodeID); err == nil {
		where = n.Name
	}
	if op == "reveal" {
		where += " " + name
	} else if op == "copy" {
		to, _ := st["to"].(string)
		where += " " + strings.ReplaceAll(to, ":", " → ")
	} else {
		where += " " + project
	}
	kind := appAuditKind[op]
	if !ok {
		kind += "_failed"
		where += " " + errText
	}
	s.audit(uid(userID), kind, "", store.Clip(where, 300), now)
	return nil
}

func (s *Server) appRoutes() {
	onAgentMsg(s, proto.AppsReport, func(nodeID int64, m *proto.AppReport) any {
		rep := map[string]any{"apps": m.Apps, "vault_pubkey": m.VaultPubkey, "error": m.Error}
		if err := store.SaveAppReport(s.db, nodeID, rep, s.now()); err != nil {
			s.log.Error("앱 보고 저장 실패", "err", err)
		}
		return nil
	})
	onAgentMsg(s, proto.AppDoneMsg, s.ingestAppDone)

	// `sudo douve-agent deploy <앱>`: 이 서버의 보관함 암호문 (그 서버의 root는 보관함 키를 읽을 수 있으므로
	// 새로 열리는 권한은 없다 — 기록만 남긴다)
	s.exposeOps["vault"] = func(n store.Node, r obj) map[string]any {
		s.audit(nil, "app_deploy_cli", n.Name, store.Clip(r.str("name"), 64)+" (서버에서 douve-agent deploy)", s.now())
		return map[string]any{"ok": true, "boxes": s.boxesFor(n.ID)}
	}

	// 앱 목록: 관리자는 모든 서버, 운영자는 허락된 서버의 앱만. 운영자에게는 비밀값(찾은 변수·미리보기·보관함 목록)을
	// 보내지 않는다 — 상태·서비스·백업 상태와 최근 로그·다시 시작 버튼만 (manage: false)
	s.route("GET /api/compose", Operator, 0, func(w http.ResponseWriter, r *req) {
		admin := r.Access.Admin()
		reports := map[int64]store.AppReport{}
		list, _ := store.ListAppReports(s.db)
		for _, rep := range list {
			reports[rep.NodeID] = rep
		}
		secrets, _ := store.ListSecrets(s.db)
		nodes, _ := store.ListNodes(s.db)
		backups := s.appBackups()
		services, _ := store.ListServices(s.db)
		out := []any{}
		for _, n := range nodes {
			if !r.Access.Node(n.ID) {
				continue
			}
			rep, has := reports[n.ID]
			apps := rep.Apps
			if !has || apps == nil {
				apps = []any{}
			}
			// 인벤토리(1분마다)에서 앱의 컨테이너 상태·보관함 값 없이 실행 중인 것, 그 포트로 연결된 주소
			var inv map[string]any
			if raw := s.live.Inventory(n.ID); raw != nil {
				_ = json.Unmarshal(raw, &inv)
			}
			for _, av := range apps {
				if a := cluster.M(av); a != nil {
					attachAppLive(a, inv, n.ID, services)
				}
			}
			for _, av := range apps {
				if a := cluster.M(av); a != nil {
					b := backups[appKey{n.ID, cluster.S(a["owner"]), cluster.S(a["name"])}]
					if b == nil {
						b = []any{}
					}
					a["backups"] = b
				}
			}
			// 보관함 값이 어느 앱에서 쓰이는지
			usedBy := map[string]map[string]bool{}
			use := func(name, app string) {
				if usedBy[name] == nil {
					usedBy[name] = map[string]bool{}
				}
				usedBy[name][app] = true
			}
			for _, av := range apps {
				a := cluster.M(av)
				for _, fv := range cluster.A(a["findings"]) {
					f := cluster.M(fv)
					if !cluster.B(f["managed"]) {
						continue
					}
					if refs := cluster.A(f["refs"]); len(refs) > 0 {
						for _, ref := range refs {
							use(cluster.S(ref), cluster.S(a["name"]))
						}
					} else {
						use(cluster.S(f["name"]), cluster.S(a["name"]))
					}
				}
			}
			have := map[string]bool{}
			secs := []any{}
			for _, sec := range secrets {
				if sec.NodeID != n.ID {
					continue
				}
				have[sec.Name] = true
				by := []string{}
				for p := range usedBy[sec.Name] {
					by = append(by, p)
				}
				sort.Strings(by)
				secs = append(secs, map[string]any{"id": sec.ID, "node_id": sec.NodeID, "name": sec.Name, "note": sec.Note,
					"source": sec.Source, "created_at": sec.CreatedAt, "updated_at": sec.UpdatedAt,
					// Agent 보관함 키가 바뀌면(재설치 등) 옛 값은 풀 수 없다
					"stale": rep.VaultPubkey != "" && sec.Pubkey != rep.VaultPubkey, "used_by": by})
			}
			// 앱이 참조하는데 보관함에 없는 이름 (missing_by: 그 이름을 기다리는 앱 — 값 넣는 창이 서버를 잘못 고르지 않게)
			missing := []string{}
			missingBy := map[string]any{}
			for name, apps := range usedBy {
				if !have[name] {
					missing = append(missing, name)
					by := []string{}
					for p := range apps {
						by = append(by, p)
					}
					sort.Strings(by)
					missingBy[name] = by
				}
			}
			sort.Strings(missing)
			vaultPub := rep.VaultPubkey
			if !admin {
				for _, av := range apps {
					if a := cluster.M(av); a != nil {
						a["findings"] = []any{}
					}
				}
				secs, missing, missingBy, vaultPub = []any{}, []string{}, map[string]any{}, ""
			}
			out = append(out, map[string]any{"id": n.ID, "name": n.Name, "connected": s.connected(n.ID), "apps": apps,
				"vault_pubkey": vaultPub, "error": rep.Error, "at": rep.At, "secrets": secs, "missing": missing, "missing_by": missingBy})
		}
		writeJSON(w, 200, map[string]any{"nodes": out, "manage": admin})
	})

	s.route("POST /api/compose/scan", Admin, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		id := body(r).int("node_id")
		if _, err := store.FindNode(s.db, id); err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if !s.sendAgent(id, proto.App{Type: proto.AppsScan}) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		ok(w)
	})

	// 값 넣기·바꾸기: 브라우저가 그 서버의 보관함 공개키로 암호화한 값만 받는다 (Hub는 평문을 보지 않는다)
	s.route("POST /api/vault/put", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		nodeID, name, box, pub := b.int("node_id"), b.str("name"), b.str("box"), b.str("pubkey")
		n, err := store.FindNode(s.db, nodeID)
		switch {
		case err != nil:
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		case !store.ValidSecretName(name):
			writeError(w, 400, "이름은 영문 소문자·숫자·. _ - (64자까지)만 쓸 수 있습니다")
			return
		case !store.ValidSecretBox(box):
			writeError(w, 400, "암호화된 값 형식이 잘못되었습니다")
			return
		}
		if rep, err := store.FindAppReport(s.db, nodeID); err != nil || rep.VaultPubkey == "" || rep.VaultPubkey != pub {
			writeError(w, 409, "서버의 보관함 키가 바뀌었습니다. 새로고침한 뒤 다시 넣으세요")
			return
		}
		id, err := store.PutSecret(s.db, nodeID, name, box, pub, b.str("note"), "manual", uid(r.Session.UserID), r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		s.audit(uid(r.Session.UserID), "vault_put", s.clientIP(r.Request), n.Name+" "+name, r.Now)
		writeJSON(w, 200, map[string]any{"id": id})
	})

	s.route("POST /api/vault/delete", Admin, sameOriginCheck|reauthCheck, func(w http.ResponseWriter, r *req) {
		sec, err := store.FindSecret(s.db, body(r).int("id"))
		if err != nil {
			writeError(w, 404, "값을 찾을 수 없습니다")
			return
		}
		_, _ = store.DeleteSecret(s.db, sec.ID)
		where := itoa(sec.NodeID)
		if n, err := store.FindNode(s.db, sec.NodeID); err == nil {
			where = n.Name
		}
		s.audit(uid(r.Session.UserID), "vault_delete", s.clientIP(r.Request), where+" "+sec.Name, r.Now)
		ok(w)
	})

	// 서명 작업 1) 서명할 문장: 이 서버·이 작업·지금 — 터미널처럼 이 서버가 믿는 내 패스키만
	s.route("POST /api/compose/action/options", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		b := body(r)
		if b == nil {
			writeError(w, 400, "JSON 본문이 필요합니다")
			return
		}
		op, project, name, epk, owner, to := b.str("op"), b.str("project"), b.str("name"), b.str("epk"), b.str("owner"), b.str("to")
		n, err := store.FindNode(s.db, b.int("node_id"))
		if err != nil || !r.Access.Node(n.ID) {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		if appMsgType[op] == "" {
			writeError(w, 400, "알 수 없는 작업입니다")
			return
		}
		if !appOpAllowed(r.Access, n.ID, op) {
			writeError(w, 403, "권한이 없습니다")
			return
		}
		if appOnProject(op) && !projectRe.MatchString(project) {
			writeError(w, 400, "잘못된 앱 이름")
			return
		}
		if owner != "" && (!appOnProject(op) || !appOwnerRe.MatchString(owner)) {
			writeError(w, 400, "잘못된 계정 이름")
			return
		}
		if op == "reveal" {
			if _, err := store.FindSecretByName(s.db, n.ID, name); err != nil || !store.ValidVaultPubkey(epk) {
				writeError(w, 400, "값을 찾을 수 없습니다")
				return
			}
		}
		if op == "copy" {
			// 하나(name·to) 또는 여러 개(pairs: [{from, to}]). 한 번의 패스키 승인에 모두 들어간다.
			var pairs [][2]string
			if name != "" {
				pairs = append(pairs, [2]string{name, to})
			}
			for _, pv := range cluster.A(b["pairs"]) {
				pm := cluster.M(pv)
				pairs = append(pairs, [2]string{cluster.S(pm["from"]), cluster.S(pm["to"])})
			}
			if len(pairs) == 0 || len(pairs) > 30 {
				writeError(w, 400, "복사할 값을 고르세요 (30개까지)")
				return
			}
			seen := map[string]bool{}
			for _, pr := range pairs {
				if _, err := store.FindSecretByName(s.db, n.ID, pr[0]); err != nil {
					writeError(w, 400, "값을 찾을 수 없습니다: "+store.Clip(pr[0], 64))
					return
				}
				if !store.ValidSecretName(pr[1]) || pr[1] == pr[0] || seen[pr[1]] {
					writeError(w, 400, "새 이름은 영문 소문자·숫자·._- (64자까지)이고 지금 이름과 달라야 합니다")
					return
				}
				seen[pr[1]] = true
				if _, err := store.FindSecretByName(s.db, n.ID, pr[1]); err == nil {
					writeError(w, 409, "그 이름의 값이 이미 있습니다: "+pr[1])
					return
				}
			}
			name, to = pairs[0][0], actions.EncodeCopyPairs(pairs)
		} else {
			to = ""
		}
		if !s.connected(n.ID) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		creds := s.trustedCreds(w, r, n.ID)
		if creds == nil {
			return
		}
		var keys []string
		for _, k := range cluster.A(b["keys"]) {
			if ks, ok := k.(string); ok && len(keys) < 100 && len(ks) <= 100 {
				keys = append(keys, ks)
			}
		}
		t := ticket{NodeID: n.ID, NodeName: n.Name, Op: op, Project: project, Owner: owner, Name: name, Epk: epk, To: to, Keys: keys,
			UserID: r.Session.UserID, TS: r.Now, Nonce: store.RandomToken(18), Action: appAction(op, owner, project, name, epk, to)}
		p, _ := json.Marshal(t)
		pending, err := store.PutPending(s.db, "appact", string(p), 120, r.Now)
		if err != nil {
			writeError(w, 500, "서버 오류")
			return
		}
		writeJSON(w, 200, map[string]any{"pending": pending, "action": t.Action, "publicKey": s.publicKeyRequest(
			sha256Sum(termauth.ActionStatement(n.ID, t.Action, r.Now, t.Nonce)), 60000, creds)})
	})

	// 서명 작업 2) Hub도 서명을 확인하고 Agent에 그대로 넘긴다
	s.route("POST /api/compose/action", Operator, limitCheck|sameOriginCheck, func(w http.ResponseWriter, r *req) {
		t := s.takeSigned(w, r, "appact", func(t *ticket) []byte {
			// 작업 이름은 저장한 값이 아니라 요청 내용에서 다시 만든다
			return sha256Sum(termauth.ActionStatement(t.NodeID, appAction(t.Op, t.Owner, t.Project, t.Name, t.Epk, t.To), t.TS, t.Nonce))
		}, "app action")
		if t == nil {
			return
		}
		if !appOpAllowed(r.Access, t.NodeID, t.Op) { // 승인 사이에 권한이 바뀐 경우
			writeError(w, 403, "권한이 없습니다")
			return
		}
		n, err := store.FindNode(s.db, t.NodeID)
		if err != nil {
			writeError(w, 404, "노드를 찾을 수 없습니다")
			return
		}
		rid := store.RandomToken(12)
		m := proto.App{Type: appMsgType[t.Op], RID: rid, Project: t.Project, Owner: t.Owner, Auth: t.Auth}
		switch t.Op {
		case "import":
			m.Keys = t.Keys
		case "deploy":
			m.Boxes = s.boxesFor(t.NodeID)
		case "reveal":
			sec, err := store.FindSecretByName(s.db, t.NodeID, t.Name)
			if err != nil {
				writeError(w, 404, "값을 찾을 수 없습니다")
				return
			}
			m.Name, m.Box, m.EPK = t.Name, sec.Box, t.Epk
		case "copy":
			pairs := actions.DecodeCopyPairs(t.To)
			boxes := map[string]string{}
			list := [][2]string{}
			for _, pr := range pairs {
				sec, err := store.FindSecretByName(s.db, t.NodeID, pr[0])
				if err != nil {
					writeError(w, 404, "값을 찾을 수 없습니다: "+pr[0])
					return
				}
				boxes[pr[0]] = sec.Box
				list = append(list, pr)
			}
			m.Pairs, m.Boxes = list, boxes
		}
		s.jobs.put(rid, map[string]any{"kind": "app", "node_id": t.NodeID, "user_id": r.Session.UserID, "op": t.Op,
			"project": actions.AppTarget(t.Owner, t.Project), "owner": t.Owner, "name": t.Name, "to": t.To, "done": false})
		if !s.sendAgent(t.NodeID, m) {
			writeError(w, 409, "서버가 Douve에 접속해 있지 않습니다")
			return
		}
		what := actions.AppTarget(t.Owner, t.Project)
		if t.Op == "reveal" {
			what = t.Name
		} else if t.Op == "copy" {
			what = strings.ReplaceAll(t.To, ":", " → ")
		}
		s.audit(uid(r.Session.UserID), "app_action_requested", s.clientIP(r.Request), n.Name+" "+t.Op+" "+what, r.Now)
		writeJSON(w, 200, map[string]any{"rid": rid})
	})

	s.route("GET /api/compose/action/status", Operator, 0, func(w http.ResponseWriter, r *req) { // 요청한 사람의 결과만 (jobs.view)
		v, found := s.jobs.view(r.URL.Query().Get("rid"), r.Session.UserID)
		if !found || v["kind"] != "app" {
			writeError(w, 404, "요청을 찾을 수 없습니다")
			return
		}
		delete(v, "kind")
		writeJSON(w, 200, v)
	})
}

type appKey struct {
	node    int64
	owner   string
	project string
}

// appBackups는 앱(서버·compose 프로젝트)마다 그 앱을 담는 백업 작업의 상태다 (앱 화면 표시용).
func (s *Server) appBackups() map[appKey][]any {
	jobs, _ := store.ListBackupJobs(s.db)
	states, _ := store.BackupJobStates(s.db)
	running := map[int64]bool{}
	s.bk.mu.Lock()
	for _, r := range s.bk.runs {
		running[r.jobID] = true
	}
	s.bk.mu.Unlock()
	out := map[appKey][]any{}
	for _, j := range jobs {
		if j.Spec.Project == "" {
			continue
		}
		st := states[j.ID]
		e := map[string]any{"id": j.ID, "name": j.Name, "enabled": j.Enabled, "every": j.Every, "running": running[j.ID],
			"last_success": st.LastSuccess, "last_start": st.LastStart}
		if st.LastOK != nil {
			e["last_ok"] = *st.LastOK
		}
		k := appKey{j.NodeID, j.Spec.Owner, j.Spec.Project}
		out[k] = append(out[k], e)
	}
	return out
}

// attachAppLive는 앱 하나에 인벤토리의 컨테이너(상태)와, 그 컨테이너의 호스트 포트로 연결된 주소(서비스)를 붙인다.
// compose 앱은 프로젝트 이름, Quadlet 앱은 systemd 유닛으로 컨테이너를 찾는다 (계정도 같아야 한다).
func attachAppLive(a map[string]any, inv map[string]any, nodeID int64, services []store.Service) {
	containers, unfilled, addrs := []any{}, []any{}, []any{}
	ports := map[int]bool{}
	for _, cv := range cluster.A(inv["containers"]) {
		ct := cluster.M(cv)
		if ct == nil || cluster.S(ct["owner"]) != cluster.S(a["owner"]) {
			continue
		}
		mine := cluster.S(ct["project"]) == cluster.S(a["name"]) && cluster.S(ct["project"]) != ""
		if cluster.S(a["kind"]) == "quadlet" {
			mine = cluster.S(ct["unit"]) != "" && cluster.S(ct["unit"]) == cluster.S(a["unit"])
		}
		if !mine {
			continue
		}
		c := map[string]any{"name": cluster.S(ct["name"]), "state": cluster.S(ct["state"]), "status": cluster.S(ct["status"]),
			"health": cluster.S(ct["health"]), "image": cluster.S(ct["image"]), "ports": cluster.A(ct["ports"])}
		if c["ports"] == nil {
			c["ports"] = []any{}
		}
		containers = append(containers, c)
		for _, p := range cluster.A(ct["ports"]) {
			ports[cluster.I(p)] = true
		}
		if keys := cluster.A(ct["unfilled"]); len(keys) > 0 {
			unfilled = append(unfilled, map[string]any{"container": cluster.S(ct["name"]), "keys": keys})
		}
	}
	for _, sv := range services {
		if sv.NodeID != nil && *sv.NodeID == nodeID && sv.Kind == "proxy" && ports[portOfUpstream(sv.Upstream)] {
			addrs = append(addrs, map[string]any{"id": sv.ID, "name": sv.Name, "host": sv.Host, "path_prefix": sv.PathPrefix,
				"internal": sv.Internal, "external": sv.External, "auth": sv.Auth})
		}
	}
	a["containers"], a["unfilled"], a["addresses"] = containers, unfilled, addrs
}

// portOfUpstream: "10.200.0.2:8080" → 8080 (형식이 다르면 0)
func portOfUpstream(u string) int {
	i := strings.LastIndexByte(u, ':')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(u[i+1:])
	if err != nil {
		return 0
	}
	return n
}
