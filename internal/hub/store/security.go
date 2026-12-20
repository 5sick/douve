package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// 보안 감시: Agent가 보낸 사건을 분류(심각도·지문)하고 지문별 이슈 상태를 관리한다 (C++ cluster/security와 같다).
//   - Douve 웹 터미널에서 일어난 일(via)은 알리지 않는다 (내가 한 일)
//   - 이슈: open(알림) → 사람이 "확인함"(acked: 24시간 조용, 그 뒤 다시 생기면 알림) 또는
//     "문제 없음"(ignored: 앞으로 조용)
//   - 열려 있는 같은 이슈는 6시간에 한 번만 다시 알린다

const (
	renotifySeconds = 6 * 3600
	ackQuietSeconds = 24 * 3600
)

type SecurityEvent struct {
	Kind, Summary, ViaSid string
	TS                    int64
	Fields                map[string]any
}

func (e SecurityEvent) field(k string) string {
	switch v := e.Fields[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// ParseSecurityEvents는 Agent의 security 메시지 events 배열이다 (최대 500개).
func ParseSecurityEvents(events []any) []SecurityEvent {
	var out []SecurityEvent
	for _, raw := range events {
		m, ok := raw.(map[string]any)
		if !ok || len(out) >= 500 {
			continue
		}
		s := func(k string) string { v, _ := m[k].(string); return v }
		ev := SecurityEvent{Kind: Clip(s("kind"), 32), Summary: Clip(s("summary"), 400), ViaSid: Clip(s("via_sid"), 64)}
		if ts, ok := m["ts"].(float64); ok && ts == float64(int64(ts)) {
			ev.TS = int64(ts)
		}
		ev.Fields, _ = m["fields"].(map[string]any)
		if ev.Fields == nil {
			ev.Fields = map[string]any{}
		}
		if ev.Kind != "" {
			out = append(out, ev)
		}
	}
	return out
}

// ClassifySecurity는 심각도(info|warn|crit)와 같은 종류의 사건을 묶는 지문이다.
// adminUsers: 그 노드의 관리 계정(터미널 허용 계정). 이들의 sudo는 일상 작업으로 본다.
func ClassifySecurity(nodeID int64, e SecurityEvent, adminUsers []string) (severity, fingerprint string) {
	n := strconv.FormatInt(nodeID, 10) + "|"
	f := e.field
	switch e.Kind {
	case "ssh_login":
		return "warn", "ssh_login|" + n + f("user") + "|" + f("ip")
	case "ssh_fail":
		// 서버마다 하나로 묶는다 (12-13): 인터넷의 무작위 시도는 IP가 매번 달라 IP별로는 끝없이 새 이슈·알림이 된다.
		// 어느 IP였는지는 사건 기록과 이슈 요약(마지막 사건)에 남는다.
		return "warn", "ssh_fail|" + n
	case "sudo":
		cmd, _, _ := strings.Cut(f("command"), " ") // 실행 파일 경로까지만 (인자가 달라도 같은 이슈)
		sev := "warn"
		if slices.Contains(adminUsers, f("user")) {
			sev = "info"
		}
		return sev, "sudo|" + n + f("user") + "|" + cmd
	case "su":
		return "warn", "su|" + n + f("user") + "|" + f("as")
	case "account":
		// 패키지 관리자의 자동 업데이트가 한 변경(예: 새 패키지가 시스템 그룹을 만듦)은 주의로 낮추고,
		// 같은 업데이트의 여러 줄(/etc/group·gshadow·new group)을 이름 하나로 묶는다.
		// 유닛 이름은 journald가 붙인 값이지만, 그 유닛 안에서 도는 root 프로세스는 무엇이든 할 수 있다 — 숨기지는 않는다.
		if u := f("unit"); PackageUpdateUnit(u) {
			name := f("message")
			if m := reAccountName.FindStringSubmatch(name); m != nil {
				name = m[1]
			}
			return "warn", "account|" + n + "pkg|" + u + "|" + f("tool") + "|" + name
		}
		return "crit", "account|" + n + f("message")
	case "file_changed":
		p := f("path")
		sev := "warn"
		if strings.Contains(p, "sudoers") || strings.Contains(p, "authorized_keys") || p == "/etc/passwd" ||
			p == "/etc/shadow" || strings.HasPrefix(p, "/etc/ssh/") {
			sev = "crit"
		}
		// 같은 파일이라도 내용이 바뀔 때마다 새 이슈 (확인한 상태 이후의 변경도 알려야 하므로)
		return sev, "file|" + n + p + "|" + f("sha256")
	case "port_opened":
		return "warn", "port|" + n + f("listen")
	}
	return "info", e.Kind + "|" + n + e.Summary
}

// SecurityTodo는 이슈를 받은 사람이 무엇을 하면 되는지 한 줄이다 (화면·알림의 요약 바로 아래).
func SecurityTodo(kind, severity, fingerprint string) string {
	switch kind {
	case "ssh_fail":
		return "인터넷에서 비밀번호를 맞혀 보는 흔한 시도입니다. 보안 점검표에서 SSH 비밀번호 로그인이 꺼져 있으면 위험은 낮습니다. " +
			"SSH를 내부망에서만 받으려면 점검표의 \"SSH 접속 범위 → 내부망만으로\"를 쓰세요"
	case "ssh_login":
		return "내가 한 접속이면 \"문제 없음\"을 누르세요. 모르는 접속이면 그 계정의 authorized_keys와 비밀번호를 바꾸고 출입 기록을 보세요"
	case "sudo", "su":
		return "내가 한 일이면 \"확인함\"이나 \"문제 없음\"을 누르세요. 모르는 일이면 그 계정의 비밀번호와 키를 바꾸고 출입 기록을 보세요"
	case "account":
		if strings.Contains(fingerprint, "|pkg|") {
			return "자동 업데이트가 새 패키지용 계정·그룹을 만든 것입니다. 보통 그대로 두면 됩니다"
		}
		return "계정·그룹이 바뀌었습니다. 내가 한 일이 아니면 서버에서 getent passwd·getent group으로 확인하고 모르는 계정을 잠그세요"
	case "file_changed":
		if severity == "crit" {
			return "내가 바꾼 게 아니면 그 파일을 열어 모르는 줄(키·sudo 권한·SSH 설정)을 지우고, 출입 기록에서 그 시각에 누가 들어왔는지 보세요"
		}
		return "내가 바꾼 게 아니면 그 파일의 내용을 확인하세요 (예약 작업·서비스 설정이면 무엇을 실행하는지)"
	case "port_opened":
		return "내가 띄운 앱이면 \"문제 없음\"을 누르세요. 모르면 서버에서 ss -ltnp로 어떤 프로그램인지 보세요. " +
			"밖에 열 필요가 없으면 127.0.0.1에만 열고 Douve 서비스로 공개하세요"
	}
	return ""
}

var reAccountName = regexp.MustCompile(`name=([A-Za-z0-9_.-]+)`)

// packageUnits는 패키지를 자동으로 설치·업데이트하는 systemd 유닛이다 (Rocky·RHEL, Ubuntu·Debian).
var packageUnits = []string{"dnf-automatic.service", "dnf-automatic-install.service", "dnf-automatic-download.service",
	"dnf-automatic-notifyonly.service", "dnf-makecache.service", "unattended-upgrades.service", "apt-daily-upgrade.service",
	"apt-daily.service", "packagekit.service"}

// PackageUpdateUnit은 자동 업데이트 유닛인가.
func PackageUpdateUnit(u string) bool { return slices.Contains(packageUnits, u) }

// SecurityContext는 사건 출처를 판단하는 데 쓴다.
type SecurityContext struct {
	NodeID     int64
	NodeName   string
	AdminUsers []string
	// Douve 터미널 세션 ID → 사용자 이메일 (없으면 "")
	TerminalUser func(sid string) string
	// 그 시각 전후로 이 노드에서 Douve 터미널을 쓰던 사용자 (없으면 "")
	TerminalActiveAt func(ts int64) string
}

func compactJSON(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimRight(b.String(), "\n")
}

// IngestSecurity는 사건을 기록하고 이슈를 갱신한다. 알림으로 보낼 문장 목록을 돌려준다.
func (db *DB) IngestSecurity(ctx SecurityContext, events []SecurityEvent, now int64) ([]string, error) {
	var notes []string
	// 출처 판단(터미널 기록)은 DB 밖이라 트랜잭션 전에
	via := make([]string, len(events))
	for i, e := range events {
		ts := e.TS
		if ts <= 0 || ts > now+300 {
			ts = now
		}
		events[i].TS = ts
		// 출처: Douve 터미널 세션이면 그 사용자. 파일·계정 변경은 그 시각에 터미널을 쓰던 사용자.
		if e.ViaSid != "" && ctx.TerminalUser != nil {
			via[i] = ctx.TerminalUser(e.ViaSid)
		}
		if via[i] == "" && (e.Kind == "file_changed" || e.Kind == "account") && ctx.TerminalActiveAt != nil {
			via[i] = ctx.TerminalActiveAt(ts)
		}
	}
	err := db.Tx(func(tx *sql.Tx) error {
		for i, e := range events {
			sev, fp := ClassifySecurity(ctx.NodeID, e, ctx.AdminUsers)
			if e.Kind == "account" && PackageUpdateUnit(e.field("unit")) {
				e.Summary = Clip(e.Summary+" — 자동 업데이트 중 ("+e.field("unit")+")", 400)
			}
			status := ""
			if via[i] != "" {
				status = "auto" // 내가 Douve 터미널에서 한 일
			} else if sev == "info" {
				status = "info"
			}
			if status == "" {
				var cur string
				var notified, ackedAt sql.NullInt64
				err := tx.QueryRow("SELECT status, notified_at, acked_at FROM security_issues WHERE fingerprint = ?", fp).
					Scan(&cur, &notified, &ackedAt)
				switch {
				case errors.Is(err, sql.ErrNoRows):
					if _, err := tx.Exec("INSERT INTO security_issues (fingerprint, node_id, kind, severity, summary, "+
						"first_seen, last_seen, count, status, notified_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'open', ?)",
						fp, ctx.NodeID, e.Kind, sev, e.Summary, e.TS, e.TS, now); err != nil {
						return err
					}
					icon := "🛡️ ["
					if sev == "crit" {
						icon = "🚨 ["
					}
					notes = append(notes, withTodo(icon+ctx.NodeName+"] "+e.Summary, SecurityTodo(e.Kind, sev, fp)))
					status = "open"
				case err != nil:
					return err
				case cur == "ignored" || cur == "acked" && now-ackedAt.Int64 < ackQuietSeconds:
					// "문제 없음"은 영구히, "확인함"은 24시간 동안 조용히 (반복되는 정상 작업이 계속 알리지 않게)
					status = cur
					if _, err := tx.Exec("UPDATE security_issues SET count = count + 1, last_seen = ? WHERE fingerprint = ?", e.TS, fp); err != nil {
						return err
					}
				default:
					status = "open"
					// 확인 후 24시간이 지나 다시 생기면 즉시, 열려 있는 이슈는 6시간에 한 번만 다시 알림
					renotify := cur == "acked" || now-notified.Int64 >= renotifySeconds
					at := notified.Int64
					if renotify {
						at = now
					}
					if _, err := tx.Exec("UPDATE security_issues SET count = count + 1, last_seen = ?, status = 'open', "+
						"summary = ?, notified_at = ? WHERE fingerprint = ?", e.TS, e.Summary, at, fp); err != nil {
						return err
					}
					if renotify {
						tail := " (계속 발생 중)"
						if cur == "acked" {
							tail = " (확인 후 다시 발생)"
						}
						notes = append(notes, withTodo("🛡️ ["+ctx.NodeName+"] "+e.Summary+tail, SecurityTodo(e.Kind, sev, fp)))
					}
				}
			}
			if _, err := tx.Exec("INSERT INTO security_events (node_id, ts, kind, severity, fingerprint, summary, fields, via, status) "+
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", ctx.NodeID, e.TS, e.Kind, sev, fp, e.Summary, compactJSON(e.Fields), via[i], status); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return notes, nil
}

// withTodo: 알림 문장 둘째 줄에 할 일 (여러 건을 묶어 보낼 때는 첫 줄만 쓴다).
func withTodo(note, todo string) string {
	if todo == "" {
		return note
	}
	return note + "\n할 일: " + todo
}

// ResolveSecurityIssues: "확인함"(mode=ack) 또는 "문제 없음"(mode=ignore). 바뀐 개수.
func (db *DB) ResolveSecurityIssues(fps []string, mode string, userID, now int64) (int, error) {
	if mode != "ack" && mode != "ignore" {
		return 0, nil
	}
	status := "acked"
	if mode == "ignore" {
		status = "ignored"
	}
	n := 0
	err := db.Tx(func(tx *sql.Tx) error {
		for _, fp := range fps {
			r, err := tx.Exec("UPDATE security_issues SET status = ?, acked_by = ?, acked_at = ? WHERE fingerprint = ?", status, userID, now, fp)
			if err != nil {
				return err
			}
			c, _ := r.RowsAffected()
			n += int(c)
		}
		return nil
	})
	return n, err
}

// ReopenSecurityIssue는 무시를 그만두고 다시 감시한다 (acked: 다음에 생기면 알림).
func ReopenSecurityIssue(q Q, fp string) (bool, error) {
	return changed(q.ExecContext(bg, "UPDATE security_issues SET status = 'acked', acked_at = NULL WHERE fingerprint = ? AND status = 'ignored'", fp))
}

func PurgeSecurityEvents(q Q, before int64) error {
	_, err := q.ExecContext(bg, "DELETE FROM security_events WHERE ts < ?", before)
	return err
}
