#!/bin/bash
# douve ssh E2E: douve-hub + douve-agent(현재 계정, sshd -i 직접) + douve CLI + 실제 OpenSSH + Chromium(가상 인증기).
# douve login(브라우저 승인) → douve ssh(패스키 승인, Agent가 서명 확인) → 명령 실행 → 호스트 키 고정 → 연결 끊기 → 감사 기록.
# root Agent의 systemd 유닛 경로는 여기서 돌지 않는다 (docs/douve-ssh.md S0: node2에서 손으로 확인).
# 사용: tests/e2e/ssh_flow.sh [douve-hub 경로] [dist 디렉터리] [douve 경로]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
CLI=$(realpath "${3:-build/douve}")
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
HP=18880
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }
[ "$(id -u)" = 0 ] && { echo "root에서는 systemd-run 경로라 이 시험을 돌리지 않는다"; exit 0; }
{ [ -x /usr/sbin/sshd ] || [ -x /usr/bin/sshd ]; } && command -v ssh >/dev/null || { echo "[ssh_flow] sshd·ssh가 없어 건너뜀"; exit 0; }
ME=$(id -un)

cat > "$DIR/hub.json" <<JSON
{"public_url":"$BASE","cookie_domain":"localhost","database_path":"$DIR/db/hub.db",
 "listen_port":$HP,"allowed_emails":["test@example.com"],"agent_dir":"$DIST"}
JSON
mkdir -p "$DIR/db"
"$HUB" --config "$DIR/hub.json" >"$DIR/hub.log" 2>&1 &
for _ in $(seq 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.1; done
python3 - "$DIR/db/hub.db" <<'PY'
import hashlib, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1]); now = int(time.time())
db.execute("INSERT OR IGNORE INTO users (id, email, created_at, role) VALUES (1, 'test@example.com', ?, 'admin')", (now,))
db.execute("INSERT INTO sessions VALUES (?, 1, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
           (hashlib.sha256(b'ssh-fresh-session-0123456789abcdefg').digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
S=ssh-fresh-session-0123456789abcdefg
# douve ssh는 설정에서 켜야 쓴다 (12-12부터 기본 끔)
FEAT=$(curl -s -H "Cookie: douve_session=$S" "$BASE/api/settings" | python3 -c 'import json,sys; f=json.load(sys.stdin)["features"]; f["ssh"]=True; print(json.dumps({"features":f}))')
curl -s -X POST -H "Cookie: douve_session=$S" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$FEAT" "$BASE/api/settings/save" | grep -q error && echo "douve ssh 켜기 실패" >&2
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name ssh1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$DIR/agent" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1
STATE_DIRECTORY="$DIR/state" "$AGENT" run --dir "$DIR/agent" >"$DIR/agent.log" 2>&1 &
for _ in $(seq 100); do curl -s -H "Cookie: douve_session=$S" "$BASE/api/nodes/1" | grep -q "\"$ME\"" && break; sleep 0.1; done

echo "[ssh_flow]"
export DOUVE_CONFIG_DIR="$DIR/cli"
out=$("$CLI" ssh "$ME@ssh1" true 2>&1); case "$out" in *"douve login"*) ok "연결 전에는 douve login 안내" ;; *) bad "연결 전 ($out)";; esac
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Authorization: Bearer dv_wrong' -H 'Content-Type: application/json' -d '{"node":"ssh1","user":"x","public_key":"x"}' "$BASE/api/ssh/request")
[ "$code" = 401 ] && ok "잘못된 토큰 거부 (401)" || bad "잘못된 토큰 ($code)"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Cookie: douve_session=$S" -H 'Content-Type: application/json' -d '{"node":"ssh1","user":"x","public_key":"x"}' "$BASE/api/ssh/request")
[ "$code" = 401 ] && ok "쿠키로는 접속 요청을 만들 수 없음 (CSRF)" || bad "쿠키 요청 ($code)"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Cookie: douve_session=$S" -H 'Content-Type: application/json' -d '{"code":"AAAA-BBBB"}' "$BASE/api/cli/login/approve")
[ "$code" = 403 ] && ok "Origin 없는 연결 승인 거부 (CSRF)" || bad "연결 승인 CSRF ($code)"

cd "$HERE/browser" && BASE=$BASE SESSION=$S ME=$ME CLI=$CLI DB="$DIR/db/hub.db" TMPD="$DIR" node ssh_flow.mjs
rc=$?; cd - >/dev/null
[ $rc = 0 ] && ok "브라우저·CLI 흐름 (위 항목)" || { bad "브라우저·CLI 흐름"; tail -15 "$DIR/agent.log"; tail -6 "$DIR/hub.log"; }

ev=$(sqlite3 "$DIR/db/hub.db" "SELECT event || ':' || count(*) FROM audit_log WHERE event LIKE 'ssh_%' OR event LIKE 'cli_%' GROUP BY event ORDER BY event" | tr '\n' ' ')
[ "$ev" = "cli_login_approved:1 cli_token_revoked:1 ssh_approved:3 ssh_closed:3 ssh_opened:3 " ] && ok "감사 기록 ($ev)" || bad "감사 기록 ($ev)"
sqlite3 "$DIR/db/hub.db" "SELECT detail FROM audit_log WHERE event='ssh_closed' LIMIT 1" | grep -Eq "ssh1/$ME [A-Za-z0-9_-]{20,} [0-9]+s in=[0-9]+ out=[0-9]+" && ok "닫힘 기록에 지문·시간·전송량" || bad "닫힘 기록 ($(sqlite3 "$DIR/db/hub.db" "SELECT detail FROM audit_log WHERE event='ssh_closed' LIMIT 1"))"
grep -q "ssh 접속 열림" "$DIR/agent.log" && ok "Agent가 패스키 서명을 직접 확인하고 sshd를 이음" || bad "Agent 기록"
[ -z "$(ls "$DIR/state/ssh" 2>/dev/null)" ] && ok "접속이 끝나면 임시 sshd 설정 삭제" || bad "임시 설정이 남음 ($(ls "$DIR/state/ssh"))"
n=$(sqlite3 "$DIR/db/hub.db" "SELECT count(*) FROM cli_tokens"); t=$(sqlite3 "$DIR/db/hub.db" "SELECT count(*) FROM cli_tokens WHERE length(token_hash)=32")
[ "$n" = 0 ] && ok "연결을 끊으면 토큰 삭제" || bad "토큰이 남음 ($n, $t)"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
