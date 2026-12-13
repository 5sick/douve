#!/bin/bash
# 원격 화면 E2E: douve-hub + douve-agent(현재 계정) + 가짜 Xvnc(최소 RFB 서버) + 실제 Chromium(noVNC, 가상 인증기).
# 기본 꺼짐 → 켜기 → 패스키 서명으로 열기(Agent가 직접 확인) → 화면·키·클립보드 → 닫고 다시 열기(세션 유지) → 세션 끝내기 → 감사 기록.
# 실제 Xvnc는 쓰지 않는다 (세션 스크립트의 실제 Xvnc 확인은 docs/desktop.md D1).
# 사용: tests/e2e/desktop_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
HP=18870
BASE="http://localhost:$HP"
DIR=$(mktemp -d /tmp/dkf.XXXXXX) # 유닉스 소켓 경로가 짧아야 한다
trap 'kill $(jobs -p) 2>/dev/null; pkill -f "$DIR/dr/" 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }
ME=$(id -un)
[ "$(id -u)" = 0 ] && { echo "root에서는 systemd-run 경로라 이 시험을 돌리지 않는다 (runuser -u <계정> -- $0)"; exit 0; }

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
           (hashlib.sha256(b'desk-fresh-session-0123456789abcdef').digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
S=desk-fresh-session-0123456789abcdef
post() { curl -s -X POST -H "Cookie: douve_session=$S" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$2" "$BASE$1"; }
get()  { curl -s -H "Cookie: douve_session=$S" "$BASE$1"; }

TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name desk1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$DIR/agent" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1
start_agent() {
  PATH="${DESK_BIN:-$HERE/fake}:$PATH" DOUVE_DESK_RUNDIR="$DIR/dr" STATE_DIRECTORY="$DIR/state" "$AGENT" run --dir "$DIR/agent" >>"$DIR/agent.log" 2>&1 &
  AGENT_PID=$!
  for _ in $(seq 100); do get /api/nodes/1 | grep -q "\"$ME\"" && break; sleep 0.1; done
}
start_agent

echo "[desktop_flow]"
out=$(post /api/desktop/options "{\"node_id\":1,\"user\":\"$ME\"}")
case "$out" in *꺼져*) ok "기본은 꺼짐 (열기 거부)" ;; *) bad "기본 꺼짐 ($out)";; esac
get /api/nodes/1 | grep -q '"desktop"' && bad "꺼져 있는데 Agent가 화면 상태를 보고" || ok "꺼져 있으면 Agent가 화면 상태를 보고하지 않음"

FEAT=$(get /api/settings | python3 -c 'import json,sys; f=json.load(sys.stdin)["features"]; f["desktop"]=True; print(json.dumps({"features":f}))')
out=$(post /api/settings/save "$FEAT")
case "$out" in *error*) bad "기능 켜기 ($out)" ;; *) ok "설정에서 원격 화면 켜기" ;; esac
kill $AGENT_PID; wait $AGENT_PID 2>/dev/null; start_agent # 인벤토리를 바로 다시 받으려고
for _ in $(seq 100); do get /api/nodes/1 | grep -q '"xvnc":true' && break; sleep 0.1; done
get /api/nodes/1 | grep -q '"desktop":{"xvnc":true,"xauth":true' && ok "Agent가 화면 상태 보고 (Xvnc 있음)" || bad "화면 상태 ($(get /api/nodes/1 | grep -o '"desktop":{[^}]*}'))"

out=$(post /api/desktop/options '{"node_id":1,"user":"root"}')
case "$out" in *error*) ok "허용되지 않은 계정(root) 거부" ;; *) bad "root ($out)";; esac
out=$(post /api/desktop/ticket '{"pending":"nope"}')
case "$out" in *ticket*) bad "서명 없는 티켓 ($out)" ;; *error*) ok "패스키 서명 없이 티켓 거부" ;; *) bad "서명 없는 티켓 ($out)";; esac
out=$(curl -s -X POST -H "Cookie: douve_session=$S" -H 'Content-Type: application/json' -d "{\"node_id\":1,\"user\":\"$ME\"}" "$BASE/api/desktop/options")
case "$out" in *error*) ok "Origin 없는 요청 거부(CSRF)" ;; *) bad "CSRF ($out)";; esac
code=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/agent/stream?token=x&node=1")
[ "$code" = 403 ] && ok "서명 없는 통로 열기 거부 (403)" || bad "통로 ($code)"

cd "$HERE/browser" && BASE=$BASE SESSION=$S NODE=1 ME=$ME DB="$DIR/db/hub.db" RUN="$DIR/dr/douve-desk-$ME" SHOT=${SHOT:-} node desktop_flow.mjs
rc=$?; cd - >/dev/null
[ $rc = 0 ] && ok "브라우저 원격 화면 흐름 (위 항목)" || { bad "브라우저 원격 화면 흐름"; tail -20 "$DIR/agent.log"; tail -8 "$DIR/hub.log"; }

ev=$(sqlite3 "$DIR/db/hub.db" "SELECT event || ':' || count(*) FROM audit_log WHERE event LIKE 'desktop_%' GROUP BY event ORDER BY event" | tr '\n' ' ')
[ "$ev" = "desktop_closed:2 desktop_opened:2 desktop_stopped:1 " ] && ok "감사 기록 ($ev)" || bad "감사 기록 ($ev)"
sqlite3 "$DIR/db/hub.db" "SELECT detail FROM audit_log WHERE event='desktop_closed' LIMIT 1" | grep -Eq "desk1/$ME [0-9]+s in=[0-9]+ out=[0-9]{6,}" && ok "닫힘 기록에 시간·전송량" || bad "닫힘 기록"
grep -q "원격 화면 서명 확인" "$DIR/agent.log" && ok "Agent가 패스키 서명을 직접 확인" || bad "Agent 서명 확인 기록"
[ ! -S "$DIR/dr/douve-desk-$ME/vnc.sock" ] && ok "세션 끝내기 → 소켓 없어짐" || bad "세션이 남음"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
