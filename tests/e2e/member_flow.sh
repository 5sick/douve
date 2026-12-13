#!/bin/bash
# 일반 사용자 E2E: douve-hub + douve-agent(현재 계정) + Chromium(사람마다 가상 인증기).
# 관리자가 서버 계정을 정해 주고 신뢰 목록 변경을 승인 → 일반 사용자가 홈의 "내 서버"에서 자기 계정 터미널을 연다.
# 서버 관리 기능(서버 정보·파일 전송)은 막힌다. root Agent에서 sudo 계정을 거부하는 것은 단위 시험(term)에서 본다.
# 사용: tests/e2e/member_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
HP=18881
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }
[ "$(id -u)" = 0 ] && { echo "root에서는 systemd-run 경로라 이 시험을 돌리지 않는다"; exit 0; }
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
db.execute("INSERT OR IGNORE INTO users (id, email, created_at, role, allowed) VALUES (2, 'student@example.com', ?, 'app', 1)", (now,))
for uid, tok in ((1, b'member-admin-session-0123456789abcd'), (2, b'member-student-session-0123456789ab')):
    db.execute("INSERT INTO sessions VALUES (?, ?, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
               (hashlib.sha256(tok).digest(), uid, now, now, now + 3600, now + 7200, now))
db.commit()
PY
ADMIN=member-admin-session-0123456789abcd; STUDENT=member-student-session-0123456789ab
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name lab1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$DIR/agent" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1
STATE_DIRECTORY="$DIR/state" "$AGENT" run --dir "$DIR/agent" >"$DIR/agent.log" 2>&1 &
for _ in $(seq 100); do curl -s -H "Cookie: douve_session=$ADMIN" "$BASE/api/nodes/1" | grep -q "\"$ME\"" && break; sleep 0.1; done

echo "[member_flow]"
cd "$HERE/browser" && BASE=$BASE ADMIN=$ADMIN STUDENT=$STUDENT ME=$ME DB="$DIR/db/hub.db" node member_flow.mjs
rc=$?; cd - >/dev/null
[ $rc = 0 ] && ok "브라우저 흐름 (위 항목)" || { bad "브라우저 흐름"; tail -8 "$DIR/agent.log"; tail -5 "$DIR/hub.log"; }

grep -q "터미널 열기 서명 확인.*member=true" "$DIR/agent.log" && ok "Agent가 일반 사용자 키로 확인하고 열었음" || bad "Agent 기록 ($(grep '서명 확인' "$DIR/agent.log" | tail -2))"
STATE_DIRECTORY="$DIR/state" "$AGENT" terminal-trust show | grep -q "student@example.com" && ok "Agent 신뢰 목록에 일반 사용자 키" || bad "Agent 신뢰 목록"
sqlite3 "$DIR/db/hub.db" "SELECT detail FROM audit_log WHERE event='user_access_changed'" | grep -q "login:1=$ME" && ok "감사 기록에 서버 계정" || bad "감사 기록"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
