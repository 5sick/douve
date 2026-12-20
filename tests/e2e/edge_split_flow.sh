#!/usr/bin/env bash
# 입구를 Agent 밖 프로세스로: Agent 안 입구에서 옮겨 가기(경로표·기기 키), Agent가 다시 시작해도 열린 연결 유지.
# systemd 없이 돌리려고 입구 프로세스는 이 스크립트가 띄우고, Agent는 DOUVE_TEST_EDGE_SOCKET으로 그 소켓에 붙는다.
# 사용: tests/e2e/edge_split_flow.sh build/douve-hub dist
set -u
HUB=$(realpath "$1"); DIST=$(realpath "$2")
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
HP=18850; EP=18851; UP=18852
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }

# 가짜 업스트림: /slow는 2초에 걸쳐 조금씩 보낸다 (열린 연결 흉내)
cat > "$DIR/up.py" <<'PY'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path == "/slow":
            self.send_response(200); self.send_header("Content-Length", "10"); self.end_headers()
            for _ in range(10):
                self.wfile.write(b"x"); self.wfile.flush(); time.sleep(0.25)
            return
        b = ("up:" + self.headers.get("Host", "")).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$DIR/up.py" $UP &

cat > "$DIR/hub.json" <<JSON
{"public_url":"$BASE","cookie_domain":"localhost","database_path":"$DIR/hub.db",
 "listen_port":$HP,"allowed_emails":["test@example.com"],"agent_dir":"$DIST"}
JSON
"$HUB" --config "$DIR/hub.json" >>"$DIR/hub.log" 2>&1 &
for _ in $(seq 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.1; done
python3 - "$DIR/hub.db" <<'PY'
import hashlib, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1]); now = int(time.time())
db.execute("INSERT INTO users (id, email, created_at, role) VALUES (1, 'test@example.com', ?, 'admin')", (now,))
db.execute("INSERT INTO sessions VALUES (?, 1, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
           (hashlib.sha256(b"split-session-token-0123456789abcdef").digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
SESSION="douve_session=split-session-token-0123456789abcdef"
post() { curl -s -X POST -H "Cookie: $SESSION" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$2" "$BASE$1"; }
get() { curl -s -m 5 -H "Host: $1" "http://127.0.0.1:$EP${2:-/}"; }
wait_get() { for _ in $(seq 100); do [ "$(get "$1")" = "up:$1" ] && return 0; sleep 0.1; done; return 1; }

echo "[edge_split_flow]"
A="$DIR/agent"; S="$DIR/state"; E="$DIR/edge"; SOCK="$DIR/edge.sock"
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name edge1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$A" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1 || bad "join"
echo "{\"http_addr\":\"127.0.0.1:$EP\",\"serve_plain\":true}" > "$A/edge.json"
agent() { STATE_DIRECTORY="$S" DOUVE_TEST_EDGE_INTERVAL=200ms "$@" "$AGENT" run --dir "$A" >>"$DIR/agent.log" 2>&1 & AGENT_PID=$!; }
wait_hub() { for _ in $(seq 50); do [ "$(grep -c "Hub 접속 완료" "$DIR/agent.log")" -ge "$1" ] && break; sleep 0.1; done; }

# 1) 예전처럼 Agent 안 입구로 시작 (옮겨 가기 전 상태)
agent env
wait_hub 1
post /api/nodes/edge '{"id":1,"edge":true}' >/dev/null
post /api/services/create "{\"name\":\"app\",\"host\":\"app.localhost\",\"node_id\":1,\"upstream\":\"127.0.0.1:$UP\",\"auth\":\"public\"}" >/dev/null
wait_get app.localhost && ok "Agent 안 입구로 서비스" || bad "Agent 안 입구 ($(get app.localhost))"
for _ in $(seq 50); do [ -f "$S/devnet.key" ] && break; sleep 0.1; done
KEY=$(sha256sum "$S/devnet.key" 2>/dev/null | cut -d' ' -f1)
kill $AGENT_PID; wait $AGENT_PID 2>/dev/null

# 2) 입구 프로세스를 따로 띄우고 Agent가 거기에 상태를 넘긴다
"$AGENT" edge --state "$E" --socket "$SOCK" >"$DIR/edge.log" 2>&1 & EDGE_PID=$!
agent env DOUVE_TEST_EDGE_SOCKET="$SOCK"
wait_hub 2
wait_get app.localhost && ok "따로 도는 입구가 옮겨 받은 경로표로 서비스" || bad "옮긴 뒤 서비스 ($(get app.localhost) / $(tail -3 "$DIR/edge.log"))"
[ -n "$KEY" ] && [ "$(sha256sum "$E/devnet.key" 2>/dev/null | cut -d' ' -f1)" = "$KEY" ] && ok "기기 키를 그대로 옮김" || bad "기기 키"
[ -f "$S/routes.json" ] && [ -f "$S/devnet.key" ] && ok "Agent 쪽 원본 유지 (되돌리기용)" || bad "원본 유지"
grep -q "입구는 따로 도는 프로세스가 맡음" "$DIR/agent.log" && ok "Agent가 따로 도는 입구를 씀" || bad "모드 로그"

# 3) 새 서비스는 따로 도는 입구에 바로 반영
post /api/services/create "{\"name\":\"two\",\"host\":\"two.localhost\",\"node_id\":1,\"upstream\":\"127.0.0.1:$UP\",\"auth\":\"public\"}" >/dev/null
wait_get two.localhost && ok "새 서비스 반영" || bad "새 서비스 ($(get two.localhost))"

# 4) 열린 연결 중에 Agent를 다시 시작해도 연결·서비스가 그대로
curl -s -m 10 -H "Host: app.localhost" "http://127.0.0.1:$EP/slow" >"$DIR/slow" 2>&1 & SLOW=$!
sleep 0.5
kill $AGENT_PID; wait $AGENT_PID 2>/dev/null
[ "$(get app.localhost)" = "up:app.localhost" ] && ok "Agent가 멈춘 동안에도 서비스" || bad "Agent 없이 서비스"
agent env DOUVE_TEST_EDGE_SOCKET="$SOCK"
wait $SLOW
[ "$(cat "$DIR/slow")" = "xxxxxxxxxx" ] && ok "Agent 재시작 중 열린 연결 유지" || bad "열린 연결 ($(cat "$DIR/slow"))"
wait_hub 3
kill -0 $EDGE_PID 2>/dev/null && ok "입구 프로세스는 그대로" || bad "입구 프로세스가 멈춤"
post /api/services/create "{\"name\":\"three\",\"host\":\"three.localhost\",\"node_id\":1,\"upstream\":\"127.0.0.1:$UP\",\"auth\":\"public\"}" >/dev/null
wait_get three.localhost && ok "다시 시작한 Agent가 입구를 이어 받음" || bad "이어 받기 ($(get three.localhost))"

# 5) 입구 역할을 끄면 입구가 포트를 놓는다 (systemd 없이: 경로표만 꺼짐)
post /api/nodes/edge '{"id":1,"edge":false}' >/dev/null
for _ in $(seq 100); do r=$(get app.localhost); [ "$r" != "up:app.localhost" ] && break; sleep 0.1; done
[ "$(get app.localhost)" != "up:app.localhost" ] && ok "입구 해제 시 서비스 중지" || bad "입구 해제"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
