#!/bin/bash
# 웹 터미널·파일 전송 속도 재기: douve-hub + douve-agent(현재 계정)를 이 컴퓨터에 띄우고 Node가 브라우저처럼 주고받는다.
# 네트워크 지연이 없는 한 컴퓨터 안이라, Douve 자체(중계·인코딩·흐름 제어)에 드는 시간만 보인다.
# 사용: [BENCH_USER=계정] [LINK_RATE=바이트/초] tests/e2e/bench_term_files.sh [term|files|all|slow|slowterm|upterm|downterm] [douve-hub 경로] [dist 디렉터리]
#   LINK_RATE를 주면 Hub와 Agent 사이에 그 속도로 줄인 TCP 중계를 끼운다 (느린 서버 사이 링크 흉내).
#   root로 돌릴 때 BENCH_USER를 주면 Agent를 그 계정으로 띄운다 (root Agent는 systemd-run이 필요해서, systemd가 없는
#   컨테이너에서도 재도록). 터미널·파일은 그 계정 것.
set -u
WHICH=${1:-all}
HUB=$(realpath "${2:-build/douve-hub}")
DIST=$(cd "${3:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
HP=18870
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; rm -rf "$DIR"' EXIT
curl -s -o /dev/null "$BASE" && { echo "포트 $HP 사용 중"; exit 1; }
cat > "$DIR/hub.json" <<JSON
{"public_url":"$BASE","cookie_domain":"localhost","database_path":"$DIR/hub.db","listen_port":$HP,"agent_dir":"$DIST"}
JSON
"$HUB" --config "$DIR/hub.json" >"$DIR/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.1; done
read -r CID COSE < <(python3 "$HERE/softkey.py" new "$DIR/key.json")
python3 - "$DIR/hub.db" "$CID" "$COSE" <<'PY'
import hashlib, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1]); now = int(time.time())
db.execute("INSERT INTO users (id, email, created_at, role) VALUES (1, 'bench@example.com', ?, 'admin')", (now,))
db.execute("INSERT INTO passkeys (user_id, credential_id, public_key_cose, name, created_at) VALUES (1, ?, ?, '시험 키', ?)",
           (bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), now))
db.execute("INSERT INTO sessions VALUES (?, 1, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
           (hashlib.sha256(b"bench-session-0123456789abcdefghij").digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
AHUB="http://127.0.0.1:$HP"
if [ -n "${LINK_RATE:-}" ]; then
  node "$HERE/bench/throttle.mjs" $((HP + 1)) "$HP" "$LINK_RATE" &
  AHUB="http://127.0.0.1:$((HP + 1))"
  for _ in $(seq 50); do curl -sf "$AHUB/healthz" >/dev/null && break; sleep 0.1; done
fi
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name bench1 2>/dev/null | awk '{print $NF}')
AS=()
if [ -n "${BENCH_USER:-}" ] && [ "$(id -u)" = 0 ]; then
  chmod 755 "$DIR"; mkdir -p "$DIR/agent" "$DIR/state"; chown "$BENCH_USER" "$DIR/agent" "$DIR/state"
  AS=(setpriv --reuid="$BENCH_USER" --regid="$(id -g "$BENCH_USER")" --init-groups --reset-env)
fi
"${AS[@]}" env HOME="$(getent passwd "${BENCH_USER:-$(id -un)}" | cut -d: -f6)" "$AGENT" join --dir "$DIR/agent" --hub "$AHUB" --token "$TOKEN" >/dev/null 2>&1
"${AS[@]}" env HOME="$(getent passwd "${BENCH_USER:-$(id -un)}" | cut -d: -f6)" STATE_DIRECTORY="$DIR/state" "$AGENT" run --dir "$DIR/agent" >"$DIR/agent.log" 2>&1 &
AGENT_PID=$!
for _ in $(seq 100); do grep -q "터미널 신뢰 목록 갱신" "$DIR/agent.log" && break; sleep 0.1; done
ME=${BENCH_USER:-$(id -un)}
for _ in $(seq 100); do curl -s -H "Cookie: douve_session=bench-session-0123456789abcdefghij" "$BASE/api/nodes/1" | grep -q "\"$ME\"" && break; sleep 0.1; done
UHOME=$(getent passwd "$ME" | cut -d: -f6)
BIG="$UHOME/bench-big-$$.bin"; head -c 104857600 /dev/urandom > "$BIG"; chown "$ME" "$BIG" 2>/dev/null
BASE=$BASE COOKIE="douve_session=bench-session-0123456789abcdefghij" NODE=1 ME=$ME KEY="$DIR/key.json" SOFTKEY="$HERE/softkey.py" \
  BIGFILE="$BIG" HUB_PID=$HUB_PID AGENT_PID=$AGENT_PID node "$HERE/bench/term_files.mjs" "$WHICH"
rc=$?
[ $rc = 0 ] || { tail -5 "$DIR/hub.log"; tail -5 "$DIR/agent.log"; }
rm -f "$BIG" "$UHOME"/bench-up-*.bin
exit $rc
