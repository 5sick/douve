#!/bin/bash
# 입구 두 대 E2E: douve-hub + 입구 Agent 2대(edge1·edge2, TLS 없는 시험 모드) + 입구가 아닌 서버(home) + 가짜 업스트림.
# 확인: 두 입구 모두 전체 라우팅 표를 받는다 → 직통 업스트림은 어느 입구로 와도 된다 →
#   루프백(127.0.0.1) 업스트림은 그 서버의 길이 있는 입구에서만 된다 (입구는 서로 터널을 열지 않고, 터널은 Hub 주소 쪽 입구 하나) →
#   Hub 장애 중에도 두 입구 모두 공개 서비스 유지 → 한 입구를 해제해도 다른 입구는 계속.
# 사용: tests/e2e/multi_edge_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=${1:-build/douve-hub}
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HP=18850; E1=18851; E2=18852; U1=18853; U2=18854; U3=18855
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
for p in $HP $E1 $E2 $U1 $U2 $U3; do ss -ltn | grep -q ":$p " && { echo "포트 $p 사용 중"; exit 1; }; done
# 직통 업스트림용: 이 기계의 루프백이 아닌 주소 (없으면 그 확인은 건너뜀)
LAN=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9.]+$' | grep -v '^127\.' | head -1)

# 가짜 업스트림: 자기 이름과 받은 경로를 JSON으로
cat > "$DIR/up.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
tag = sys.argv[3]
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        b = json.dumps({"tag": tag, "path": self.path}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
HTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PY
python3 "$DIR/up.py" 127.0.0.1 $U1 edge1-local &
python3 "$DIR/up.py" 127.0.0.1 $U2 home-local &
if [ -n "$LAN" ]; then python3 "$DIR/up.py" "$LAN" $U3 home-lan & fi

# 터널 주소는 Hub 주소 쪽 입구 하나 (실제로는 Hub 도메인의 DNS가 가리키는 입구) — 여기서는 edge1
cat > "$DIR/hub.json" <<JSON
{"public_url":"$BASE","cookie_domain":"localhost","database_path":"$DIR/hub.db",
 "listen_port":$HP,"allowed_emails":["test@example.com"],"agent_dir":"$DIST",
 "tunnel_url":"ws://127.0.0.1:$E1/_douve/tunnel"}
JSON
start_hub() { "$HUB" --config "$DIR/hub.json" >>"$DIR/hub.log" 2>&1 & HUB_PID=$!; for _ in $(seq 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.1; done; }
start_hub

python3 - "$DIR/hub.db" <<'PY'
import hashlib, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1]); now = int(time.time())
db.execute("INSERT INTO users (id, email, created_at, role) VALUES (1, 'test@example.com', ?, 'admin')", (now,))
db.execute("INSERT INTO sessions VALUES (?, 1, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
           (hashlib.sha256(b"medge-session-token-0123456789abcdef").digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
SESSION="douve_session=medge-session-token-0123456789abcdef"
post() { curl -s -X POST -H "Cookie: $SESSION" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$2" "$BASE$1"; }
via() { # 입구포트 host path → "코드 tag"
    local code; code=$(curl -s -o "$DIR/body" -w '%{http_code}' -H "Host: $2" "http://127.0.0.1:$1$3")
    echo "$code $(python3 -c "import json; print(json.load(open('$DIR/body')).get('tag',''))" 2>/dev/null)"
}
wait_via() { # 입구포트 host path 기대값 — 기대값이 될 때까지 (최대 5초)
    local r; for _ in $(seq 50); do r=$(via "$1" "$2" "$3"); [ "$r" = "$4" ] && break; sleep 0.1; done; echo "$r"
}
run_agent() { # 이름 → 가입 + 실행 (edge.json이 있으면 입구)
    local name=$1 t; t=$("$HUB" join-token --config "$DIR/hub.json" --name "$name" 2>/dev/null | awk '{print $NF}')
    "$AGENT" join --dir "$DIR/$name" --hub "http://127.0.0.1:$HP" --token "$t" >/dev/null 2>&1 || bad "$name 가입"
    [ -n "${2:-}" ] && echo "{\"http_addr\":\"127.0.0.1:$2\",\"serve_plain\":true}" > "$DIR/$name/edge.json"
    STATE_DIRECTORY="$DIR/state-$name" "$AGENT" run --dir "$DIR/$name" >"$DIR/$name.log" 2>&1 &
    for _ in $(seq 100); do grep -q "Hub 접속 완료" "$DIR/$name.log" && break; sleep 0.1; done
}

echo "[multi_edge_flow]"
run_agent edge1 $E1   # 노드 1
run_agent edge2 $E2   # 노드 2
run_agent home        # 노드 3 (입구 아님)
o1=$(post /api/nodes/edge '{"id":1,"edge":true}'); o2=$(post /api/nodes/edge '{"id":2,"edge":true}')
case "$o1$o2" in *'"ok"'*'"ok"'*) ok "입구 두 대 지정" ;; *) bad "입구 지정 ($o1 $o2)";; esac

post /api/services/create "{\"name\":\"open\",\"host\":\"open.localhost\",\"node_id\":1,\"upstream\":\"127.0.0.1:$U1\",\"auth\":\"public\"}" >/dev/null
post /api/services/create "{\"name\":\"homeapp\",\"host\":\"homeapp.localhost\",\"node_id\":3,\"upstream\":\"127.0.0.1:$U2\",\"auth\":\"public\"}" >/dev/null
[ -n "$LAN" ] && post /api/services/create "{\"name\":\"lan\",\"host\":\"lan.localhost\",\"node_id\":3,\"upstream\":\"$LAN:$U3\",\"auth\":\"public\"}" >/dev/null
post /api/services/create "{\"name\":\"prot\",\"host\":\"prot.localhost\",\"node_id\":1,\"upstream\":\"127.0.0.1:$U1\",\"auth\":\"douve\"}" >/dev/null

for _ in $(seq 50); do grep -q prot.localhost "$DIR/state-edge1/routes.json" 2>/dev/null && grep -q prot.localhost "$DIR/state-edge2/routes.json" 2>/dev/null && break; sleep 0.1; done
grep -q homeapp.localhost "$DIR/state-edge1/routes.json" 2>/dev/null && grep -q homeapp.localhost "$DIR/state-edge2/routes.json" 2>/dev/null \
    && ok "두 입구 모두 전체 라우팅 표를 받음" || bad "라우팅 표"
[ -f "$DIR/state-home/routes.json" ] && bad "입구 아닌 서버에 라우팅 표" || ok "입구 아닌 서버는 라우팅 표 없음"

# 같은 도메인을 두 입구가 모두 받는다 (어느 입구로 갈지는 DNS가 정한다)
r=$(wait_via $E1 open.localhost / "200 edge1-local"); [ "$r" = "200 edge1-local" ] && ok "입구1: 자기 서버의 루프백 서비스" || bad "입구1 open ($r)"
r=$(wait_via $E2 open.localhost / "502 "); [ "${r%% *}" = 502 ] && ok "입구2: 다른 입구 서버의 루프백 서비스는 닿지 않음 (502, 입구끼리는 터널 없음)" || bad "입구2 open ($r)"

if [ -n "$LAN" ]; then
    r=$(wait_via $E1 lan.localhost /a "200 home-lan"); [ "$r" = "200 home-lan" ] && ok "입구1: 직통 업스트림 ($LAN)" || bad "입구1 직통 ($r)"
    r=$(wait_via $E2 lan.localhost /b "200 home-lan"); [ "$r" = "200 home-lan" ] && ok "입구2: 같은 직통 업스트림" || bad "입구2 직통 ($r)"
else
    echo "  skip 직통 업스트림 (루프백이 아닌 주소 없음)"
fi

# 입구가 아닌 서버의 루프백 서비스: 터널은 Hub 주소 쪽 입구(edge1)에만 열린다
for _ in $(seq 100); do grep -q "터널 연결됨" "$DIR/home.log" && break; sleep 0.1; done
grep -q "터널 연결됨" "$DIR/home.log" && ok "home → 입구1 터널" || bad "home 터널 ($(tail -3 "$DIR/home.log"))"
grep -q "터널 연결됨" "$DIR/edge1.log" "$DIR/edge2.log" && bad "입구가 터널을 염" || ok "입구 두 대는 서로 터널을 열지 않음"
r=$(wait_via $E1 homeapp.localhost /t "200 home-local"); [ "$r" = "200 home-local" ] && ok "입구1: 터널로 home 서비스" || bad "입구1 터널 ($r)"
r=$(via $E2 homeapp.localhost /t); [ "${r%% *}" = 502 ] && ok "입구2: home 루프백 서비스는 터널이 없어 502 (알려진 한계)" || bad "입구2 터널 서비스 ($r)"

# 로그인 보호는 두 입구 모두 Hub 로그인으로
for p in $E1 $E2; do
    loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: prot.localhost" "http://127.0.0.1:$p/x")
    case "$loc" in "302 $BASE/login?rd="*) ok "입구($p) 보호 서비스 → Hub 로그인" ;; *) bad "입구($p) 보호 ($loc)";; esac
done

# 정책 변경은 두 입구에 함께 반영
post /api/services/update '{"id":1,"auth":"douve"}' >/dev/null
for _ in $(seq 50); do a=$(via $E1 open.localhost /); b=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: open.localhost" "http://127.0.0.1:$E2/"); [ "${a%% *}" = 302 ] && [ "$b" = 302 ] && break; sleep 0.1; done
[ "${a%% *}" = 302 ] && [ "$b" = 302 ] && ok "정책 변경이 두 입구에 함께 반영" || bad "정책 변경 ($a / $b)"
post /api/services/update '{"id":1,"auth":"public"}' >/dev/null
wait_via $E1 open.localhost / "200 edge1-local" >/dev/null

svc=$(curl -s -H "Cookie: $SESSION" "$BASE/api/services")
echo "$svc" | python3 -c 'import json,sys; d=json.load(sys.stdin); e=d["edges"]; assert len(e)==2 and all(x["connected"] for x in e), e' 2>/dev/null \
    && ok "서비스 화면 API에 입구 두 대" || bad "입구 목록 ($svc)"

# Hub 장애: 두 입구 모두 저장된 표로 공개 서비스 유지
kill $HUB_PID; wait $HUB_PID 2>/dev/null
r=$(via $E1 open.localhost /); [ "$r" = "200 edge1-local" ] && ok "Hub 장애 중 입구1 공개 서비스 유지" || bad "Hub 장애 입구1 ($r)"
if [ -n "$LAN" ]; then
    r=$(via $E2 lan.localhost /); [ "$r" = "200 home-lan" ] && ok "Hub 장애 중 입구2 공개 서비스 유지" || bad "Hub 장애 입구2 ($r)"
fi
r=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: prot.localhost" -H "Cookie: douve_session=another-token-0123456789abcdefghij" "http://127.0.0.1:$E2/x")
[ "$r" = 502 ] && ok "Hub 장애 중 입구2 보호 서비스 차단(fail-closed)" || bad "Hub 장애 보호 ($r)"
start_hub
for n in edge1 edge2; do for _ in $(seq 100); do [ "$(grep -c "Hub 접속 완료" "$DIR/$n.log")" -ge 2 ] && break; sleep 0.1; done; done

# 입구1 해제: 입구1은 받기를 멈추고 입구2는 계속
post /api/nodes/edge '{"id":1,"edge":false}' >/dev/null
for _ in $(seq 50); do r=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: open.localhost" "http://127.0.0.1:$E1/"); [ "$r" = 000 ] && break; sleep 0.1; done
[ "$r" = 000 ] && ok "입구1 해제 시 입구1 수신 중지" || bad "입구1 해제 ($r)"
if [ -n "$LAN" ]; then
    r=$(via $E2 lan.localhost /); [ "$r" = "200 home-lan" ] && ok "입구1 해제 후에도 입구2는 계속" || bad "입구2 계속 ($r)"
fi
# 입구1이 입구가 아니게 되면 그 서버의 루프백 서비스는 이제 터널로 → 입구1(=터널 주소)이 꺼졌으니 닿을 곳이 없음
for _ in $(seq 100); do grep -q "터널" "$DIR/edge1.log" && break; sleep 0.1; done
r=$(via $E2 open.localhost /); [ "${r%% *}" = 502 ] && ok "터널 주소의 입구를 해제하면 터널 서비스는 끊김 (알려진 한계)" || bad "해제 후 터널 서비스 ($r)"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
