#!/bin/bash
# 앱(docker compose)·비밀값 보관함 E2E: douve-hub + douve-agent + 가짜 docker API(컨테이너 라벨) + 실제
# `docker compose config`(없으면 건너뜀) + 소프트웨어 패스키(softkey.py) + 보관함 암호문 도구(vaultbox.py).
# 찾기 → 옮기기(패스키) → 파일·DB에 평문 없음 → 배포(값이 들어감, 임시 파일 지움) → 값 보기(브라우저 키로만)
# → 직접 넣기 → 잘못된 서명·권한 거부 → 감사 로그.
# 사용: tests/e2e/compose_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
REAL_DOCKER=$(command -v docker || true)
if [ -z "$REAL_DOCKER" ] || ! "$REAL_DOCKER" compose version >/dev/null 2>&1; then echo "[compose_flow] docker compose 없음 — 건너뜀"; exit 0; fi
HP=18872
BASE="http://localhost:$HP"
# ENGINE=podman: 같은 흐름을 Podman으로 (가짜 API 소켓을 podman 소켓 자리에, 가짜 명령은 podman. docker를 부르면 실패)
ENGINE=${ENGINE:-docker}
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }

# 앱: compose.yml에 평문(Nextcloud형) + env_file(Hermes형) + .env 치환 + 평문 사본(.bak)
P="$DIR/proj"; mkdir -p "$P" "$DIR/bin" "$DIR/state"
cat > "$P/compose.yml" <<'Y'
services:
  db:
    image: mariadb
    environment:
      MYSQL_ROOT_PASSWORD: rootpw-e2e-1234
      MYSQL_PASSWORD: "dbpw$$e2e"
      MYSQL_USER: nextcloud
  app:
    image: nextcloud
    env_file: app.env
    environment:
      MYSQL_PASSWORD: "dbpw$$e2e"
      INTERP_TOKEN: ${INTERP_TOKEN}
      DATABASE_URL: "mysql://nextcloud:dbpw$$e2e@db:3306/nextcloud"
Y
printf 'OPENROUTER_API_KEY=sk-or-v1-e2e0123456789abcdef0123\nHERMES_TELEGRAM_ENABLED=true\n' > "$P/app.env"
printf 'INTERP_TOKEN=tok_e2e_abcdef123\n' > "$P/.env"
printf 'MYSQL_ROOT_PASSWORD: rootpw-e2e-1234\n' > "$P/compose.yml.bak-1"
chmod 600 "$P/app.env" "$P/.env"
SECRETS="rootpw-e2e-1234 dbpw sk-or-v1-e2e tok_e2e_abc"

# 가짜 docker API (유닉스 소켓): compose 라벨이 붙은 컨테이너 두 개
python3 - "$DIR/docker.sock" "$P" <<'PY' &
import json, os, socketserver, sys
from http.server import BaseHTTPRequestHandler
sock, proj = sys.argv[1], sys.argv[2]
ENVF = os.path.join(os.path.dirname(sock), "container.env")  # 있으면 t1-db-1의 환경변수 (한 줄에 하나)
def c(svc):
    return {"Id": ("d" if svc == "db" else "a") * 16, "Names": [f"/t1-{svc}-1"], "Image": "x", "State": "running", "Status": "Up", "Ports": [],
            "Labels": {"com.docker.compose.project": "t1", "com.docker.compose.project.working_dir": proj,
                       "com.docker.compose.project.config_files": proj + "/compose.yml", "com.docker.compose.service": svc}}
class H(BaseHTTPRequestHandler):
    def address_string(self): return "unix"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/containers/") and self.path.endswith("/json"):
            env = open(ENVF).read().split() if self.path == "/containers/" + "d" * 16 + "/json" and os.path.exists(ENVF) else []
            b = json.dumps({"Config": {"Env": env}}).encode()
        else:
            b = json.dumps([c("db"), c("app")]).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):  # 멈추기·시작 (Podman은 API로 한다): 기록만
        with open(os.path.join(os.path.dirname(sock), "api.calls"), "a") as f: f.write("POST " + self.path + "\n")
        self.send_response(204); self.end_headers()
class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass
if os.path.exists(sock): os.remove(sock)
S(sock, H).serve_forever()
PY
# 가짜 docker CLI: compose config는 진짜로, up -d는 합친 설정을 기록만
cat > "$DIR/bin/docker" <<SH
#!/bin/sh
last=""; for a in "\$@"; do last="\$a"; done
if [ "\$last" = "-d" ]; then
  n=\$#; i=0; args=""
  for a in "\$@"; do i=\$((i+1)); [ \$i -le \$((n-2)) ] && args="\$args '\$a'"; done
  eval "$REAL_DOCKER \$args config --format json" > "$DIR/up.json" 2>&1
  ls "$DIR/state/run" > "$DIR/up.files" 2>/dev/null
  echo "Container t1-db-1 Started"; exit 0
fi
# 다시 시작·최근 로그 (앱 페이지 버튼): 기록하고 정해진 출력
for a in "\$@"; do
  case "\$a" in
    restart) echo "\$*" >> "$DIR/restart.calls"; echo "Container t1-db-1 Restarted"; exit 0;;
    logs) echo "\$*" >> "$DIR/logs.calls"; echo "db-1   | 2026-12-13T00:00:00Z ready for connections"; echo "app-1  | 2026-12-13T00:00:01Z e2e-log-line"; exit 0;;
  esac
done
exec "$REAL_DOCKER" "\$@"
SH
chmod +x "$DIR/bin/docker"
DSOCK="$DIR/docker.sock"; PSOCK=none
if [ "$ENGINE" = podman ]; then
  mv "$DIR/bin/docker" "$DIR/bin/podman"
  printf '#!/bin/sh\necho "docker $*" >> "%s/wrong-engine"\nexit 99\n' "$DIR" > "$DIR/bin/docker"; chmod +x "$DIR/bin/docker"
  DSOCK="$DIR/none.sock"; PSOCK="$DIR/docker.sock"
fi

cat > "$DIR/hub.json" <<JSON
{"public_url":"$BASE","cookie_domain":"localhost","database_path":"$DIR/hub.db",
 "listen_port":$HP,"allowed_emails":["test@example.com"],"agent_dir":"$DIST"}
JSON
"$HUB" --config "$DIR/hub.json" >"$DIR/hub.log" 2>&1 &
for _ in $(seq 50); do curl -sf "$BASE/healthz" >/dev/null && break; sleep 0.1; done
read -r CID COSE < <(python3 "$HERE/softkey.py" new "$DIR/key.json")
python3 - "$DIR/hub.db" "$CID" "$COSE" <<'PY'
import hashlib, sqlite3, sys, time
db = sqlite3.connect(sys.argv[1]); now = int(time.time())
db.execute("INSERT INTO users (id, email, created_at, role) VALUES (1, 'test@example.com', ?, 'admin')", (now,))
db.execute("INSERT INTO users (id, email, created_at, role, allowed) VALUES (2, 'op@example.com', ?, 'operator', 1)", (now,))
db.execute("INSERT INTO user_grants (user_id, kind, target_id) VALUES (2, 'node', 1)")  # 이 서버의 운영자
db.execute("INSERT INTO passkeys (user_id, credential_id, public_key_cose, name, created_at) VALUES (1, ?, ?, '시험 키', ?)",
           (bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), now))
for uid, tok in ((1, b"compose-admin-session-0123456789abcd"), (2, b"compose-oper-session-0123456789abcde")):
    db.execute("INSERT INTO sessions VALUES (?, ?, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
               (hashlib.sha256(tok).digest(), uid, now, now, now + 3600, now + 7200, now))
db.commit()
PY
ADMIN="douve_session=compose-admin-session-0123456789abcd"
OPER="douve_session=compose-oper-session-0123456789abcde"
# 응답 JSON의 \uXXXX를 한글로 (문구 비교용)
unesc() { python3 -c 'import json,sys; t=sys.stdin.read()
try: print(json.dumps(json.loads(t), ensure_ascii=False, separators=(",", ":")))
except ValueError: print(t)'; }
post() { curl -s -X POST -H "Cookie: $1" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$3" "$BASE$2" | unesc; }
get() { curl -s -H "Cookie: $ADMIN" "$BASE$1" | unesc; }
sign() { python3 "$HERE/softkey.py" sign "$DIR/key.json" "$BASE" localhost; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
action() { # 요청 JSON → 결과 JSON (패스키 서명 → Hub → Agent)
    local opts cred rid st
    opts=$(post "$ADMIN" /api/compose/action/options "$1")
    cred=$(echo "$opts" | sign) || { echo "$opts"; return; }
    rid=$(post "$ADMIN" /api/compose/action "{\"pending\":\"$(echo "$opts" | jq_ 'd["pending"]')\",\"credential\":$cred}" | jq_ 'd.get("rid") or d')
    echo "$rid" > "$DIR/last.rid"  # 결과를 다시 내주는지 볼 때
    for _ in $(seq 150); do st=$(get "/api/compose/action/status?rid=$rid"); case "$st" in *'"done":true'*) echo "$st"; return;; esac; sleep 0.1; done
    echo "시간 초과 $rid $st"
}
no_plain_in() { # 파일들에 평문 비밀값이 없는가
    for s in $SECRETS; do grep -qs -- "$s" "$@" && { echo "$s"; return 1; }; done; return 0
}

echo "[compose_flow] ($ENGINE)"
A="$DIR/agent"
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name box1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$A" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1 || bad "join"
PATH="$DIR/bin:$PATH" DOUVE_TEST_APPS=1 DOUVE_TEST_DOCKER_SOCKET="$DSOCK" DOUVE_TEST_PODMAN_SOCKET="$PSOCK" STATE_DIRECTORY="$DIR/state" \
    "$AGENT" run --dir "$A" >"$DIR/agent.log" 2>&1 &
for _ in $(seq 50); do grep -q "Hub 접속 완료" "$DIR/agent.log" && break; sleep 0.1; done
for _ in $(seq 50); do grep -q "터미널 신뢰 목록 갱신" "$DIR/agent.log" && break; sleep 0.1; done

out=$(post "$ADMIN" /api/compose/scan '{"node_id":1}')
case "$out" in *'"ok"'*) ok "찾기 요청" ;; *) bad "찾기 요청 ($out)";; esac
for _ in $(seq 100); do [ "$(get /api/compose | jq_ 'len(d["nodes"][0]["apps"])')" = 1 ] && break; sleep 0.1; done
C=$(get /api/compose)
[ "$(echo "$C" | jq_ 'd["nodes"][0]["apps"][0]["name"]')" = t1 ] && ok "compose 앱 찾음 (라벨)" || bad "앱 ($C)"
keys=$(echo "$C" | jq_ '",".join(sorted(f["key"] for f in d["nodes"][0]["apps"][0]["findings"] if not f["managed"]))')
[ "$keys" = "DATABASE_URL,INTERP_TOKEN,MYSQL_PASSWORD,MYSQL_ROOT_PASSWORD,OPENROUTER_API_KEY" ] && ok "평문 비밀값 5개 (compose·env_file·.env 치환·URL 안 비밀번호)" || bad "찾은 키 ($keys)"
u=$(echo "$C" | jq_ '[f for f in d["nodes"][0]["apps"][0]["findings"] if f["key"]=="DATABASE_URL"][0]')
case "$u" in *"'name': 't1.mysql_password'"*"'preview': 'mysql://nextcloud:••••@db:3306/nextcloud'"*) ok "URL 안 비밀번호: 같은 값은 같은 이름, 미리보기는 가림" ;; *) bad "URL ($u)";; esac
echo "$C" | jq_ '[f for f in d["nodes"][0]["apps"][0]["findings"] if f["key"]=="MYSQL_ROOT_PASSWORD"][0]["copies"]' | grep -q 'compose.yml.bak-1' \
    && ok "평문 사본(.bak) 알림" || bad "사본"
PUB=$(echo "$C" | jq_ 'd["nodes"][0]["vault_pubkey"]')
[ ${#PUB} = 43 ] && ok "보관함 공개키 보고" || bad "공개키 ($PUB)"
sqlite3 "$DIR/hub.db" .dump > "$DIR/dump1.sql"
w=$(no_plain_in "$DIR/dump1.sql") && ok "Hub DB에 평문 없음 (가린 미리보기만)" || bad "DB에 평문 $w"

out=$(post "$OPER" /api/compose/action/options '{"node_id":1,"op":"import","project":"t1"}')
case "$out" in *'권한'*) ok "운영자는 옮기기 불가 (관리자만)" ;; *) bad "운영자 ($out)";; esac
out=$(post "$ADMIN" /api/compose/action/options '{"node_id":1,"op":"import","project":"../x"}')
case "$out" in *error*) ok "잘못된 앱 이름 거부" ;; *) bad "앱 이름 ($out)";; esac
# 다른 앱용 서명으로 옮기기 → Hub가 거부
opts=$(post "$ADMIN" /api/compose/action/options '{"node_id":1,"op":"import","project":"t1"}')
other=$(post "$ADMIN" /api/compose/action/options '{"node_id":1,"op":"deploy","project":"t1"}')
cred=$(echo "$other" | sign)
out=$(post "$ADMIN" /api/compose/action "{\"pending\":\"$(echo "$opts" | jq_ 'd["pending"]')\",\"credential\":$cred}")
case "$out" in *'"rid"'*) bad "다른 작업 서명 통과 ($out)" ;; *) ok "다른 작업용 서명은 거부" ;; esac
grep -q 'rootpw-e2e-1234' "$P/compose.yml" && ok "거부된 요청으로 바뀐 것 없음" || bad "파일이 바뀜"

st=$(action '{"node_id":1,"op":"import","project":"t1"}')
case "$st" in *'"ok":true'*) ok "패스키로 승인 → 보관함으로 옮김" ;; *) bad "옮기기 ($st)";; esac
[ "$(echo "$st" | jq_ 'len(d["result"]["secrets"])')" = 4 ] && ok "값 4개 보관 (URL은 MYSQL_PASSWORD와 같은 값)" || bad "보관 개수"
grep -q 'DATABASE_URL: "mysql://nextcloud:{{douve:t1.mysql_password}}@db:3306/nextcloud"' "$P/compose.yml" && ok "URL은 비밀번호 자리만 {{douve:이름}}" || bad "URL 바꾸기 ($(grep DATABASE_URL "$P/compose.yml"))"
w=$(no_plain_in "$P/compose.yml" "$P/app.env" "$P/.env") && ok "설정 파일에서 평문 사라짐" || bad "파일에 평문 $w"
grep -q 'MYSQL_ROOT_PASSWORD: douve:t1.mysql_root_password' "$P/compose.yml" && grep -q '^OPENROUTER_API_KEY=douve:t1.openrouter_api_key' "$P/app.env" \
    && ok "파일에는 douve:이름" || bad "참조 ($(cat "$P/compose.yml" "$P/app.env"))"
[ "$(stat -c %a "$P/app.env")" = 600 ] && ok "파일 권한 유지" || bad "권한 $(stat -c %a "$P/app.env")"
grep -q 'rootpw-e2e-1234' "$P/compose.yml.bak-1" && ok "사본은 사람이 지우도록 그대로 (결과에 표시)" || bad "사본"
grep -q "앱 작업.*op=app_import.*by=test@example.com" "$DIR/agent.log" && ok "Agent 기록에 승인한 사람" || bad "Agent 기록"
sqlite3 "$DIR/hub.db" .dump > "$DIR/dump2.sql"
w=$(no_plain_in "$DIR/dump2.sql") && ok "보관 뒤에도 Hub DB에 평문 없음 (암호문만)" || bad "DB에 평문 $w"
[ "$(sqlite3 "$DIR/hub.db" "SELECT count(*) FROM secrets WHERE node_id=1 AND pubkey='$PUB'")" = 4 ] && ok "secrets 4개 (보관함 키 기록)" || bad "secrets"
for _ in $(seq 50); do [ "$(get /api/compose | jq_ 'all(f["managed"] for f in d["nodes"][0]["apps"][0]["findings"])')" = True ] && break; sleep 0.1; done
[ "$(get /api/compose | jq_ 'all(f["managed"] for f in d["nodes"][0]["apps"][0]["findings"])')" = True ] && ok "다시 찾으면 모두 보관함 값" || bad "다시 찾기"

st=$(action '{"node_id":1,"op":"deploy","project":"t1"}')
case "$st" in *'"ok":true'*) ok "배포 (패스키 승인)" ;; *) bad "배포 ($st)";; esac
env_of() { jq_ "d['services']['$1']['environment']['$2'].replace('\$\$','\$')" < "$DIR/up.json"; }
[ "$(env_of db MYSQL_ROOT_PASSWORD)" = rootpw-e2e-1234 ] && [ "$(env_of app MYSQL_PASSWORD)" = 'dbpw$e2e' ] \
  && [ "$(env_of app OPENROUTER_API_KEY)" = sk-or-v1-e2e0123456789abcdef0123 ] && [ "$(env_of app INTERP_TOKEN)" = tok_e2e_abcdef123 ] \
  && [ "$(env_of app DATABASE_URL)" = 'mysql://nextcloud:dbpw$e2e@db:3306/nextcloud' ] \
  && ok "compose up에 보관함 값이 들어감 (\$ 포함, URL 안 포함)" || bad "배포 값 ($(cat "$DIR/up.json" | head -c 600))"
grep -q '^override-' "$DIR/up.files" && [ -z "$(ls "$DIR/state/run")" ] && ok "덮어쓰기 파일은 실행 중에만 있고 지워짐" || bad "덮어쓰기 파일 ($(cat "$DIR/up.files"; ls "$DIR/state/run"))"

# 값 보기: 브라우저 임시 키로만 풀린다
read -r EPRIV EPUB < <(python3 "$HERE/vaultbox.py" keygen)
st=$(action "{\"node_id\":1,\"op\":\"reveal\",\"name\":\"t1.openrouter_api_key\",\"epk\":\"$EPUB\"}")
box=$(echo "$st" | jq_ 'd["result"]["box"]')
val=$(python3 "$HERE/vaultbox.py" open "$EPRIV" 'douve-reveal:v1\n1\nt1.openrouter_api_key' "$box" 2>/dev/null)
[ "$val" = sk-or-v1-e2e0123456789abcdef0123 ] && ok "값 보기 → 브라우저 키로 풀림" || bad "값 보기 ($st)"
grep -q 'sk-or-v1-e2e' "$DIR/hub.log" && bad "Hub 로그에 평문" || ok "Hub 로그에 평문 없음"
st2=$(get "/api/compose/action/status?rid=$(cat "$DIR/last.rid")")
case "$st2" in *box*) bad "값 보기 결과를 다시 내줌" ;; *) ok "값 보기 결과는 한 번만" ;; esac

# 앱 다시 시작·최근 로그 (앱 페이지 버튼): 관리자의 패스키 서명, 정해진 명령만
# 그 서버 운영자도 요청할 수 있다 (12-13): 권한 검사는 통과하고, 패스키가 없어 서명 단계에서 멈춤
out=$(post "$OPER" /api/compose/action/options '{"node_id":1,"op":"restart","project":"t1"}')
case "$out" in *passkey_required*) ok "서버 운영자도 다시 시작 요청 (패스키 서명 필요)" ;; *) bad "운영자 다시 시작 ($out)";; esac
oc=$(curl -s -H "Cookie: $OPER" "$BASE/api/compose" | jq_ '(d["manage"], len(d["nodes"]), sum(len(a["findings"]) for n in d["nodes"] for a in n["apps"]), sum(len(n["secrets"]) for n in d["nodes"]))')
[ "$oc" = "(False, 1, 0, 0)" ] && ok "운영자 앱 목록: 비밀값·보관함 없이" || bad "운영자 앱 목록 ($oc)"
opts=$(post "$ADMIN" /api/compose/action/options '{"node_id":1,"op":"logs","project":"t1"}')
other=$(post "$ADMIN" /api/compose/action/options '{"node_id":1,"op":"restart","project":"t1"}')
cred=$(echo "$other" | sign)
out=$(post "$ADMIN" /api/compose/action "{\"pending\":\"$(echo "$opts" | jq_ 'd["pending"]')\",\"credential\":$cred}")
case "$out" in *'"rid"'*) bad "다시 시작 서명으로 로그 읽기 ($out)" ;; *) ok "다시 시작용 서명으로 로그는 못 읽음" ;; esac
[ ! -s "$DIR/logs.calls" ] && ok "거부된 요청으로 로그 명령 안 부름" || bad "로그 명령을 부름"
st=$(action '{"node_id":1,"op":"restart","project":"t1"}')
case "$st" in *'"ok":true'*) ok "다시 시작 (패스키 승인)" ;; *) bad "다시 시작 ($st)";; esac
grep -q 'compose.* restart$' "$DIR/restart.calls" && ok "compose restart 실행" || bad "다시 시작 명령 ($(cat "$DIR/restart.calls" 2>/dev/null))"
grep -q "앱 작업.*op=app_restart.*by=test@example.com" "$DIR/agent.log" && ok "Agent 기록에 다시 시작한 사람" || bad "Agent 기록 (다시 시작)"
st=$(action '{"node_id":1,"op":"logs","project":"t1"}')
case "$st" in *'"ok":true'*'e2e-log-line'*|*'e2e-log-line'*'"ok":true'*) ok "최근 로그 (패스키 승인)" ;; *) bad "로그 ($st)";; esac
grep -q 'compose.* logs --no-color --timestamps --tail 200$' "$DIR/logs.calls" && ok "compose logs --tail 200" || bad "로그 명령 ($(cat "$DIR/logs.calls" 2>/dev/null))"
st2=$(get "/api/compose/action/status?rid=$(cat "$DIR/last.rid")")
case "$st2" in *e2e-log-line*) bad "로그 결과를 다시 내줌" ;; *) ok "로그 결과는 한 번만" ;; esac
grep -q 'e2e-log-line' "$DIR/hub.log" && bad "Hub 로그에 앱 로그 내용" || ok "Hub 로그에 앱 로그 내용 없음"

# 직접 넣기: 브라우저(여기서는 vaultbox.py)가 암호화 → 배포에 들어감
box=$(python3 "$HERE/vaultbox.py" seal "$PUB" 'douve-secret:v1\n1\nt1.interp_token' 'new-token-from-ui')
out=$(post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"t1.interp_token\",\"box\":\"$box\",\"pubkey\":\"$PUB\",\"note\":\"교체\"}")
case "$out" in *'"id"'*) ok "값 바꾸기 (브라우저에서 암호화)" ;; *) bad "값 넣기 ($out)";; esac
out=$(post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"Bad Name\",\"box\":\"$box\",\"pubkey\":\"$PUB\"}")
case "$out" in *error*) ok "잘못된 이름 거부" ;; *) bad "이름 ($out)";; esac
out=$(post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"x\",\"box\":\"$box\",\"pubkey\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\"}")
case "$out" in *'보관함 키'*) ok "다른 보관함 키로 만든 값 거부" ;; *) bad "공개키 ($out)";; esac
# 다른 이름으로 암호화한 값을 바꿔 넣으면 배포에서 풀리지 않는다 (AAD)
box2=$(python3 "$HERE/vaultbox.py" seal "$PUB" 'douve-secret:v1\n1\nother' 'x')
post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"t1.mysql_password\",\"box\":\"$box2\",\"pubkey\":\"$PUB\"}" >/dev/null
st=$(action '{"node_id":1,"op":"deploy","project":"t1"}')
case "$st" in *'복호화 실패'*'"ok":false'*) ok "다른 이름의 암호문으로 바꿔치기 → 배포 거부" ;; *) bad "바꿔치기 ($st)";; esac
box3=$(python3 "$HERE/vaultbox.py" seal "$PUB" 'douve-secret:v1\n1\nt1.mysql_password' 'dbpw$e2e')
post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"t1.mysql_password\",\"box\":\"$box3\",\"pubkey\":\"$PUB\"}" >/dev/null
st=$(action '{"node_id":1,"op":"deploy","project":"t1"}')
[ "$(env_of app INTERP_TOKEN)" = new-token-from-ui ] && ok "바꾼 값으로 다시 배포" || bad "다시 배포 ($st)"
id=$(sqlite3 "$DIR/hub.db" "SELECT id FROM secrets WHERE name='t1.interp_token'")
out=$(post "$ADMIN" /api/vault/delete "{\"id\":$id}")
st=$(action '{"node_id":1,"op":"deploy","project":"t1"}')
case "$st" in *'보관함에 없는 값: t1.interp_token'*) ok "지운 값을 쓰는 앱은 배포 거부 (이름 알려 줌)" ;; *) bad "없는 값 ($st)";; esac
[ "$(get /api/compose | jq_ 'd["nodes"][0]["missing"]')" = "['t1.interp_token']" ] && ok "화면에 '보관함에 없음' 표시용 목록" || bad "missing"
[ "$(get /api/compose | jq_ 'd["nodes"][0]["missing_by"]')" = "{'t1.interp_token': ['t1']}" ] && ok "값 넣는 창: 그 이름을 기다리는 앱" || bad "missing_by"

# Douve 없이 docker compose up을 한 상태: 컨테이너에 값 대신 douve:이름 → 화면·알림
printf 'MYSQL_ROOT_PASSWORD=douve:t1.mysql_root_password\nPATH=/usr/bin\nREAL=plain-should-not-leave\n' > "$DIR/container.env"
for _ in $(seq 150); do [ "$(get /api/compose | jq_ 'len(d["nodes"][0]["apps"][0].get("unfilled",[]))')" = 1 ] && break; sleep 0.5; done
u=$(get /api/compose | jq_ 'd["nodes"][0]["apps"][0].get("unfilled")')
[ "$u" = "[{'container': 't1-db-1', 'keys': ['MYSQL_ROOT_PASSWORD']}]" ] && ok "보관함 값 없이 실행 중인 컨테이너 감지 (변수 이름만)" || bad "감지 ($u)"
grep -q 'plain-should-not-leave' "$DIR/hub.log" || [ -n "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM nodes WHERE inventory LIKE '%plain-should-not-leave%'")" ] \
    && bad "컨테이너의 다른 환경변수 값이 Hub로 감" || ok "다른 환경변수 값은 Hub로 가지 않음"
for _ in $(seq 120); do [ -n "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM alerts WHERE rule='unfilled:t1-db-1' AND resolved_at IS NULL")" ] && break; sleep 1; done
[ -n "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM alerts WHERE rule='unfilled:t1-db-1' AND resolved_at IS NULL")" ] && ok "알림 열림 (unfilled:t1-db-1)" || bad "알림 ($(sqlite3 "$DIR/hub.db" "SELECT rule FROM alerts"))"
# 서버 터미널에서: sudo douve-agent deploy t1 (데몬 → Hub에서 암호문). 앞에서 지운 값을 다시 넣고.
box=$(python3 "$HERE/vaultbox.py" seal "$PUB" 'douve-secret:v1\n1\nt1.interp_token' 'tok_e2e_abcdef123')
post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"t1.interp_token\",\"box\":\"$box\",\"pubkey\":\"$PUB\"}" >/dev/null
rm -f "$DIR/up.json"
out=$(PATH="$DIR/bin:$PATH" DOUVE_TEST_DOCKER_SOCKET="$DSOCK" DOUVE_TEST_PODMAN_SOCKET="$PSOCK" STATE_DIRECTORY="$DIR/state" DOUVE_TEST_APPS=1 "$AGENT" deploy --dir "$A" t1 2>&1)
case "$out" in *'배포했습니다: t1'*) ok "douve-agent deploy (서버 터미널)" ;; *) bad "deploy CLI ($out)";; esac
[ "$(env_of db MYSQL_ROOT_PASSWORD)" = rootpw-e2e-1234 ] && ok "CLI 배포에도 보관함 값" || bad "CLI 배포 값"
out=$("$AGENT" deploy --dir "$A" '../x' 2>&1)
case "$out" in *'사용'*) ok "CLI: 잘못된 앱 이름 거부" ;; *) bad "CLI 이름 ($out)";; esac
# 알림 끄기: 운영자는 못 함 / "일부러 꺼 둠" → 조용히 닫힘, 정상이 되면 저절로 풀림 ("해소" 알림 없음)
out=$(post "$OPER" /api/alerts/mute '{"node_id":1,"rule":"unfilled:t1-db-1","mode":"paused"}')
case "$out" in *'권한'*) ok "운영자는 알림 끄기 불가" ;; *) bad "운영자 끄기 ($out)";; esac
out=$(post "$ADMIN" /api/alerts/mute '{"node_id":1,"rule":"offline","mode":"forever"}')
case "$out" in *error*) ok "응답 없음 알림은 끌 수 없음" ;; *) bad "offline 끄기 ($out)";; esac
out=$(post "$ADMIN" /api/alerts/mute '{"node_id":1,"rule":"unfilled:t1-db-1","mode":"paused"}')
case "$out" in *'"ok":true'*) ok "일부러 꺼 둠" ;; *) bad "끄기 ($out)";; esac
[ -z "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM alerts WHERE rule='unfilled:t1-db-1' AND resolved_at IS NULL")" ] && ok "열린 알림은 바로 닫힘" || bad "안 닫힘"
[ "$(get /api/nodes | jq_ 'len(d["mutes"])')" = 1 ] && ok "꺼 둔 알림 목록" || bad "목록"
sleep 70  # 다음 판단 (1분)에도 다시 열리지 않는다
[ -z "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM alerts WHERE rule='unfilled:t1-db-1' AND resolved_at IS NULL")" ] && ok "꺼 둔 동안 다시 열리지 않음" || bad "다시 열림"
rm -f "$DIR/container.env"
for _ in $(seq 150); do [ "$(get /api/nodes | jq_ 'len(d["mutes"])')" = 0 ] && break; sleep 1; done
[ "$(get /api/nodes | jq_ 'len(d["mutes"])')" = 0 ] && ok "정상이 되면 '일부러 꺼 둠'이 저절로 풀림" || bad "자동 해제"
grep -q '해소: 보관함 값 없이' "$DIR/hub.log" && bad "끈 알림의 해소 알림이 나감" || ok "끈 알림은 해소 알림도 보내지 않음"
out=$(post "$ADMIN" /api/alerts/mute '{"node_id":1,"rule":"unit:fwupd-refresh.service","mode":"forever"}')
out2=$(post "$ADMIN" /api/alerts/unmute '{"node_id":1,"rule":"unit:fwupd-refresh.service"}')
case "$out$out2" in *'"ok":true'*'"ok":true'*) ok "계속 끄기·다시 켜기" ;; *) bad "끄기·켜기 ($out $out2)";; esac

ev=$(sqlite3 "$DIR/hub.db" "SELECT group_concat(event, ',') FROM (SELECT DISTINCT event FROM audit_log WHERE event LIKE 'app%' OR event LIKE 'vault%' OR event LIKE 'secret%' ORDER BY event)")
ev2=$(sqlite3 "$DIR/hub.db" "SELECT group_concat(DISTINCT event) FROM audit_log WHERE event LIKE 'alert_%'")
case "$ev2" in *alert_muted*alert_unmuted*|*alert_unmuted*alert_muted*) ok "알림 끄기 감사 로그" ;; *) bad "알림 감사 ($ev2)";; esac
case "$ev" in *app_action_requested*app_deploy*app_deploy_cli*app_deploy_failed*app_import*app_logs*app_restart*secret_reveal*vault_delete*vault_put*) ok "감사 로그 ($ev)" ;; *) bad "감사 로그 ($ev)";; esac

# 화면 (Chromium): 앱·보관함 표시, 브라우저 암호화가 Agent·다른 구현과 같은 형식
if [ -d "$HERE/browser/node_modules/playwright" ]; then
    out=$(cd "$HERE/browser" && BASE=$BASE SESSION=$ADMIN PUB=$PUB VAULT_KEY="$DIR/state/vault.key" VAULTBOX="$HERE/vaultbox.py" \
          KEY="$DIR/key.json" CALLS="$DIR" \
          SHOT=${SHOT:-} node compose_flow.mjs 2>&1)
    rc=$?
    echo "$out"
    PASS=$((PASS + $(echo "$out" | grep -c '^  ok'))); FAIL=$((FAIL + $(echo "$out" | grep -c '^  FAIL')))
    [ "$rc" = 0 ] || { echo "  FAIL 브라우저 시험 종료 코드 $rc (위 실패 또는 중간에 끝남)"; FAIL=$((FAIL+1)); }
fi

[ ! -s "$DIR/wrong-engine" ] && ok "엔진 명령: $ENGINE만 부름" || bad "다른 엔진 명령을 부름: $(head -3 "$DIR/wrong-engine")"
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
