#!/bin/bash
# 계정(rootless) Podman 앱 E2E: douve-hub + douve-agent(현재 계정, root 아님) + 가짜 Podman API 소켓(계정 런타임 폴더 자리)
# + 가짜 podman 명령(compose config는 진짜 docker compose로) + 소프트웨어 패스키.
# 찾기(계정 표시·이름 접두어) → 옮기기(계정 서명만, 파일은 계정 권한으로) → 배포(덮어쓰기 파일은 /run/user/<uid>/douve,
# 끝나면 지움) → 남의 보관함 이름을 적으면 배포 거부 → 계정 앱 백업(서버 경로 거부, podman cp).
# root Agent의 systemd-run --machine=<계정>@ --user 경로는 여기서 돌지 않는다 (단위 시험 TestUserCommandAsRoot, docs/podman.md).
# 사용: tests/e2e/podman_user_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
REAL_DOCKER=$(command -v docker || true)
if [ -z "$REAL_DOCKER" ] || ! "$REAL_DOCKER" compose version >/dev/null 2>&1; then echo "[podman_user_flow] docker compose 없음 — 건너뜀"; exit 0; fi
[ "$(id -u)" = 0 ] && { echo "[podman_user_flow] root에서는 돌리지 않는다 (계정 = 자기 자신으로 시험)"; exit 0; }
ME=$(id -un); MYUID=$(id -u)
[ -d "/run/user/$MYUID" ] || { echo "[podman_user_flow] /run/user/$MYUID 없음 — 건너뜀"; exit 0; }
HP=18873
BASE="http://localhost:$HP"
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"; rm -f /run/user/'"$MYUID"'/douve/override-*.json.e2e' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }

P="$DIR/proj"; mkdir -p "$P" "$DIR/bin" "$DIR/state" "$DIR/run/$MYUID/podman"
cat > "$P/compose.yml" <<'Y'
services:
  db:
    image: mariadb
    environment:
      MYSQL_ROOT_PASSWORD: rootpw-user-1234
      MYSQL_USER: blog
Y
chmod 640 "$P/compose.yml"
Q="$DIR/quad"; mkdir -p "$Q" "$DIR/secrets"
printf '[Container]\nImage=docker.io/library/nginx\nEnvironment=WEB_USER=web "WEB_API_TOKEN=tok-quadlet-abcdef123456"\n\n[Install]\nWantedBy=default.target\n' > "$Q/web.container"
chmod 600 "$Q/web.container"

# 가짜 Podman API: 계정 런타임 폴더의 소켓 (컨테이너 하나, compose 라벨)
python3 - "$DIR/run/$MYUID/podman/podman.sock" "$P" <<'PY' &
import json, os, socketserver, sys
from http.server import BaseHTTPRequestHandler
sock, proj = sys.argv[1], sys.argv[2]
C = [{"Id": "e" * 16, "Names": ["blog-db-1"], "Image": "mariadb", "State": "running", "Status": "Up", "Ports": [],
      "Labels": {"com.docker.compose.project": "blog", "com.docker.compose.service": "db",
                 "com.docker.compose.project.working_dir": proj, "com.docker.compose.project.config_files": proj + "/compose.yml"}},
     {"Id": "f" * 16, "Names": ["systemd-web"], "Image": "nginx", "State": "running", "Status": "Up", "Ports": [],
      "Labels": {"PODMAN_SYSTEMD_UNIT": "web.service"}}]
class H(BaseHTTPRequestHandler):
    def address_string(self): return "unix"
    def log_message(self, *a): pass
    def do_GET(self):
        b = json.dumps({"Config": {"Env": []}} if self.path.startswith("/containers/e") else C).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):  # 멈추기·시작 (Podman은 API로 한다): 기록만
        with open(os.path.join(os.path.dirname(sock), "api.calls"), "a") as f: f.write("POST " + self.path + "\n")
        self.send_response(204); self.end_headers()
class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass
if os.path.exists(sock): os.remove(sock)
S(sock, H).serve_forever()
PY
# 가짜 podman: compose config는 진짜 docker compose로, up -d는 덮어쓰기 파일 위치·내용·주인을 기록만
VOL="$DIR/vol"; mkdir -p "$VOL"; echo "blog data v1" > "$VOL/data.txt"
cat > "$DIR/bin/podman" <<SH
#!/bin/sh
echo "\$*" >> "$DIR/podman.calls"
VOL="$VOL"
case "\$1" in
cp)
  if [ "\$2" = -a ]; then t=\$(mktemp -d); tar -xf - -C "\$t" || exit 1; [ -d "\$t/data" ] && cp -a "\$t/data/." "\$VOL/"; rm -rf "\$t"; exit 0; fi
  p="\${2#*:}"; f="\$VOL\${p#/data}"; tar -C "\$(dirname "\$f")" -cf - "\$(basename "\$f")"; exit \$?;;
stop|start|restart|exec) exit 0;;
secret) [ "\$2" = create ] && [ "\$3" = --replace ] && [ "\$5" = - ] && cat > "$DIR/secrets/\$4"; exit \$?;;
inspect) echo '[{"Type":"volume","Name":"blog_data","Source":"'"\$VOL"'","Destination":"/data"}]'; exit 0;;
esac
last=""; for a in "\$@"; do last="\$a"; done
[ "\$1" = compose ] && [ "\$last" = restart ] && { echo "Container blog-db-1 Restarted"; exit 0; }
[ "\$1" = compose ] && for a in "\$@"; do [ "\$a" = logs ] && { echo "db-1  | 2026-12-13T00:00:00Z blog-log-line"; exit 0; }; done
if [ "\$last" = "-d" ]; then
  prev=""; for a in "\$@"; do [ "\$prev" = "-f" ] && case "\$a" in */override-*.json) echo "\$a" > "$DIR/up.override"; cp "\$a" "$DIR/up.json"; stat -c '%U %a' "\$a" > "$DIR/up.stat";; esac; prev="\$a"; done
  echo "Container blog-db-1 Started"; exit 0
fi
shift  # compose
exec "$REAL_DOCKER" compose "\$@"
SH
chmod +x "$DIR/bin/podman"
printf '#!/bin/sh\necho "docker $*" >> "%s/wrong-engine"\nexit 99\n' "$DIR" > "$DIR/bin/docker"; chmod +x "$DIR/bin/docker"
cat > "$DIR/bin/systemctl" <<SH
#!/bin/sh
echo "\$*" >> "$DIR/systemctl.calls"
case "\$*" in "--user show -p SourcePath --value web.service") echo "$Q/web.container";; esac
exit 0
SH
chmod +x "$DIR/bin/systemctl"
cat > "$DIR/bin/journalctl" <<SH
#!/bin/sh
echo "\$*" >> "$DIR/journalctl.calls"
echo "2026-12-13T00:00:00+0000 host web[1]: web-log-line"
SH
chmod +x "$DIR/bin/journalctl"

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
db.execute("INSERT INTO passkeys (user_id, credential_id, public_key_cose, name, created_at) VALUES (1, ?, ?, '시험 키', ?)",
           (bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), now))
db.execute("INSERT INTO sessions VALUES (?, 1, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
           (hashlib.sha256(b"puser-admin-session-0123456789abcdef").digest(), now, now, now + 3600, now + 7200, now))
db.commit()
PY
ADMIN="douve_session=puser-admin-session-0123456789abcdef"
unesc() { python3 -c 'import json,sys; t=sys.stdin.read()
try: print(json.dumps(json.loads(t), ensure_ascii=False, separators=(",", ":")))
except ValueError: print(t)'; }
post() { curl -s -X POST -H "Cookie: $1" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$3" "$BASE$2" | unesc; }
get() { curl -s -H "Cookie: $ADMIN" "$BASE$1" | unesc; }
sign() { python3 "$HERE/softkey.py" sign "$DIR/key.json" "$BASE" localhost; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
action() {
    local opts cred rid st
    opts=$(post "$ADMIN" /api/compose/action/options "$1")
    cred=$(echo "$opts" | sign) || { echo "$opts"; return; }
    rid=$(post "$ADMIN" /api/compose/action "{\"pending\":\"$(echo "$opts" | jq_ 'd["pending"]')\",\"credential\":$cred}" | jq_ 'd.get("rid") or d')
    for _ in $(seq 150); do st=$(get "/api/compose/action/status?rid=$rid"); case "$st" in *'"done":true'*) echo "$st"; return;; esac; sleep 0.1; done
    echo "시간 초과 $rid $st"
}

echo "[podman_user_flow] (계정 $ME)"
A="$DIR/agent"
TOKEN=$("$HUB" join-token --config "$DIR/hub.json" --name box1 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$A" --hub "http://127.0.0.1:$HP" --token "$TOKEN" >/dev/null 2>&1 || bad "join"
PATH="$DIR/bin:$PATH" DOUVE_TEST_APPS=1 DOUVE_TEST_DOCKER_SOCKET="$DIR/none.sock" DOUVE_TEST_PODMAN_SOCKET=none \
    DOUVE_TEST_RUN_USER="$DIR/run" STATE_DIRECTORY="$DIR/state" "$AGENT" run --dir "$A" >"$DIR/agent.log" 2>&1 &
for _ in $(seq 50); do grep -q "터미널 신뢰 목록 갱신" "$DIR/agent.log" && break; sleep 0.1; done

# 서버 화면: 컨테이너에 계정
for _ in $(seq 100); do get /api/nodes/1 | grep -q '"owner":"'"$ME"'"' && break; sleep 0.2; done
get /api/nodes/1 | grep -q '"podman_users":\["'"$ME"'"\]' && ok "서버 화면: 계정 Podman 컨테이너 ($ME)" || bad "인벤토리 ($(get /api/nodes/1 | head -c 400))"

post "$ADMIN" /api/compose/scan '{"node_id":1}' >/dev/null
for _ in $(seq 100); do [ "$(get /api/compose | jq_ 'len(d["nodes"][0]["apps"])')" = 2 ] && break; sleep 0.1; done
C=$(get /api/compose)
[ "$(echo "$C" | jq_ 'd["nodes"][0]["apps"][0]["owner"]+"/"+d["nodes"][0]["apps"][0]["name"]+" "+d["nodes"][0]["apps"][0]["engine"]')" = "$ME/blog podman" ] \
    && ok "앱 찾음: 계정·엔진 표시" || bad "앱 ($C)"
[ "$(echo "$C" | jq_ 'd["nodes"][0]["apps"][0]["findings"][0]["name"]')" = "$ME.blog.mysql_root_password" ] && ok "새 이름은 계정 접두어 ($ME.)" || bad "이름 ($C)"
PUB=$(echo "$C" | jq_ 'd["nodes"][0]["vault_pubkey"]')

# root 앱으로 요청하면(계정 없이) 그런 앱이 없다
st=$(action '{"node_id":1,"op":"import","project":"blog"}')
case "$st" in *'그런 compose 앱이 없습니다'*) [[ "$st" == *'"ok":false'* ]] && ok "계정 없이 요청하면 거부 (root 앱 서명은 계정 앱에 못 씀)" ;; *) bad "계정 없는 요청 ($st)";; esac
grep -q 'rootpw-user-1234' "$P/compose.yml" && ok "거부된 요청으로 바뀐 것 없음" || bad "파일이 바뀜"

st=$(action '{"node_id":1,"op":"import","project":"blog","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) ok "계정 앱 옮기기 (서명: app-import:$ME/blog)" ;; *) bad "옮기기 ($st)";; esac
grep -q "MYSQL_ROOT_PASSWORD: douve:$ME.blog.mysql_root_password" "$P/compose.yml" && ! grep -q rootpw-user-1234 "$P/compose.yml" \
    && ok "파일에는 douve:이름" || bad "파일 ($(cat "$P/compose.yml"))"
[ "$(stat -c '%U %a' "$P/compose.yml")" = "$ME 640" ] && ok "파일 주인·권한 유지 ($ME 640)" || bad "주인·권한 $(stat -c '%U %a' "$P/compose.yml")"
[ "$(sqlite3 "$DIR/hub.db" "SELECT source FROM secrets WHERE name='$ME.blog.mysql_root_password'")" = "import:$ME/blog" ] && ok "보관함에 계정 앱 출처" || bad "보관함"

st=$(action '{"node_id":1,"op":"deploy","project":"blog","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) ok "계정 앱 배포" ;; *) bad "배포 ($st)";; esac
case "$(cat "$DIR/up.override" 2>/dev/null)" in "/run/user/$MYUID/douve/override-"*.json) ok "덮어쓰기 파일은 계정 런타임 폴더" ;; *) bad "덮어쓰기 위치 ($(cat "$DIR/up.override" 2>/dev/null))";; esac
[ "$(cat "$DIR/up.stat" 2>/dev/null)" = "$ME 600" ] && ok "덮어쓰기 파일: 계정 소유 600" || bad "덮어쓰기 권한 ($(cat "$DIR/up.stat" 2>/dev/null))"
[ ! -e "$(cat "$DIR/up.override" 2>/dev/null)" ] && ok "배포 뒤 덮어쓰기 파일 지움" || bad "덮어쓰기 파일이 남음"
grep -q 'rootpw-user-1234' "$DIR/up.json" && ok "compose up에 보관함 값이 들어감" || bad "값 ($(head -c 300 "$DIR/up.json"))"

# 남의 이름(root 앱의 값)을 자기 compose 파일에 적으면 배포 거부
box=$(python3 "$HERE/vaultbox.py" seal "$PUB" 'douve-secret:v1\n1\nrootapp.token' 'root-only-secret')
post "$ADMIN" /api/vault/put "{\"node_id\":1,\"name\":\"rootapp.token\",\"box\":\"$box\",\"pubkey\":\"$PUB\"}" >/dev/null
printf '      STOLEN: douve:rootapp.token\n' >> "$P/compose.yml"
rm -f "$DIR/up.json"
st=$(action '{"node_id":1,"op":"deploy","project":"blog","owner":"'"$ME"'"}')
case "$st" in *'시작하는 보관함 값만'*'rootapp.token'*) [[ "$st" == *'"ok":false'* ]] && ok "다른 이름의 보관함 값을 쓰는 계정 앱은 배포 거부" ;; *) bad "남의 값 ($st)";; esac
[ ! -e "$DIR/up.json" ] && ok "거부 때는 compose up을 하지 않음" || bad "up이 실행됨"

# Quadlet 앱 (.container): 찾기 → 옮기기(Podman secret + Secret= 줄) → 배포(secret 갱신·다시 시작)
W=$(get /api/compose | jq_ '[a for a in d["nodes"][0]["apps"] if a["name"]=="web"][0]')
case "$W" in *"'kind': 'quadlet'"*"'owner': '$ME'"*"'unit': 'web.service'"*) ok "Quadlet 앱 찾음 (계정·유닛)" ;; *) bad "Quadlet 앱 ($W)";; esac
case "$W" in *"'name': '$ME.web.web_api_token'"*) ok "Quadlet 평문 값 찾음 (계정 접두어 이름)" ;; *) bad "Quadlet 찾기 ($W)";; esac
st=$(action '{"node_id":1,"op":"import","project":"web","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) ok "Quadlet 옮기기" ;; *) bad "Quadlet 옮기기 ($st)";; esac
grep -q "^Secret=douve-$ME.web.web_api_token,type=env,target=WEB_API_TOKEN" "$Q/web.container" && ! grep -q tok-quadlet "$Q/web.container" \
    && grep -q '^Environment=WEB_USER=web$' "$Q/web.container" && ok ".container: 평문 대신 Secret= 줄, 다른 변수는 그대로" || bad ".container ($(cat "$Q/web.container"))"
[ "$(cat "$DIR/secrets/douve-$ME.web.web_api_token" 2>/dev/null)" = tok-quadlet-abcdef123456 ] && ok "Podman secret 만듦 (값은 표준 입력으로)" || bad "secret ($(ls "$DIR/secrets"))"
[ "$(stat -c '%U %a' "$Q/web.container")" = "$ME 600" ] && ok ".container 주인·권한 유지" || bad "권한 $(stat -c '%U %a' "$Q/web.container")"
grep -q -- "--user daemon-reload" "$DIR/systemctl.calls" && ! grep -q "restart web.service" "$DIR/systemctl.calls" && ok "옮기기는 daemon-reload만 (다시 시작은 배포 때)" || bad "systemctl ($(cat "$DIR/systemctl.calls"))"
rm -f "$DIR/secrets/"*
st=$(action '{"node_id":1,"op":"deploy","project":"web","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) ok "Quadlet 배포" ;; *) bad "Quadlet 배포 ($st)";; esac
[ "$(cat "$DIR/secrets/douve-$ME.web.web_api_token" 2>/dev/null)" = tok-quadlet-abcdef123456 ] && grep -q -- "--user restart web.service" "$DIR/systemctl.calls" \
    && ok "배포: secret 갱신 → 유닛 다시 시작" || bad "배포 ($(cat "$DIR/systemctl.calls"))"
grep -q tok-quadlet "$DIR/podman.calls" "$DIR/systemctl.calls" && bad "값이 명령줄에 남음" || ok "값은 명령줄에 없음"

# 앱 다시 시작·최근 로그 (앱 페이지 버튼): 계정 앱은 그 계정으로, 계정 Quadlet 로그는 journal에서 계정·유닛으로 골라
: > "$DIR/systemctl.calls"; : > "$DIR/podman.calls"
st=$(action '{"node_id":1,"op":"restart","project":"web","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) grep -q -- "--user restart web.service" "$DIR/systemctl.calls" && ok "Quadlet 다시 시작 (systemctl --user restart)" || bad "Quadlet 다시 시작 명령 ($(cat "$DIR/systemctl.calls"))" ;; *) bad "Quadlet 다시 시작 ($st)";; esac
st=$(action '{"node_id":1,"op":"restart","project":"blog","owner":"'"$ME"'"}')
case "$st" in *'"ok":true'*) grep -q "^compose .* restart$" "$DIR/podman.calls" && ok "계정 compose 다시 시작 (podman compose restart)" || bad "compose 다시 시작 명령 ($(cat "$DIR/podman.calls"))" ;; *) bad "compose 다시 시작 ($st)";; esac
st=$(action '{"node_id":1,"op":"logs","project":"web","owner":"'"$ME"'"}')
case "$st" in *web-log-line*) ok "Quadlet 최근 로그" ;; *) bad "Quadlet 로그 ($st)";; esac
grep -q "_UID=$MYUID _SYSTEMD_USER_UNIT=web.service + _UID=$MYUID USER_UNIT=web.service" "$DIR/journalctl.calls" && ok "journal에서 그 계정·유닛만" || bad "journalctl ($(cat "$DIR/journalctl.calls"))"
st=$(action '{"node_id":1,"op":"logs","project":"blog","owner":"'"$ME"'"}')
case "$st" in *blog-log-line*) ok "계정 compose 최근 로그" ;; *) bad "compose 로그 ($st)";; esac
st=$(action '{"node_id":1,"op":"logs","project":"web"}')
case "$st" in *'"ok":false'*) ok "계정 없이 요청하면 거부 (root 앱 서명은 계정 앱에 못 씀)" ;; *) bad "계정 없는 로그 ($st)";; esac

# 백업: 계정 앱도 보고되고, 그 계정 컨테이너에서 podman cp로 가져온다
for _ in $(seq 50); do [ -n "$(sqlite3 "$DIR/hub.db" "SELECT 1 FROM backup_reports WHERE node_id=1")" ] && break; sleep 0.2; done
case "$(sqlite3 "$DIR/hub.db" "SELECT apps FROM backup_reports WHERE node_id=1")" in *'"project":"blog","owner":"'"$ME"'"'*'"project":"web","owner":"'"$ME"'"'*) ok "백업 보고에 계정 앱 (compose·Quadlet, 계정 표시)" ;;
  *) bad "백업 보고 ($(sqlite3 "$DIR/hub.db" "SELECT apps FROM backup_reports"))";; esac
out=$(post "$ADMIN" /api/backups/jobs '{"node_id":1,"target_id":1,"name":"bad","every":3600,"enabled":false,"spec":{"project":"blog","owner":"'"$ME"'","services":[{"service":"db","paths":["/data/data.txt"]}],"paths":["/etc/hostname"]}}')
case "$out" in *'서버 경로를 넣을 수 없습니다'*) ok "계정 앱 백업에 서버 경로는 거부" ;; *) bad "서버 경로 ($out)";; esac
JOB=$(post "$ADMIN" /api/backups/jobs '{"node_id":1,"target_id":1,"name":"blog","every":3600,"enabled":false,"spec":{"project":"blog","owner":"'"$ME"'","services":[{"service":"db","paths":["/data/data.txt"]}]}}' | jq_ 'd["job"]["id"]')
post "$ADMIN" /api/backups/run "{\"id\":$JOB}" >/dev/null
for _ in $(seq 100); do r=$(get "/api/backups/runs?job=$JOB" | jq_ 'd["runs"][0]["ok"]' 2>/dev/null); [ "$r" = True ] || [ "$r" = False ] && break; sleep 0.2; done
[ "$(get "/api/backups/runs?job=$JOB" | jq_ 'd["runs"][0]["ok"]')" = True ] && ok "계정 앱 백업 성공" || bad "백업 ($(get "/api/backups/runs?job=$JOB") $(tail -3 "$DIR/agent.log"))"
grep -q "^cp blog-db-1:/data/data.txt -" "$DIR/podman.calls" && ok "그 계정의 podman cp로 가져옴" || bad "podman 호출 ($(cat "$DIR/podman.calls"))"
C=$(get /api/compose)
case "$(echo "$C" | jq_ '[a for a in d["nodes"][0]["apps"] if a["name"]=="blog"][0]["backups"]')" in *"'name': 'blog'"*) ok "앱 화면: 계정 앱 백업 상태" ;; *) bad "앱 화면 백업 ($C)";; esac

[ ! -s "$DIR/wrong-engine" ] && ok "docker 명령을 부르지 않음" || bad "docker를 부름: $(head -3 "$DIR/wrong-engine")"
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
