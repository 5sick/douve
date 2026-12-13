#!/bin/bash
# 앱·서버 데이터 백업 E2E: douve-hub + douve-agent 둘(앱 서버 box1, 맡는 노드 box2) + 가짜 docker(API·CLI)
# + 소프트웨어 패스키(softkey.py).
# 보고(서비스·볼륨·라벨) → 복구 키 등록·신뢰 목록 승인 → 관리자가 정한 백업(라벨대로 + 고른 볼륨 + 서버 경로)
# → 지금 백업 → 맡는 노드에 암호화된 사본 → 복구 키로만 풀림(Hub DB·맡는 노드에 평문 없음) → 앱 서버 키로도 풀림
# → 막힌 경로 거부 → 실패 기록 → 되돌리기(패스키 서명, 먼저 지금 상태 백업, 컨테이너 멈춤·restore 명령,
#   망가진 사본·가짜 표시 거부) → 감사 로그.
# 사용: tests/e2e/backup_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
AGENT="$DIST/douve-agent-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
HERE=$(cd "$(dirname "$0")" && pwd)
HP=18873
BASE="http://localhost:$HP"
# ENGINE=podman: 같은 흐름을 Podman으로 (가짜 API 소켓을 podman 소켓 자리에, 가짜 명령은 podman. docker를 부르면 실패)
ENGINE=${ENGINE:-docker}
DIR=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }

SECRET="salpim-secret-row-e2e-7731"
VOL="$DIR/vol"; HOSTD="$DIR/hostconf"; mkdir -p "$VOL/.douve" "$VOL/uploads" "$HOSTD" "$DIR/bin" "$DIR/s1" "$DIR/s2"
mkdir -p "$DIR/proj"; printf 'services:\n  app:\n    image: salpim\n' > "$DIR/proj/compose.yml" # 앱 화면용 (compose 파일)
echo "업로드 $SECRET" > "$VOL/uploads/a.txt"
echo "server { listen 80; } # $SECRET" > "$HOSTD/site.conf"
echo "지난번 사본" > "$VOL/.douve/backup.db" # 남아 있어도 지우고 새로 만든다

# 가짜 docker API: salpim 앱 (app 서비스: 라벨 + 볼륨 /data)
python3 - "$DIR/docker.sock" "$VOL" <<'PY' &
import json, os, socketserver, sys
from http.server import BaseHTTPRequestHandler
sock, vol = sys.argv[1], sys.argv[2]
C = [{"Id": "a" * 16, "Names": ["/salpim-app-1"], "Image": "salpim", "State": "running", "Status": "Up", "Ports": [],
      "Mounts": [{"Type": "volume", "Name": "salpim_data", "Source": vol, "Destination": "/data"},
                 {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}],
      "Labels": {"com.docker.compose.project": "salpim", "com.docker.compose.service": "app",
                 "com.docker.compose.project.working_dir": os.path.dirname(vol) + "/proj",
                 "com.docker.compose.project.config_files": os.path.dirname(vol) + "/proj/compose.yml",
                 "douve.backup.exec": "/salpim backup /data/.douve/backup.db", "douve.backup.paths": "/data/.douve/backup.db",
                 "douve.backup.every": "30m", "douve.backup.restore": "/salpim restore /data/.douve/backup.db"}}]
class H(BaseHTTPRequestHandler):
    def address_string(self): return "unix"
    def log_message(self, *a): pass
    def do_GET(self):
        b = json.dumps({"Config": {"Env": []}} if self.path.endswith("/json") and self.path.startswith("/containers/a") else C).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):  # 멈추기·시작 (Podman은 API로 한다): 기록만
        parts = self.path.split("/")  # /v1.41/containers/<이름>/<stop|start|restart>: 명령 기록과 같은 꼴로 (순서 확인용)
        with open(os.path.join(os.path.dirname(sock), "docker.calls"), "a") as f: f.write(parts[-1] + " " + parts[-2] + "\n")
        self.send_response(204); self.end_headers()
class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer): pass
if os.path.exists(sock): os.remove(sock)
S(sock, H).serve_forever()
PY
# 가짜 docker CLI: exec(salpim backup: 이미 있으면 실패), cp(컨테이너 경로 → tar), inspect(볼륨)
cat > "$DIR/bin/docker" <<SH
#!/bin/sh
VOL="$VOL"
echo "\$*" >> "$DIR/docker.calls"
case "\$1" in
exec)
  [ "\$3" = /salpim ] || exit 1
  f="\$VOL\${5#/data}"
  if [ "\$4" = restore ]; then cp "\$f" "\$VOL/live.db"; exit \$?; fi
  [ -e "\$f" ] && { echo "이미 있음"; exit 1; }
  echo "SQLite 사본 $SECRET" > "\$f"; exit 0;;
cp)
  if [ "\$2" = -a ]; then # 되돌리기: tar(컨테이너 / 기준)를 받아 /data 아래는 볼륨에
    t=\$(mktemp -d); tar -xf - -C "\$t" || exit 1
    [ -d "\$t/data" ] && cp -a "\$t/data/." "\$VOL/"; rm -rf "\$t"; exit 0
  fi
  p="\${2#*:}"; f="\$VOL\${p#/data}"
  tar -C "\$(dirname "\$f")" -cf - "\$(basename "\$f")"; exit \$?;;
stop|start|restart) exit 0;;
inspect)
  echo '[{"Type":"volume","Name":"salpim_data","Source":"'"\$VOL"'","Destination":"/data"}]'; exit 0;;
esac
exit 1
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
db.execute("INSERT INTO passkeys (user_id, credential_id, public_key_cose, name, created_at) VALUES (1, ?, ?, '시험 키', ?)",
           (bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), now))
for uid, tok in ((1, b"backup-admin-session-0123456789abcde"), (2, b"backup-oper-session-0123456789abcdef")):
    db.execute("INSERT INTO sessions VALUES (?, ?, 'passkey', ?, ?, ?, ?, ?, '', '', '')",
               (hashlib.sha256(tok).digest(), uid, now, now, now + 3600, now + 7200, now))
db.commit()
PY
ADMIN="douve_session=backup-admin-session-0123456789abcde"
OPER="douve_session=backup-oper-session-0123456789abcdef"
unesc() { python3 -c 'import json,sys; t=sys.stdin.read()
try: print(json.dumps(json.loads(t), ensure_ascii=False, separators=(",", ":")))
except ValueError: print(t)'; }
post() { curl -s -X POST -H "Cookie: $1" -H "Origin: $BASE" -H 'Content-Type: application/json' -d "$3" "$BASE$2" | unesc; }
get() { curl -s -H "Cookie: $ADMIN" "$BASE$1" | unesc; }
sign() { python3 "$HERE/softkey.py" sign "$DIR/key.json" "$BASE" localhost; }
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

echo "[backup_flow] ($ENGINE)"
start() { # 이름 상태디렉터리
    local T
    T=$("$HUB" join-token --config "$DIR/hub.json" --name "$1" 2>/dev/null | awk '{print $NF}')
    "$AGENT" join --dir "$DIR/$1" --hub "http://127.0.0.1:$HP" --token "$T" >/dev/null 2>&1 || bad "join $1"
    PATH="$DIR/bin:$PATH" DOUVE_TEST_APPS=1 DOUVE_TEST_DOCKER_SOCKET="$DSOCK" DOUVE_TEST_PODMAN_SOCKET="$PSOCK" STATE_DIRECTORY="$2" \
        "$AGENT" run --dir "$DIR/$1" >"$DIR/$1.log" 2>&1 &
}
start box1 "$DIR/s1"
# 맡는 노드에는 docker가 없다
T=$("$HUB" join-token --config "$DIR/hub.json" --name box2 2>/dev/null | awk '{print $NF}')
"$AGENT" join --dir "$DIR/box2" --hub "http://127.0.0.1:$HP" --token "$T" >/dev/null 2>&1 || bad "join box2"
DOUVE_TEST_DOCKER_SOCKET="$DIR/none.sock" STATE_DIRECTORY="$DIR/s2" "$AGENT" run --dir "$DIR/box2" >"$DIR/box2.log" 2>&1 &
for f in box1 box2; do for _ in $(seq 80); do grep -q "터미널 신뢰 목록 갱신" "$DIR/$f.log" && break; sleep 0.1; done; done

post "$ADMIN" /api/backups/scan '{"node_id":1}' >/dev/null
for _ in $(seq 100); do [ "$(get /api/backups | jq_ 'len(d["nodes"][0].get("report",{}).get("apps",[]))')" = 1 ] && break; sleep 0.1; done
B=$(get /api/backups)
svc=$(echo "$B" | jq_ 'd["nodes"][0]["report"]["apps"][0]["services"][0]')
case "$svc" in *"'service': 'app'"*"'destination': '/data'"*"'exec': ['/salpim', 'backup', '/data/.douve/backup.db']"*"'every': 1800"*) ok "보고: 서비스·볼륨·라벨 권장값" ;; *) bad "보고 ($svc)";; esac

# 복구 키: 브라우저처럼 X25519 키를 만들어 공개키만 등록 → 신뢰 목록 승인(관리자 패스키)
read -r RPRIV RPUB < <(python3 -c '
import base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = X25519PrivateKey.generate(); e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
print(e(k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())), e(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)))')
echo "DOUVE-BACKUP-KEY-1:$RPRIV" > "$DIR/recovery.txt"
out=$(post "$OPER" /api/backups/recovery-key "{\"pubkey\":\"$RPUB\"}")
case "$out" in *권한*) ok "운영자는 복구 키를 못 바꿈" ;; *) bad "운영자 ($out)";; esac
out=$(post "$ADMIN" /api/backups/recovery-key "{\"pubkey\":\"$RPUB\"}")
[ "$(echo "$out" | jq_ 'd["recovery_key"]["pending"]')" = True ] && ok "복구 키 등록 → 승인 대기" || bad "복구 키 ($out)"
st=$(get /api/terminal/trust)
[ "$(echo "$st" | jq_ 'd["desired_backup_key"]')" = "$RPUB" ] && ok "신뢰 목록 변경에 복구 키 표시" || bad "신뢰 목록 ($st)"
opts=$(post "$ADMIN" /api/terminal/trust/options '{}')
cred=$(echo "$opts" | sign)
post "$ADMIN" /api/terminal/trust/sign "{\"pending\":\"$(echo "$opts" | jq_ 'd["pending"]')\",\"credential\":$cred}" >/dev/null
for _ in $(seq 50); do [ "$(get /api/backups | jq_ 'd["recovery_key"]["pending"]')" = False ] && break; sleep 0.1; done
[ "$(get /api/backups | jq_ 'd["recovery_key"]["current"]')" = "$RPUB" ] && ok "패스키 승인 → 서버들에 복구 키" || bad "승인"
for _ in $(seq 50); do STATE_DIRECTORY="$DIR/s1" "$AGENT" terminal-trust show 2>/dev/null | grep -q "$RPUB" && break; sleep 0.1; done

# 막힌 경로·잘못된 주기는 거부
out=$(post "$ADMIN" /api/backups/jobs '{"node_id":1,"target_id":2,"name":"bad","every":3600,"spec":{"paths":["/proc/self"]}}')
case "$out" in *"백업할 수 없습니다"*) ok "막힌 경로 거부" ;; *) bad "막힌 경로 ($out)";; esac
out=$(post "$ADMIN" /api/backups/jobs '{"node_id":1,"target_id":2,"name":"bad","every":60,"spec":{"paths":["/etc"]}}')
case "$out" in *15분*) ok "주기 범위" ;; *) bad "주기 ($out)";; esac
out=$(post "$OPER" /api/backups/jobs '{"node_id":1,"target_id":2,"name":"x","every":3600,"spec":{"paths":["/etc"]}}')
case "$out" in *권한*) ok "운영자는 백업을 못 만듦" ;; *) bad "운영자 ($out)";; esac

# 관리자가 정한 백업: app 서비스 라벨대로 + 볼륨의 uploads + 서버 경로, box2에 맡김, 꺼 둔 채로 (지금 백업으로)
JOB=$(post "$ADMIN" /api/backups/jobs "{\"node_id\":1,\"target_id\":2,\"name\":\"salpim\",\"every\":1800,\"enabled\":false,
  \"spec\":{\"project\":\"salpim\",\"services\":[{\"service\":\"app\",\"label\":true,\"paths\":[\"/data/uploads\"]}],\"paths\":[\"$HOSTD\"]}}" | jq_ 'd["job"]["id"]')
[ -n "$JOB" ] && [ "$JOB" -gt 0 ] 2>/dev/null && ok "백업 만들기 (서비스·경로·주기·맡길 노드)" || bad "만들기 ($JOB)"
out=$(post "$ADMIN" /api/backups/run "{\"id\":$JOB}")
case "$out" in *rid*) ok "지금 백업" ;; *) bad "지금 백업 ($out)";; esac
for _ in $(seq 150); do r=$(get /api/backups | jq_ 'd["jobs"][0]["runs"][0]["ok"]'); [ "$r" != None ] && break; sleep 0.1; done
R=$(get /api/backups | jq_ 'd["jobs"][0]["runs"][0]')
case "$R" in *"'ok': True"*"'recovery_key': True"*) ok "백업 성공 (복구 키 포함)" ;; *) bad "백업 ($R) $(tail -5 "$DIR/box1.log")";; esac
F=$(ls "$DIR"/s2/backups/1/salpim/*.dbk 2>/dev/null | head -1)
[ -n "$F" ] && ok "맡는 노드: backups/<서버>/<이름>/<시각>.dbk" || bad "사본 없음 $(ls -R "$DIR/s2")"
[ "$(stat -c %a "$F" 2>/dev/null)" = 600 ] && ok "사본 권한 600" || bad "권한"
grep -rqs "$SECRET" "$DIR/s2" && bad "맡는 노드에 평문" || ok "맡는 노드에 평문 없음"
sqlite3 "$DIR/hub.db" .dump | grep -q "$SECRET" && bad "Hub DB에 평문" || ok "Hub DB에 평문 없음"
[ ! -e "$VOL/.douve/backup.db" ] && ok "exec 결과물은 볼륨에 남지 않음" || bad "볼륨에 사본이 남음"
ls "$DIR/s1/backup-out" 2>/dev/null | grep -q . && bad "앱 서버에 임시 파일 남음" || ok "앱 서버 임시 파일 지움"
grep -q "exec salpim-app-1 /salpim backup /data/.douve/backup.db" "$DIR/docker.calls" && ok "라벨 명령만 실행" || bad "exec ($(cat "$DIR/docker.calls"))"

# 복구 키로 풀기 (다른 컴퓨터에서처럼: 경로에서 서버 id·이름)
if "$AGENT" backup-open --key "$DIR/recovery.txt" "$F" > "$DIR/out.tgz" 2>"$DIR/open.err"; then
  mkdir "$DIR/x"; tar -xzf "$DIR/out.tgz" -C "$DIR/x"
  grep -q "SQLite 사본 $SECRET" "$DIR/x/app/app/data/.douve/backup.db" && grep -q "$SECRET" "$DIR/x/app/app/data/uploads/a.txt" \
    && grep -q "$SECRET" "$DIR/x/host$HOSTD/site.conf" && grep -q '"name": "salpim"' "$DIR/x/douve-backup.json" \
    && ok "복구 키로 풀림: 라벨 사본 + 고른 볼륨 경로 + 서버 경로 + 안내 파일" || bad "푼 내용 $(find "$DIR/x")"
else bad "복구 키로 풀기 ($(cat "$DIR/open.err"))"; fi
STATE_DIRECTORY="$DIR/s1" "$AGENT" backup-open "$F" > "$DIR/out2.tgz" 2>/dev/null && cmp -s "$DIR/out.tgz" "$DIR/out2.tgz" \
  && ok "앱 서버 보관함 키로도 풀림" || bad "서버 키로 풀기"
STATE_DIRECTORY="$DIR/s2" "$AGENT" backup-open "$F" > /dev/null 2>"$DIR/open3.err" && bad "맡는 노드 키로 풀림" || ok "맡는 노드 키로는 안 풀림"
mkdir -p "$DIR/y/1/other"; cp "$F" "$DIR/y/1/other/a.dbk"
"$AGENT" backup-open --key "$DIR/recovery.txt" "$DIR/y/1/other/a.dbk" > /dev/null 2>&1 && bad "다른 백업 이름으로 풀림" || ok "다른 백업 이름으로 바꿔치기하면 안 풀림"

# 실패: 서비스가 없어졌다 → 실패 기록·이유
JOB2=$(post "$ADMIN" /api/backups/jobs '{"node_id":1,"target_id":2,"name":"gone","every":3600,"enabled":false,"spec":{"project":"salpim","services":[{"service":"worker","paths":["/x"]}]}}' | jq_ 'd["job"]["id"]')
post "$ADMIN" /api/backups/run "{\"id\":$JOB2}" >/dev/null
for _ in $(seq 100); do r=$(get "/api/backups/runs?job=$JOB2" | jq_ 'd["runs"][0]["ok"]'); [ "$r" != None ] && break; sleep 0.1; done
r=$(get "/api/backups/runs?job=$JOB2" | jq_ 'd["runs"][0]')
case "$r" in *"'ok': False"*"컨테이너가 없습니다"*) ok "실패 기록 (이유 포함)" ;; *) bad "실패 ($r)";; esac

# 맡은 사본 보고
for _ in $(seq 50); do [ "$(get /api/backups | jq_ 'len(d["nodes"][1].get("report",{}).get("stored",[]))')" = 1 ] && break; sleep 0.1; done
[ "$(get /api/backups | jq_ 'd["nodes"][1]["report"]["stored"][0]["name"]')" = salpim ] && ok "맡은 사본 목록 보고" || bad "맡은 사본"

# 되돌리기: 그사이 바뀐 앱 데이터·서버 경로를 사본대로 (먼저 지금 상태 백업)
FILE=$(basename "$F")
[ -s "$F.json" ] && ok "사본 옆 표시 파일" || bad "표시 파일 없음"
for _ in $(seq 50); do [ "$(get /api/backups | jq_ 'len(d["nodes"][1]["report"]["stored"][0].get("copies") or [])')" -ge 1 ] && break; sleep 0.1; done
[ "$(get /api/backups | jq_ 'd["nodes"][1]["report"]["stored"][0]["copies"][0]["marked"]')" = True ] && ok "맡은 사본 목록에 표시" || bad "사본 목록"
echo "바뀐 업로드" > "$VOL/uploads/a.txt"; echo "바뀐 설정" > "$HOSTD/site.conf"; : > "$DIR/docker.calls"
restore() { # 파일 서비스JSON 서버경로 먼저백업
  local o c
  o=$(post "$ADMIN" /api/backups/restore/options "{\"job_id\":$JOB,\"file\":\"$1\",\"services\":$2,\"host\":$3,\"safety\":$4}")
  case "$o" in *pending*) ;; *) echo "$o"; return;; esac
  c=$(echo "$o" | sign)
  post "$ADMIN" /api/backups/restore "{\"pending\":\"$(echo "$o" | jq_ 'd["pending"]')\",\"credential\":$c}"
}
wait_restore() {
  for _ in $(seq 200); do st=$(get "/api/backups/restore/status?rid=$1"); [ "$(echo "$st" | jq_ 'd["status"]["done"]')" = True ] && break; sleep 0.1; done
  echo "$st"
}
out=$(restore "$FILE" '["app"]' true true)
RID=$(echo "$out" | jq_ 'd.get("rid","")' 2>/dev/null)
[ -n "$RID" ] && ok "되돌리기 시작 (패스키 서명)" || bad "되돌리기 ($out)"
st=$(wait_restore "$RID")
case "$(echo "$st" | jq_ 'd["status"].get("ok")')" in True) ok "되돌리기 성공" ;; *) bad "되돌리기 ($st) $(tail -5 "$DIR/box1.log")";; esac
grep -q "$SECRET" "$VOL/uploads/a.txt" && ok "앱 데이터가 사본대로" || bad "앱 데이터 ($(cat "$VOL/uploads/a.txt"))"
grep -q "$SECRET" "$HOSTD/site.conf" && ok "서버 경로가 사본대로" || bad "서버 경로 ($(cat "$HOSTD/site.conf"))"
grep -q "SQLite 사본 $SECRET" "$VOL/live.db" 2>/dev/null && ok "라벨 restore 명령 실행" || bad "restore 명령"
[ ! -e "$VOL/.douve/backup.db" ] && ok "restore 뒤 사본 파일 지움" || bad "사본 파일 남음"
calls=$(tr '\n' '|' < "$DIR/docker.calls")
case "$calls" in *"exec salpim-app-1 /salpim backup"*"stop salpim-app-1"*"cp -a - salpim-app-1:/"*"start salpim-app-1"*"exec salpim-app-1 /salpim restore"*)
  ok "먼저 백업 → 멈춤 → 넣기 → 시작 → restore" ;; *) bad "순서 ($calls)";; esac
[ "$(get "/api/backups/runs?job=$JOB" | jq_ 'd["runs"][0]["trigger"]')" = pre-restore ] && ok "되돌리기 전 백업 기록" || bad "되돌리기 전 백업"
ls "$DIR/s1/backup-in" 2>/dev/null | grep -q . && bad "앱 서버에 받은 사본이 남음" || ok "받은 사본 지움"

# 망가진 사본·가짜 표시는 넣지 않는다 (맡은 노드·Hub가 바꿔치기한 경우)
echo "바뀐 업로드" > "$VOL/uploads/a.txt"
cp "$F" "$F.bak"; printf 'x' >> "$F"
st=$(wait_restore "$(restore "$FILE" '["app"]' false false | jq_ 'd.get("rid","")')")
case "$(echo "$st" | jq_ 'd["status"].get("ok")') $st" in False*SHA-256*) ok "망가진 사본 거부" ;; *) bad "망가진 사본 ($st)";; esac
mv "$F.bak" "$F"
python3 - "$F.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); m["mac"] = "0" * 64; json.dump(m, open(sys.argv[1], "w"))
PY
st=$(wait_restore "$(restore "$FILE" '["app"]' false false | jq_ 'd.get("rid","")')")
case "$(echo "$st" | jq_ 'd["status"].get("ok")') $st" in False*표시*) ok "가짜 사본 표시 거부" ;; *) bad "가짜 표시 ($st)";; esac
grep -q "바뀐 업로드" "$VOL/uploads/a.txt" && ok "거부하면 아무것도 바꾸지 않음" || bad "거부했는데 바뀜"

# 화면 (Chromium)
if [ -d "$HERE/browser/node_modules/playwright" ]; then
    out=$(cd "$HERE/browser" && BASE=$BASE SESSION=$ADMIN SHOT=${SHOT:-} node backups_flow.mjs 2>&1)
    rc=$?
    echo "$out"
    PASS=$((PASS + $(echo "$out" | grep -c '^  ok'))); FAIL=$((FAIL + $(echo "$out" | grep -c '^  FAIL')))
    [ "$rc" = 0 ] || { echo "  FAIL 브라우저 시험 종료 코드 $rc (위 실패 또는 중간에 끝남)"; FAIL=$((FAIL+1)); }
fi

# 지우기·감사
post "$ADMIN" /api/backups/jobs/delete "{\"id\":$JOB2}" >/dev/null
case "$(get /api/backups | jq_ '",".join(x["job"]["name"] for x in d["jobs"])')" in *gone*) bad "지우기" ;; *) ok "백업 지우기" ;; esac
ev=$(sqlite3 "$DIR/hub.db" "SELECT group_concat(event) FROM audit_log WHERE event LIKE 'backup%'")
case "$ev" in *backup_recovery_key*backup_job_created*backup_run*backup_restore_requested*backup_restore*backup_restore_failed*backup_job_deleted*) ok "감사 로그" ;; *) bad "감사 ($ev)";; esac
grep -q "panic" "$DIR"/*.log && bad "panic" || true

[ ! -s "$DIR/wrong-engine" ] && ok "엔진 명령: $ENGINE만 부름" || bad "다른 엔진 명령을 부름: $(head -3 "$DIR/wrong-engine")"
echo "[backup_flow] $PASS 통과, $FAIL 실패"
[ $FAIL -eq 0 ]
