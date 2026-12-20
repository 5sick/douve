#!/bin/bash
# Hub 갱신 E2E (`douve-hub update`): 진짜 Hub 두 판 + 시험 키로 서명한 릴리스 폴더 + 가짜 systemctl(프로세스로 띄우고 끔).
# 시스템 경로는 --root(시험용) 아래 임시 폴더를 쓴다. root로 실행 (갱신 명령이 root를 요구).
# --check → 갱신(서명 확인, DB 백업, .prev, Agent 파일·유닛 교체, 새 판으로 응답) → 낮은 판·다른 키 거부
# → 새 판이 뜨지 않으면 이전 판과 DB 백업으로 되돌림.
# 사용: sudo tests/e2e/update_flow.sh [douve-hub 경로] [dist 디렉터리]
set -u
export DOUVE_LANG=ko
HUB=$(realpath "${1:-build/douve-hub}")
DIST=$(cd "${2:-dist}" && pwd)
SRC=$(cd "$(dirname "$0")/../.." && pwd)
HP=18891
BASE="http://127.0.0.1:$HP"
DIR=$(mktemp -d); trap 'kill $(cat "$DIR/pid" 2>/dev/null) 2>/dev/null; kill $(jobs -p) 2>/dev/null; rm -rf "$DIR"' EXIT
PASS=0; FAIL=0
ok()   { echo "  ok   $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL+1)); }
[ "$(id -u)" = 0 ] || { echo "[update_flow] 건너뜀: root로 실행해야 합니다 (sudo)"; exit 0; }
ss -ltn | grep -q ":$HP " && { echo "포트 $HP 사용 중"; exit 1; }
ARCH=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
ROOT=$DIR/root; CFG=$ROOT/etc/douve/hub.json; STATE=$ROOT/var/lib/douve; AGENTS=$ROOT/usr/local/share/douve/agent
mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/douve" "$ROOT/etc/systemd/system" "$STATE" "$AGENTS" "$DIR/bin"

echo "[update_flow]"
# 새 판 Hub와 서명 도구 (시험 키)
( cd "$SRC" && CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/5sick/douve/internal/version.Version=v99.1.0" \
    -o "$DIR/new-hub" ./cmd/douve-hub && go build -o "$DIR/douve-sign" ./cmd/douve-sign ) || { echo "빌드 실패"; exit 1; }
"$DIR/douve-sign" keygen "$DIR/test.key" "$DIR/test.pub" >/dev/null 2>&1 || { echo "keygen 실패"; exit 1; }
"$DIR/douve-sign" keygen "$DIR/other.key" "$DIR/other.pub" >/dev/null 2>&1

# release <폴더> <판> <Hub 실행 파일> <서명 키>: 릴리스 폴더 (Agent는 dist 것, 판만 바꿈)
release() {
    local d=$1; mkdir -p "$d"
    cp "$3" "$d/douve-hub-linux-$ARCH"
    cp "$DIST/douve-agent-linux-amd64" "$DIST/douve-agent-linux-arm64" "$d/"
    echo "$2" >"$d/VERSION"
    (cd "$d" && sha256sum douve-* >SHA256SUMS)
    "$DIR/douve-sign" sign "$4" "$d/SHA256SUMS" "$2" >/dev/null 2>&1
}
release "$DIR/rel" v99.1.0 "$DIR/new-hub" "$DIR/test.key"

# 지금 설치: 옛 판 Hub + Agent 파일 + 유닛
cp "$HUB" "$ROOT/usr/local/bin/douve-hub"
OLD=$("$HUB" --version | awk '{print $2}')
for f in douve-agent-linux-amd64 douve-agent-linux-arm64 SHA256SUMS VERSION; do cp "$DIST/$f" "$AGENTS/$f"; done
echo old-sig >"$AGENTS/SHA256SUMS.minisig"
"$HUB" install-service --output "$ROOT/etc/systemd/system/douve-hub.service" --bin /usr/local/bin/douve-hub >/dev/null
cat >"$CFG" <<JSON
{"public_url":"http://localhost:$HP","cookie_domain":"localhost","database_path":"$STATE/hub.db","listen_address":"127.0.0.1",
 "listen_port":$HP,"agent_dir":"$AGENTS","allowed_emails":["me@example.com"]}
JSON
# 가짜 systemctl: douve-hub를 프로세스로 (시작은 설치된 실행 파일로)
cat >"$DIR/bin/systemctl" <<SH
#!/bin/sh
echo "\$*" >>"$DIR/systemctl.log"
stop() { [ -f "$DIR/pid" ] && kill \$(cat "$DIR/pid") 2>/dev/null; for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -f "$DIR/pid" ] && kill -0 \$(cat "$DIR/pid") 2>/dev/null || break; sleep 0.2; done; rm -f "$DIR/pid"; }
case "\$1" in
daemon-reload) ;;
stop) stop ;;
start|restart) stop; "$ROOT/usr/local/bin/douve-hub" --config "$CFG" >>"$DIR/hub.log" 2>&1 & echo \$! >"$DIR/pid" ;;
is-active) [ -f "$DIR/pid" ] && kill -0 \$(cat "$DIR/pid") 2>/dev/null ;;
*) exit 1 ;;
esac
SH
chmod +x "$DIR/bin/systemctl"
export PATH="$DIR/bin:$PATH"
systemctl start douve-hub
ver() { curl -sf "$BASE/healthz" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])' 2>/dev/null; }
for _ in $(seq 50); do [ -n "$(ver)" ] && break; sleep 0.1; done
[ "$(ver)" = "$OLD" ] && ok "옛 판 실행 ($OLD)" || bad "옛 판이 뜨지 않음"
# 갱신 전에 만든 기록 (DB 백업에 들어가는지 볼 것)
python3 - "$STATE/hub.db" <<'PY'
import sqlite3, sys, time
db = sqlite3.connect(sys.argv[1])
db.execute("INSERT INTO users (id, email, created_at, allowed, role) VALUES (1, 'me@example.com', ?, 1, 'admin')", (int(time.time()),))
db.commit()
PY

up() { "$ROOT/usr/local/bin/douve-hub" update --root "$ROOT" --wait 10 --config "$CFG" --trusted-key "$DIR/test.pub" "$@" >"$DIR/out" 2>&1; }

# 1. --check: 알리기만
up --check --from "$DIR/rel" && grep -q "새 판이 있습니다" "$DIR/out" && [ ! -e "$ROOT/usr/local/bin/douve-hub.prev" ] \
    && ok "--check는 알리기만" || bad "--check ($(cat "$DIR/out"))"

# 2. 다른 키로 서명한 릴리스는 거부
release "$DIR/rel-other" v99.1.0 "$DIR/new-hub" "$DIR/other.key"
up --yes --from "$DIR/rel-other"; rc=$?
[ $rc -ne 0 ] && grep -q "신뢰하는 키로 만든 서명이 아닙니다" "$DIR/out" && [ "$(ver)" = "$OLD" ] \
    && ok "믿지 않는 키의 릴리스 거부" || bad "다른 키 ($(cat "$DIR/out"))"
# 공식 키만 믿으면 시험 키 릴리스도 거부 (--trusted-key 없이)
"$ROOT/usr/local/bin/douve-hub" update --root "$ROOT" --config "$CFG" --yes --from "$DIR/rel" >"$DIR/out" 2>&1 \
    && bad "공식 키가 아닌데 받아들임" || ok "공식 키가 아니면 거부"

# 3. 갱신
up --yes --from "$DIR/rel"; rc=$?
[ $rc -eq 0 ] && [ "$(ver)" = v99.1.0 ] && ok "갱신 뒤 새 판으로 응답" || bad "갱신 (rc=$rc, $(ver), $(tail -5 "$DIR/out"))"
[ "$("$ROOT/usr/local/bin/douve-hub.prev" --version | awk '{print $2}')" = "$OLD" ] && ok "이전 판 .prev 보관" || bad ".prev"
[ "$(cat "$AGENTS/VERSION")" = v99.1.0 ] && cmp -s "$AGENTS/SHA256SUMS.minisig" "$DIR/rel/SHA256SUMS.minisig" \
    && [ "$(cat "$AGENTS.prev/SHA256SUMS.minisig")" = old-sig ] && ok "Agent 파일 교체 (이전 것은 agent.prev)" || bad "Agent 파일"
B=$(ls "$STATE"/backups/pre-update-*.backup 2>/dev/null | head -1)
[ -n "$B" ] && python3 - "$B" <<'PY' && ok "갱신 전 DB 백업 ($(basename "$B"))" || bad "DB 백업 ($B)"
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
sys.exit(0 if db.execute("SELECT count(*) FROM users WHERE email='me@example.com'").fetchone()[0] == 1 else 1)
PY
grep -q "^restart douve-hub" "$DIR/systemctl.log" && ! grep -q "^stop" "$DIR/systemctl.log" && ok "다시 시작 한 번" || bad "systemctl ($(cat "$DIR/systemctl.log"))"

# 4. 같은 판이면 그대로, 낮은 판은 거부
up --yes --from "$DIR/rel" && grep -q "이미 최신 판입니다" "$DIR/out" && ok "같은 판이면 그대로" || bad "같은 판 ($(cat "$DIR/out"))"
release "$DIR/rel-old" v1.0.0 "$HUB" "$DIR/test.key"
up --yes --from "$DIR/rel-old" && bad "낮은 판 받아들임" || { grep -q "낮아 바꾸지 않습니다" "$DIR/out" && [ "$(ver)" = v99.1.0 ] \
    && ok "낮은 판 거부" || bad "낮은 판 ($(cat "$DIR/out"))"; }

# 5. 새 판이 뜨지 않으면 되돌림: --version만 맞게 말하고 실행하면 죽는 Hub
printf '#!/bin/sh\n[ "$1" = --version ] && { echo "douve-hub v99.2.0"; exit 0; }\n[ "$1" = install-service ] && exec "%s" "$@"\nexit 1\n' \
    "$DIR/new-hub" >"$DIR/broken-hub"
chmod +x "$DIR/broken-hub"
release "$DIR/rel-broken" v99.2.0 "$DIR/broken-hub" "$DIR/test.key"
: >"$DIR/systemctl.log"
start=$(date +%s)
up --yes --from "$DIR/rel-broken"; rc=$?
took=$(( $(date +%s) - start ))
[ $rc -ne 0 ] && grep -q "이전 판(v99.1.0)으로 되돌렸습니다" "$DIR/out" && ok "뜨지 않는 새 판은 되돌림 (${took}초)" \
    || bad "되돌리기 (rc=$rc, $(tail -5 "$DIR/out"))"
[ "$(ver)" = v99.1.0 ] && ok "이전 판이 다시 응답" || bad "되돌린 뒤 판 ($(ver))"
[ "$(cat "$AGENTS/VERSION")" = v99.1.0 ] && ok "Agent 파일도 되돌림" || bad "Agent 파일 되돌리기 ($(cat "$AGENTS/VERSION"))"
ls "$STATE"/hub.db.before-restore-* >/dev/null 2>&1 && grep -q "DB를 갱신 전 백업으로 되돌렸습니다" "$DIR/out" \
    && ok "DB도 갱신 전 백업으로" || bad "DB 복원 ($(cat "$DIR/out"))"
[ "$("$ROOT/usr/local/bin/douve-hub.prev" --version | awk '{print $2}')" = v99.1.0 ] && ok ".prev는 마지막으로 잘 돈 판" || bad ".prev 판"

# 6. 영어
DOUVE_LANG=en "$ROOT/usr/local/bin/douve-hub" update --root "$ROOT" --config "$CFG" --trusted-key "$DIR/test.pub" --check --from "$DIR/rel" \
    | grep -q "Already up to date" && ok "영어 메시지" || bad "영어"

echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
