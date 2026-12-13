#!/bin/sh
# Agent 되돌리기 실기 시험: "시작하자마자 죽는 새 판"을 일부러 넣고, systemd 가드(ExecStartPre)가
# 이전 판으로 되돌리는지 이 서버의 실제 systemd에서 확인한다.
#
#   sudo sh test-agent-rollback.sh          # 시험 시작 (터미널이 끊길 수 있어 뒤에서 돈다)
#   sudo cat /var/tmp/douve-rollback-test.log   # 1~2분 뒤 결과
#
# 시험 동안 이 서버의 Agent가 20~30초쯤 멈춘다 (입구 서버라면 80/443도 그동안 끊긴다 — 입구에서는 돌리지 말 것).
# 가드가 되돌리지 못해도 90초 뒤 이 스크립트가 원래 파일을 되돌려 놓는다.
# 다른 대상으로 시험: BIN·STATE·UNIT 환경 변수 (가짜 서비스로 스크립트 자체를 확인할 때).
set -u
BIN=${BIN:-/usr/local/bin/douve-agent}
STATE=${STATE:-/var/lib/douve-agent}
UNIT=${UNIT:-douve-agent}
LOG=${LOG:-/var/tmp/douve-rollback-test.log}

[ "$(id -u)" = 0 ] || { echo "root로 실행하세요 (sudo)"; exit 1; }
[ -x "$BIN" ] || { echo "$BIN 이 없습니다"; exit 1; }
systemctl cat "$UNIT" 2>/dev/null | grep -q 'update-pending.json' ||
  { echo "$UNIT 유닛에 되돌리기 가드(ExecStartPre)가 없습니다 — Agent가 새 판으로 한 번 시작한 뒤 다시 시도하세요"; exit 1; }
[ -f "$STATE/update-pending.json" ] && { echo "진행 중인 업데이트가 있습니다 ($STATE/update-pending.json) — 끝난 뒤 다시 시도하세요"; exit 1; }

if [ "${DETACHED:-}" != 1 ]; then
  self=$(mktemp /var/tmp/douve-rollback-test.XXXXXX) && cat "$0" > "$self" || exit 1
  : > "$LOG"
  systemd-run --quiet --collect --unit="douve-rollback-test-$$" \
    --setenv=DETACHED=1 --setenv=BIN="$BIN" --setenv=STATE="$STATE" --setenv=UNIT="$UNIT" --setenv=LOG="$LOG" \
    /bin/sh "$self" || { echo "시험을 시작하지 못했습니다"; rm -f "$self"; exit 1; }
  echo "시험을 시작했습니다. 이 터미널은 끊길 수 있습니다."
  echo "1~2분 뒤 결과: sudo cat $LOG"
  exit 0
fi

exec >> "$LOG" 2>&1
trap 'rm -f "$0"' EXIT # 뒤에서 도는 사본 정리
say() { echo "$(date -u +%H:%M:%S) $*"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

SAFE="$STATE/rollback-test.good"
good=$(sha "$BIN")
say "시험 시작: $UNIT ($BIN, 지금 판 ${good%????????????????????????????????????????????????????})"
cp -p "$BIN" "$SAFE" || { say "결과: 시작 못 함 (안전 사본을 만들지 못함)"; exit 1; }

restore() { # 가드가 못 되돌렸을 때: 원래대로
  cp -p "$SAFE" "$BIN.restore" && mv -f "$BIN.restore" "$BIN"
  rm -f "$STATE/update-pending.json" "$STATE/update-pending.json.starts" "$STATE/update-bad.json" "$BIN.prev"
  systemctl reset-failed "$UNIT" 2>/dev/null
  systemctl restart "$UNIT"
}

# 업데이트가 하는 순서 그대로: 이전 판 보관 → 진행 기록 → 새 판(여기서는 바로 죽는 파일)으로 교체
cp -p "$BIN" "$BIN.prev" || { say "결과: 시작 못 함"; rm -f "$SAFE"; exit 1; }
printf '#!/bin/sh\necho "rollback-test: 일부러 죽는 판" >&2\nexit 1\n' > "$BIN.broken" && chmod 755 "$BIN.broken"
bad=$(sha "$BIN.broken")
printf '{"from":"current","to":"rollback-test","sha256":"%s","started":"%s"}\n' "$bad" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$STATE/update-pending.json"
mv -f "$BIN.broken" "$BIN"
say "죽는 판으로 바꿈. 지금 Agent를 멈춤 (터미널이 열려 있으면 옛 판은 90초까지 걸린다)"
systemctl stop "$UNIT" # 멈추는 시간은 재지 않는다: 가드는 시작할 때 동작한다
say "멈춤. 죽는 판으로 시작"
systemctl start --no-block "$UNIT"

i=0; back=""
while [ $i -lt 90 ]; do
  sleep 1; i=$((i+1))
  if [ "$(sha "$BIN")" = "$good" ] && [ -z "$back" ]; then back=$i; say "가드가 이전 판으로 되돌림 (${i}초)"; fi
  if [ -n "$back" ] && systemctl is-active --quiet "$UNIT" && [ ! -f "$STATE/update-pending.json" ] && [ ! -f "$STATE/update-bad.json" ]; then
    sleep 3
    systemctl is-active --quiet "$UNIT" || continue
    marked=no
    grep -q "$bad" "$STATE/last-update.json" 2>/dev/null && grep -q '"[Bb]ad":true' "$STATE/last-update.json" && marked=yes
    say "서비스 다시 동작 (${i}초), 죽는 판을 '다시 받지 않음'으로 기록: $marked"
    [ -f "$BIN.prev" ] && say "주의: $BIN.prev 가 남아 있음"
    rm -f "$SAFE"
    if [ "$marked" = yes ]; then say "결과: 성공"; else say "결과: 되돌리기는 성공, 나쁜 판 기록은 확인 못 함 ($STATE/last-update.json)"; fi
    exit 0
  fi
done

say "90초 안에 되돌아오지 않음 — 원래 파일을 직접 되돌립니다"
say "상태: 판=$( [ "$(sha "$BIN")" = "$good" ] && echo 원래 || echo 죽는판 ) 서비스=$(systemctl is-active "$UNIT") 시작횟수=$(cat "$STATE/update-pending.json.starts" 2>/dev/null || echo 없음)"
journalctl -u "$UNIT" -n 15 --no-pager 2>/dev/null
restore
sleep 5
say "직접 되돌린 뒤 서비스: $(systemctl is-active "$UNIT")"
rm -f "$SAFE"
say "결과: 실패 (가드가 되돌리지 못함)"
exit 1
