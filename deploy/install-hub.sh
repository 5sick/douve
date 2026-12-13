#!/bin/bash
# Douve Hub 설치. 사용:
#   sudo ./install-hub.sh <douve-hub 바이너리> [init 옵션...]
# 예:
#   sudo ./install-hub.sh build/douve-hub --public-url https://douve.example.com --email me@example.com \
#        --listen 10.200.0.2:8700 --trusted-proxy 10.200.0.1 \
#        --google-client-id ... --google-client-secret ...
# Agent 바이너리는 저장소의 dist/(make agent)가 있으면 /usr/local/share/douve/agent 로 함께 설치한다 (join.sh가 내려줌).
# 이미 /etc/douve/hub.json이 있으면 설정은 건드리지 않고 바이너리·서비스만 갱신한다 (업그레이드: `make upgrade`).
# Ubuntu 26.04(sudo-rs, uutils) / Rocky 9 공통으로 동작하도록 install /dev/stdin 등을 쓰지 않는다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "sudo로 실행하세요"; exit 1; }
BIN=${1:?사용: sudo ./install-hub.sh <douve-hub 바이너리> [init 옵션...]}
shift
HERE=$(cd "$(dirname "$0")" && pwd)
[ -x "$BIN" ] || { echo "실행 파일이 아닙니다: $BIN"; exit 1; }
"$BIN" --version >/dev/null || { echo "이 시스템에서 실행할 수 없는 바이너리입니다"; exit 1; }

# 업그레이드면 먼저 DB를 백업하고 지금 바이너리·Agent 파일을 .prev로 남긴다 (백업이 실패하면 여기서 멈춘다).
# 같은 판을 다시 설치할 때는 .prev를 덮어쓰지 않는다.
if [ -f /etc/douve/hub.json ] && [ -x /usr/local/bin/douve-hub ]; then
  OLD=$(/usr/local/bin/douve-hub --version | awk '{print $2}')
  NEW=$("$BIN" --version | awk '{print $2}')
  STATE_DIR=/var/lib/douve
  BACKUP_DIR=$STATE_DIR/backups
  if [ -f "$STATE_DIR/hub.db" ]; then
    # Hub(DynamicUser)도 이 폴더에 자동 백업을 쓰므로, 없으면 상태 폴더와 같은 주인으로 만든다
    [ -d "$BACKUP_DIR" ] || install -d -m 0700 -o "$(stat -L -c %u "$STATE_DIR")" -g "$(stat -L -c %g "$STATE_DIR")" "$BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pre-upgrade-$OLD-$(date -u +%Y%m%d-%H%M%S).backup"
    echo "[준비] DB 백업: $BACKUP"
    /usr/local/bin/douve-hub backup --output "$BACKUP" >/dev/null
  else
    echo "[준비] $STATE_DIR/hub.db가 없어 DB 백업을 건너뜁니다 (database_path를 바꿨다면 douve-hub backup을 직접 실행하세요)"
  fi
  if [ "$OLD" != "$NEW" ]; then
    echo "[준비] 되돌리기용 보관: $OLD → /usr/local/bin/douve-hub.prev, /usr/local/share/douve/agent.prev"
    cp -a /usr/local/bin/douve-hub /usr/local/bin/douve-hub.prev
    if [ -d /usr/local/share/douve/agent ]; then
      rm -rf /usr/local/share/douve/agent.prev
      cp -a /usr/local/share/douve/agent /usr/local/share/douve/agent.prev
    fi
  fi
fi

echo "[1/5] 바이너리 설치: /usr/local/bin/douve-hub ($("$BIN" --version))"
install -m 0755 -o root -g root "$BIN" /usr/local/bin/douve-hub.new
mv -f /usr/local/bin/douve-hub.new /usr/local/bin/douve-hub

echo "[2/5] Agent 바이너리 (서버 추가용)"
DIST="$HERE/../dist"
if [ -f "$DIST/SHA256SUMS" ] && [ -f "$DIST/VERSION" ]; then
  (cd "$DIST" && sha256sum -c --quiet SHA256SUMS) || { echo "dist/ 체크섬 불일치"; exit 1; }
  install -d -m 0755 -o root -g root /usr/local/share/douve/agent
  for f in douve-agent-linux-amd64 douve-agent-linux-arm64 SHA256SUMS VERSION; do
    install -m 0644 -o root -g root "$DIST/$f" "/usr/local/share/douve/agent/$f"
  done
  if [ -f "$DIST/SHA256SUMS.minisig" ]; then
    install -m 0644 -o root -g root "$DIST/SHA256SUMS.minisig" /usr/local/share/douve/agent/SHA256SUMS.minisig
  else
    rm -f /usr/local/share/douve/agent/SHA256SUMS.minisig
    echo "  ! 서명 없음 (SHA256SUMS.minisig) — Agent는 서명 없는 업데이트를 받지 않습니다"
  fi
  echo "  $(cat "$DIST/VERSION") 설치 — 접속 중인 Agent는 자동으로 이 버전으로 업데이트됨"
else
  echo "  dist/ 없음 — 건너뜀 (make agent 후 다시 실행하면 설치됨)"
fi
# 명령줄 도구(douve login·ssh): 있으면 Hub가 계정 화면에서 내려 준다 (make cli)
if ls "$DIST"/cli/douve-* >/dev/null 2>&1; then
  install -d -m 0755 -o root -g root /usr/local/share/douve/agent/cli
  n=0
  for f in "$DIST"/cli/douve-*; do
    install -m 0644 -o root -g root "$f" "/usr/local/share/douve/agent/cli/$(basename "$f")"
    n=$((n+1))
  done
  echo "  명령줄 도구 ${n}개 설치 (계정 화면에서 내려받기)"
fi

echo "[3/5] 설정 파일"
install -d -m 0700 -o root -g root /etc/douve
if [ -f /etc/douve/hub.json ]; then
  echo "  기존 /etc/douve/hub.json 유지"
elif [ $# -gt 0 ]; then
  /usr/local/bin/douve-hub init --output /etc/douve/hub.json "$@"
else
  echo "  /etc/douve/hub.json이 없습니다. init 옵션을 함께 주세요 (douve-hub init --help)"; exit 1
fi

echo "[4/5] systemd 유닛"
/usr/local/bin/douve-hub install-service
systemctl daemon-reload

echo "[5/5] 서비스 시작"
systemctl enable douve-hub >/dev/null 2>&1
systemctl restart douve-hub
sleep 1
if systemctl is-active -q douve-hub; then
  echo "완료: douve-hub 실행 중"
  journalctl -u douve-hub -n 3 --no-pager -o cat
else
  echo "!! 시작 실패:"; journalctl -u douve-hub -n 20 --no-pager -o cat; exit 1
fi
