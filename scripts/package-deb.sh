#!/bin/sh
# douve-hub .deb 패키지 (amd64·arm64). 이 서버의 dpkg-deb만 쓴다 (CI 없이).
#   make package  →  dist/pkg/douve-hub_<버전>_<arch>.deb
# 들어가는 것: /usr/bin/douve-hub, systemd 유닛(보안 설정 그대로), Agent 배포 파일(/usr/share/douve/agent —
# join.sh 설치와 Agent 자동 업데이트가 여기서 받아 간다), 라이선스 고지.
# 설정 파일(/etc/douve/hub.json)은 만들지 않는다: 설치 뒤 douve-hub init 으로 만든 다음 서비스를 켠다.
# 지울 때 DB(/var/lib/douve)는 남긴다 (비밀·키가 든 데이터를 패키지가 지우지 않게).
set -eu
cd "$(dirname "$0")/.."
DIST=dist
OUT=$DIST/pkg
VERSION=$(cat "$DIST/VERSION")
# Debian 버전은 숫자로 시작: v0.3.1-18-gabc1234 → 0.3.1+18.gabc1234
DEBV=$(echo "$VERSION" | sed 's/^v//; s/-\([0-9]*\)-g/+\1.g/; s/-/./g')
for f in douve-agent-linux-amd64 douve-agent-linux-arm64 SHA256SUMS VERSION THIRD_PARTY_LICENSES-hub.txt; do
    [ -f "$DIST/$f" ] || { echo "$DIST/$f 없음 (make hub-release agent 먼저)"; exit 1; }
done
[ -f "$DIST/SHA256SUMS.minisig" ] || echo "경고: SHA256SUMS.minisig 없음 — Agent가 자동 업데이트를 거부합니다"
mkdir -p "$OUT"
rm -f "$OUT"/douve-hub_*.deb  # 이전 빌드
for arch in amd64 arm64; do
    bin=$DIST/douve-hub-linux-$arch
    [ -f "$bin" ] || { echo "$bin 없음 (make hub-release 먼저)"; exit 1; }
    root=$(mktemp -d)
    chmod 755 "$root"
    trap 'rm -rf "$root"' EXIT
    install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/usr/share/douve/agent" \
        "$root/usr/share/doc/douve-hub"
    install -m 755 "$bin" "$root/usr/bin/douve-hub"
    # 유닛은 바이너리가 만든다 (install-service와 같은 내용, 실행 파일 경로만 다름)
    build/douve-hub install-service --output "$root/usr/lib/systemd/system/douve-hub.service" --bin /usr/bin/douve-hub >/dev/null
    chmod 644 "$root/usr/lib/systemd/system/douve-hub.service"
    for f in douve-agent-linux-amd64 douve-agent-linux-arm64; do install -m 755 "$DIST/$f" "$root/usr/share/douve/agent/$f"; done
    for f in SHA256SUMS SHA256SUMS.minisig VERSION; do
        [ -f "$DIST/$f" ] && install -m 644 "$DIST/$f" "$root/usr/share/douve/agent/$f"
    done
    # 라이선스 고지: make hub-release가 만든 것 (릴리스 작업에는 Go가 없다)
    { cat LICENSE; echo; cat "$DIST/THIRD_PARTY_LICENSES-hub.txt"; } > "$root/usr/share/doc/douve-hub/copyright"
    size=$(du -sk "$root/usr" | cut -f1)
    cat > "$root/DEBIAN/control" <<CONTROL
Package: douve-hub
Version: $DEBV
Architecture: $arch
Maintainer: Douve <noreply@douve.invalid>
Section: admin
Priority: optional
Installed-Size: $size
Recommends: systemd
Homepage: https://github.com/5sick/douve
Description: Douve Hub — 개인 서버 관리와 로그인 관문
 서버 상태·알림, 패스키 로그인, 웹 터미널, 서비스 공개(입구), 비밀값 보관함을
 한 화면에서 관리한다. 각 서버에는 douve-agent를 join.sh로 설치한다.
CONTROL
    cat > "$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ -f /etc/douve/hub.json ]; then
        # 업그레이드: 켜져 있던 서비스만 다시 시작
        systemctl try-restart douve-hub.service || true
    else
        echo "설정을 만든 뒤 서비스를 켜세요:"
        echo "  sudo douve-hub init --public-url https://douve.example.com --email you@example.com"
        echo "  sudo systemctl enable --now douve-hub"
    fi
fi
POSTINST
    cat > "$root/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now douve-hub.service >/dev/null 2>&1 || true
fi
PRERM
    cat > "$root/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
if [ "$1" = purge ]; then
    echo "데이터는 지우지 않았습니다: /var/lib/douve (DB·백업), /etc/douve (설정). 필요 없으면 직접 지우세요."
fi
POSTRM
    chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"
    dpkg-deb --root-owner-group -Zxz --build "$root" "$OUT/douve-hub_${DEBV}_$arch.deb" >/dev/null
    rm -rf "$root"
    trap - EXIT
    echo "$OUT/douve-hub_${DEBV}_$arch.deb"
done
