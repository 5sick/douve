# Douve 원격 화면 세션 (계정 권한, systemd 유닛 안에서 /bin/sh로 실행). docs/desktop.md
# 가상 화면(Xvnc)을 TCP 없이 유닉스 소켓으로만 띄우고, 그 화면에서 데스크톱을 시작한다.
# 데스크톱이 끝나면 화면도 끝낸다. 실패 이유는 $d/error 에 한 줄로 남긴다 (Agent가 읽어 화면에 보여 준다).
d=${RUNTIME_DIRECTORY:?}
fail() { echo "$1" > "$d/error"; exit 1; }
rm -f "$d/error" "$d/vnc.sock" "$d/display"
command -v Xvnc >/dev/null 2>&1 || fail "no-xvnc"
command -v xauth >/dev/null 2>&1 || fail "no-xauth"

# 빈 화면 번호 (다른 계정·기존 vncserver와 겹치지 않게)
n=50
while [ -e "/tmp/.X11-unix/X$n" ] || [ -e "/tmp/.X$n-lock" ]; do
  n=$((n+1)); [ "$n" -gt 250 ] && fail "no-display"
done

# X 접속 쿠키: 없으면 같은 서버의 다른 계정이 이 화면에 붙어 입력을 엿볼 수 있다
umask 077
XAUTHORITY="$d/Xauthority"; export XAUTHORITY
cookie=$(mcookie 2>/dev/null) || cookie=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
xauth -q -f "$XAUTHORITY" add ":$n" . "$cookie" || fail "xauth"

Xvnc ":$n" -auth "$XAUTHORITY" -rfbport -1 -rfbunixpath "$d/vnc.sock" -rfbunixmode 0600 \
  -SecurityTypes None -nolisten tcp -geometry "${DOUVE_DESK_GEOMETRY:-1600x900}" -depth 24 \
  -desktop "$(id -un)@$(hostname)" > "$d/xvnc.log" 2>&1 &
xpid=$!
i=0
while [ ! -S "$d/vnc.sock" ]; do
  i=$((i+1))
  kill -0 "$xpid" 2>/dev/null || fail "xvnc-exit"
  [ "$i" -gt 100 ] && { kill "$xpid"; fail "xvnc-timeout"; }
  sleep 0.1
done
echo "$n" > "$d/display"

DISPLAY=":$n"; export DISPLAY
unset WAYLAND_DISPLAY
XDG_SESSION_TYPE=x11; export XDG_SESSION_TYPE
cd "$HOME" 2>/dev/null || cd /
s=""
if [ -x "$HOME/.config/douve/desktop-session" ]; then
  s="$HOME/.config/douve/desktop-session"
else
  for c in gnome-session startxfce4 startplasma-x11 mate-session xterm; do
    if command -v "$c" >/dev/null 2>&1; then s=$c; break; fi
  done
fi
if [ -z "$s" ]; then
  echo "no-session" > "$d/error" # 화면은 뜨지만 보여 줄 프로그램이 없다
  wait "$xpid"; exit 1
fi
echo "$s" > "$d/session"
if command -v dbus-run-session >/dev/null 2>&1; then dbus-run-session -- "$s"; else "$s"; fi
kill "$xpid" 2>/dev/null
wait "$xpid" 2>/dev/null
exit 0
