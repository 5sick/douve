'use strict';
// 서버·앱에서 자주 쓰는 명령 (앱 페이지의 명령 목록, 터미널의 "명령" 창). 붙여 넣기만 하고 실행은 사람이 한다.

// 셸에 그대로 붙여 넣을 수 있게 (공백·따옴표가 있는 경로)
const shq = (v) => (/^[A-Za-z0-9_./@:=+-]+$/.test(v) ? v : `'${v.replace(/'/g, `'\\''`)}'`);

// 그 서버 터미널에서 칠 명령: 로그·다시 시작·상태. 계정 앱은 그 계정의 Podman으로.
function appCommands(app) {
  const out = [];
  const first = (app.containers || [])[0]?.name;
  if (app.kind === 'quadlet') {
    const u = shq(app.unit);
    if (app.owner) {
      out.push(['로그', `journalctl --user-unit ${u} -f -n 100`]);
      out.push(['재시작', `systemctl --user -M ${app.owner}@ restart ${u}`]);
      out.push(['상태', `systemctl --user -M ${app.owner}@ status ${u}`]);
    } else {
      out.push(['로그', `journalctl -u ${u} -f -n 100`]);
      out.push(['재시작', `systemctl restart ${u}`]);
      out.push(['상태', `systemctl status ${u}`]);
    }
    out.push(['설정 파일', (app.files || [])[0] || app.dir]);
    return out;
  }
  if (app.owner) {
    const pre = `sudo -u ${app.owner} env XDG_RUNTIME_DIR=/run/user/$(id -u ${app.owner}) podman`;
    if (first) out.push(['로그', `${pre} logs -f --tail 100 ${shq(first)}`]);
    const names = (app.containers || []).map((c) => shq(c.name)).join(' ');
    if (names) out.push(['재시작', `${pre} restart ${names}`]);
    out.push(['목록', `${pre} ps -a --filter label=com.docker.compose.project=${shq(app.name)}`]);
  } else {
    const bin = app.engine === 'podman' ? 'podman' : 'docker';
    const cd = `cd ${shq(app.dir)} && ${bin} compose`;
    out.push(['로그', `${cd} logs -f --tail 100`]);
    out.push(['재시작', `${cd} restart`]);
    out.push(['목록', `${cd} ps`]);
  }
  out.push(['설정 파일', (app.files || []).join(' ')]);
  return out;
}

// 서버 기본 명령 (터미널 "명령" 창)
const SERVER_COMMANDS = [
  ['디스크', 'df -h -x tmpfs -x devtmpfs'],
  ['큰 폴더 (지금 폴더 아래)', 'du -xh --max-depth=1 . 2>/dev/null | sort -h | tail -n 15'],
  ['메모리', 'free -h'],
  ['많이 쓰는 프로세스', 'ps aux --sort=-%mem | head -n 15'],
  ['실패한 서비스', 'systemctl --failed'],
  ['최근 오류 로그', 'journalctl -p err -b -n 50 --no-pager'],
  ['열린 포트', 'sudo ss -tlnp'],
  ['컨테이너', 'sudo docker ps -a 2>/dev/null || sudo podman ps -a'],
];

// 내 명령: 이 브라우저에 저장. node가 null이면 모든 서버, 아니면 그 서버에서만.
const MY_COMMANDS_KEY = 'douve.commands';
const MY_COMMANDS_MAX = 50;
function myCommands() {
  try {
    const v = JSON.parse(localStorage.getItem(MY_COMMANDS_KEY) || '[]');
    return Array.isArray(v) ? v.filter((x) => x && typeof x.cmd === 'string' && x.cmd) : [];
  } catch (_) { return []; }
}
function saveMyCommands(list) {
  try { localStorage.setItem(MY_COMMANDS_KEY, JSON.stringify(list.slice(0, MY_COMMANDS_MAX))); return true; } catch (_) { return false; }
}
// 붙여 넣으면 바로 실행되지 않게 한 줄로 (줄바꿈은 공백으로, 앞뒤 공백 없이)
function oneLineCommand(s) {
  return String(s || '').replace(/[\r\n]+/g, ' ').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '').trim().slice(0, 500);
}
