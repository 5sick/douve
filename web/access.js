'use strict';
// 출입 기록 (/access): 누가 언제 어느 서버에 들어와 무엇을 했나를 한 목록으로 (GET /api/access).
// Douve로 들어온 일(감사 기록)과 서버에서 직접 일어난 일(보안 사건), Douve 로그인. 거르기: 서버·사람·종류·기간·찾기.
// 이슈 처리(확인·무시)는 보안 화면.

const ACCESS_SEV = { crit: '심각', warn: '주의', info: '기록' };
const ACCESS_KIND = { douve: 'Douve', file: '파일', change: '변경', login: '로그인' };
const ACCESS_EVENT = {
  terminal_opened: '웹 터미널 열기', terminal_resumed: '웹 터미널 다시 연결', terminal_closed: '웹 터미널 닫기',
  ssh_approved: 'douve ssh 승인', ssh_opened: 'douve ssh 접속', ssh_closed: 'douve ssh 끝',
  desktop_opened: '원격 화면 열기', desktop_closed: '원격 화면 닫기', desktop_stopped: '원격 화면 종료', desktop_failed: '원격 화면 실패',
  file_uploaded: '파일 올림', file_downloaded: '파일 내려받기', file_transfer_failed: '파일 전송 실패',
  app_action_requested: '앱 작업 요청', app_restart: '앱 재시작', app_restart_failed: '앱 재시작 실패',
  app_logs: '앱 로그 보기', app_logs_failed: '앱 로그 보기 실패', app_deploy: '앱 배포', app_deploy_failed: '앱 배포 실패',
  app_import: '앱 옮겨 오기', app_import_failed: '앱 옮겨 오기 실패', app_deploy_cli: '서버에서 배포',
  agent_uninstall: 'Agent 제거', agent_uninstall_failed: 'Agent 제거 실패',
  secret_reveal: '비밀값 보기', secret_reveal_failed: '비밀값 보기 실패', secret_copy: '비밀값 복사', secret_copy_failed: '비밀값 복사 실패',
  vault_put: '비밀값 저장', vault_delete: '비밀값 삭제',
  checkup_fix_requested: '점검 고치기 요청', checkup_fixed: '점검 고침', checkup_fix_failed: '점검 고치기 실패',
  login: '로그인', logout: '로그아웃함', login_failed: '로그인 실패', login_denied: '로그인 거절',
  recovery_login: '복구 로그인', recovery_failed: '복구 로그인 실패', cli_login_approved: 'CLI 로그인 승인',
};
const accessFailed = (ev) => /_failed$|_denied$/.test(ev);

const accessState = { items: [], next: 0, skip: 0, more: false, seq: 0, loaded: false };

function accessOption(value, text, selected, raw) {
  const o = el('option', raw ? { value, text, 'data-no-i18n': '' } : { value, text });
  o.selected = selected;
  return o;
}

function accessFilters(d) {
  const curN = accessState.loaded ? $('f-node').value : new URLSearchParams(location.search).get('node') || '';
  $('f-node').replaceChildren(accessOption('', '모든 서버', !curN),
    ...d.nodes.map((n) => accessOption(String(n.id), n.name, String(n.id) === curN, true)));
  const curW = $('f-who').value;
  $('f-who').replaceChildren(accessOption('', '모든 사람', !curW), ...[...d.people].sort().map((e) => accessOption(e, e, e === curW, true)));
}

function accessRow(e) {
  let tag;
  if (e.kind === 'server') tag = el('span', { class: `tag sev-${e.severity}`, text: ACCESS_SEV[e.severity] || e.severity });
  else tag = el('span', { class: `tag${accessFailed(e.event) ? ' sev-warn' : ''}`, text: ACCESS_KIND[e.kind] || e.kind });
  const head = e.kind === 'server'
    ? [el('span', { text: ` ${e.text}` })]
    : [el('span', { text: ` ${ACCESS_EVENT[e.event] || e.event}` }), e.text ? el('span', { class: 'meta', 'data-no-i18n': '', text: ` ${e.text}` }) : ''];
  const meta = [e.node || '', e.kind === 'server' ? '' : e.who || '', e.ip || ''].filter(Boolean).join(' · ');
  const right = el('span', { class: 'meta' }, [el('span', { 'data-no-i18n': '', text: meta ? `${meta} · ` : '' }), el('span', { text: fmtTime(e.ts) })]);
  const extra = [];
  if (e.kind === 'server' && e.who) extra.push(el('div', { class: 'meta', text: `Douve 터미널 — ${e.who} (알리지 않음)` }));
  else if (e.kind === 'server' && e.status === 'ignored') extra.push(el('div', { class: 'meta', text: '무시 중인 이슈' }));
  if (e.recording) {
    const play = el('button', { class: 'small', type: 'button', text: '녹화 재생' });
    play.addEventListener('click', () => window.open(`/terminal?replay=${encodeURIComponent(e.recording)}`, '_blank', 'noopener'));
    extra.push(el('div', {}, [play]));
  }
  return el('li', {}, [el('div', { class: 'li-row' }, [el('span', {}, [tag, ...head]), right]), ...extra]);
}

async function loadAccess(append) {
  const seq = ++accessState.seq;
  const p = new URLSearchParams();
  for (const [k, id] of [['node', 'f-node'], ['who', 'f-who'], ['kind', 'f-kind'], ['days', 'f-days'], ['q', 'f-q']]) {
    const v = $(id).value.trim();
    if (v) p.set(k, v);
  }
  if (!accessState.loaded) { // 처음 열 때 ?node= (서버 화면에서 넘어온 경우)
    const n = new URLSearchParams(location.search).get('node');
    if (n) p.set('node', n);
  }
  if (append) { p.set('before', accessState.next); p.set('skip', accessState.skip); }
  $('more').disabled = true;
  const d = await api(`/api/access?${p}`);
  if (seq !== accessState.seq) return; // 그새 거르기를 바꿈
  if (!append) accessFilters(d);
  accessState.loaded = true;
  accessState.items = append ? accessState.items.concat(d.items) : d.items;
  Object.assign(accessState, { next: d.next, skip: d.skip, more: d.more });
  listOrNone('events', accessState.items, accessRow, '이 조건의 기록 없음');
  $('more').hidden = !d.more;
  $('more').disabled = false;
}

document.addEventListener('DOMContentLoaded', () => {
  if (document.body.dataset.page !== 'access') return;
  const fail = (e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname + location.search)}`;
    else show(e.message);
  };
  const reload = () => loadAccess(false).catch(fail);
  for (const id of ['f-node', 'f-who', 'f-kind', 'f-days']) $(id).addEventListener('change', reload);
  let t = 0;
  $('f-q').addEventListener('input', () => { clearTimeout(t); t = setTimeout(reload, 300); });
  $('more').addEventListener('click', () => loadAccess(true).catch(fail));
  reload();
});
