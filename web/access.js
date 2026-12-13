'use strict';
// 출입 기록 (/access): 서버의 SSH 로그인·sudo·계정·파일·포트 기록. 이슈 처리는 보안 화면.

const ACCESS_SEV = { crit: '심각', warn: '주의', info: '기록' };

async function loadAccess() {
  const d = await api(`/api/security?kind=${encodeURIComponent($('kind').value)}`);
  listOrNone('events', d.events, (e) => el('li', {}, [
    el('div', { class: 'li-row' }, [
      el('span', {}, [el('span', { class: `tag sev-${e.severity}`, text: ACCESS_SEV[e.severity] || e.severity }), el('span', { text: ` ${e.summary}` })]),
      el('span', { class: 'meta', text: `${e.node} · ${fmtTime(e.ts)}` }),
    ]),
    e.via ? el('div', { class: 'meta', text: `Douve 터미널 — ${e.via} (알리지 않음)` })
      : e.status === 'ignored' ? el('div', { class: 'meta', text: '무시 중인 이슈' }) : '',
  ]), '기록 없음');
}

document.addEventListener('DOMContentLoaded', () => {
  if (document.body.dataset.page !== 'access') return;
  $('kind').addEventListener('change', () => loadAccess().catch((e) => show(e.message)));
  loadAccess().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
});
