'use strict';
// 터미널 기록: 녹화 목록(누가·어디서·언제·얼마나), 재생, 그 세션의 감사 기록·보안 사건.
// 관리자는 전부, 운영자는 자기가 연 것만 (서버가 거른다). 지우기는 관리자만.

let recs = { recordings: [], can_delete: false };
const q = new URLSearchParams(location.search);

const fmtDur = (sec) => (sec < 60 ? `${sec}초` : sec < 3600 ? `${Math.floor(sec / 60)}분 ${sec % 60}초` : `${Math.floor(sec / 3600)}시간 ${Math.floor((sec % 3600) / 60)}분`);
// 정보 파일이 없는 예전 녹화: 파일 이름의 UTC 시각
const startOf = (r) => r.started || Math.floor(Date.UTC(+r.date.slice(0, 4), +r.date.slice(4, 6) - 1, +r.date.slice(6, 8),
  +r.time.slice(0, 2), +r.time.slice(2, 4), +r.time.slice(4, 6)) / 1000);

function option(value, text, selected) {
  const o = el('option', { value, text });
  o.selected = selected;
  return o;
}

function fillFilters() {
  const nodes = new Map();
  const who = new Set();
  for (const r of recs.recordings) {
    nodes.set(String(r.node_id || r.node), r.node_name || r.node);
    if (r.email) who.add(r.email);
  }
  const curN = $('f-node').value || q.get('node') || '';
  $('f-node').replaceChildren(option('', '모든 서버', !curN), ...[...nodes].map(([id, name]) => Object.assign(option(id, name, id === curN), { 'data-no-i18n': '' })));
  const curW = $('f-who').value;
  $('f-who').replaceChildren(option('', '모든 사람', !curW), ...[...who].sort().map((e) => Object.assign(option(e, e, e === curW), { 'data-no-i18n': '' })));
  $('f-who').hidden = !recs.can_delete || who.size < 2; // 운영자는 자기 것만 보인다
}

function events(r, box) {
  box.replaceChildren(el('div', { class: 'meta', text: '불러오는 중…' }));
  api(`/api/terminal/recordings/${encodeURIComponent(r.name)}/events`).then(({ audit, security }) => {
    const rows = [
      ...audit.map((a) => ({ ts: a.ts, kind: 'audit', text: `${a.event} · ${a.detail}` })),
      ...security.map((e) => ({ ts: e.ts, kind: e.severity, text: `${e.summary}${e.via ? ` · ${e.via}` : ''}` })),
    ].sort((a, b) => a.ts - b.ts);
    box.replaceChildren(rows.length ? el('ul', { class: 'list events' }, rows.map((x) => el('li', { class: 'li-row' }, [
      el('span', { class: 'meta', text: fmtTime(x.ts) }),
      el('span', { class: x.kind === 'audit' ? '' : `tag sev-${x.kind === 'crit' ? 'crit' : x.kind === 'warn' ? 'warn' : 'info'}`, 'data-no-i18n': '', text: x.text }),
    ]))) : el('div', { class: 'meta', text: '관련 기록이 없습니다.' }));
  }).catch((e) => box.replaceChildren(el('div', { class: 'meta', text: e.message })));
}

function row(r) {
  const start = startOf(r);
  const dur = r.ended ? r.ended - start : 0;
  const tags = [];
  if (r.live) tags.push(el('span', { class: 'tag', text: '진행 중' }));
  if (r.resumes) tags.push(el('span', { class: 'tag', text: `다시 붙음 ${r.resumes}번` }));
  if (!r.email) tags.push(el('span', { class: 'tag', title: '이 기능 전에 만든 녹화라 연 사람을 알 수 없습니다', text: '예전 녹화' }));
  const play = el('button', { class: 'small primary', text: '재생' });
  play.addEventListener('click', () => window.open(`/terminal?replay=${encodeURIComponent(r.name)}`, '_blank', 'noopener'));
  const more = el('button', { class: 'small', text: '관련 기록' });
  const box = el('div', { class: 'rec-events', hidden: '' });
  more.addEventListener('click', () => {
    box.hidden = !box.hidden;
    if (!box.hidden) events(r, box);
  });
  const actions = [play, more];
  if (recs.can_delete) {
    const del = el('button', { class: 'small danger', text: '삭제' });
    del.addEventListener('click', async () => {
      if (!confirm(window.t('이 녹화를 지울까요? 되돌릴 수 없습니다.'))) return;
      try {
        await withReauth(() => api('/api/terminal/recordings/delete', { names: [r.name] }));
        show('지웠습니다.', 'ok');
        load().catch((e) => show(e.message));
      } catch (e) { show(e.message); }
    });
    actions.push(del);
  }
  const what = [r.node_name || r.node, r.account || r.user, r.email].filter(Boolean).join(' · ');
  const meta = [fmtTime(start), r.ended ? fmtDur(dur) : '', fmtBytes(r.bytes ?? r.size), r.reason || ''].filter(Boolean);
  return el('li', { 'data-rec': r.name }, [
    el('div', { class: 'li-row' }, [
      el('div', {}, [el('strong', { 'data-no-i18n': '', text: what }), ' ', ...tags]),
      el('div', { class: 'action-line' }, actions),
    ]),
    el('div', { class: 'meta' }, meta.map((m, i) => el('span', i === 0 ? { 'data-no-i18n': '', text: m } : { text: ` · ${m}` }))),
    box,
  ]);
}

function render() {
  const node = $('f-node').value;
  const who = $('f-who').value;
  const text = $('f-q').value.trim().toLowerCase();
  const list = recs.recordings.filter((r) => (!node || String(r.node_id || r.node) === node) && (!who || r.email === who)
    && (!text || [r.node_name, r.node, r.account, r.user, r.email, r.name].some((v) => (v || '').toLowerCase().includes(text))));
  $('summary').textContent = `${window.t('녹화')} ${list.length}`;
  $('recs').replaceChildren(...(list.length ? list.slice(0, 300).map(row) : [el('li', { class: 'meta', text: '녹화가 없습니다.' })]));
}

async function load() {
  recs = await api('/api/terminal/recordings');
  $('scope-note').textContent = recs.can_delete ? '' : window.t('내가 연 터미널만 보입니다.');
  fillFilters();
  render();
}

document.addEventListener('DOMContentLoaded', () => {
  for (const id of ['f-node', 'f-who']) $(id).addEventListener('change', render);
  $('f-q').addEventListener('input', render);
  load().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname + location.search)}`;
    else show(e.message);
  });
});
