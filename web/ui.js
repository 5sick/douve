'use strict';
// 화면 공용 (서버·서비스·설정·보안·홈·앱·백업·기록 화면): 숫자·시각 표시, el(), 막대, 알림·알림 끄기, 터미널 신뢰 목록
// 승인 배너, 서버 작업 서명(appAction), 목록·아이콘 도우미. app.js의 공용 함수($, api, show, withReauth, fmtTime)를 쓴다.

// 알림을 끄고 켠 뒤 다시 그리기 (서버 화면이 정한다)
let onAlertsChanged = () => {};

const POLL_MS = 5000;

function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}
const fmtRate = (n) => `${fmtBytes(n)}/s`;
const pct = (used, total) => (total > 0 ? (100 * used) / total : 0);

function fmtAgo(sec) {
  if (sec < 60) return `${Math.max(0, Math.round(sec))}초 전`;
  if (sec < 3600) return `${Math.round(sec / 60)}분 전`;
  if (sec < 86400) return `${Math.round(sec / 3600)}시간 전`;
  return `${Math.round(sec / 86400)}일 전`;
}

function fmtUptime(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  return d > 0 ? `${d}일 ${h}시간` : `${h}시간 ${Math.floor((sec % 3600) / 60)}분`;
}

function el(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  e.append(...children);
  return e;
}

function bar(label, value, detail) {
  const level = value >= 90 ? ' crit' : value >= 75 ? ' warn' : '';
  const fill = el('div', { class: `fill${level}` });
  fill.style.width = `${Math.min(100, value).toFixed(1)}%`; // CSP상 style 속성 대신 CSSOM
  return el('div', { class: 'bar' }, [
    el('div', { class: 'lbl' }, [el('span', { text: label }), el('span', { text: detail })]),
    el('div', { class: 'track' }, [fill]),
  ]);
}

function statusText(n, now) {
  if (n.connected) return '접속 중';
  if (!n.last_seen_at) return '아직 접속한 적 없음';
  return `응답 없음 · ${fmtAgo(now - n.last_seen_at)}`;
}

// 서버 작업 서명 (앱 옮기기·배포·값 보기·Agent 제거): 서명 → Hub 확인 → 서버가 다시 확인 → 결과
async function appAction(body) {
  const { rid } = await passkeySign('/api/compose/action/options', body, '/api/compose/action');
  return waitDone('/api/compose/action/status', rid);
}

// 알림 끄기 (관리자: /api/nodes가 mutes를 줄 때만 버튼을 보여 준다)
let muteTarget = null;
function openMute(n, a) {
  muteTarget = { node_id: n.id, rule: a.rule };
  $('mute-what').textContent = withName(n.name, a.message);
  $('mute-dialog').showModal();
}

function initMuteDialog() {
  if (!$('mute-dialog') || $('mute-dialog').dataset.ready) return;
  $('mute-dialog').dataset.ready = '1';
  $('mute-cancel').addEventListener('click', () => $('mute-dialog').close());
  for (const b of document.querySelectorAll('.mute-choice'))
    b.addEventListener('click', async () => {
      try {
        await api('/api/alerts/mute', { ...muteTarget, mode: b.dataset.mode });
        $('mute-dialog').close();
        show('알림을 껐습니다.', 'ok');
        onAlertsChanged();
      } catch (e) { show(e.message); }
    });
}

// 알림 문구가 서버 이름으로 시작하면("node2 응답 없음") 이름을 다시 붙이지 않는다
const withName = (name, msg) => (msg && name && msg.startsWith(name) ? msg : `${name} — ${msg}`);

const MUTE_MODE = { paused: '일부러 꺼 둠 — 정상이 되면 저절로 풀림', forever: '계속 끔' };

function renderAlerts(nodes, mutes) {
  const box = $('alerts');
  const items = [];
  for (const n of nodes) for (const a of n.alerts) items.push({ n, a });
  const canMute = Array.isArray(mutes);
  if (canMute) initMuteDialog();
  box.replaceChildren(...items.map(({ n, a }) => {
    const line = el('div', { class: 'alert-row' }, [
      el('span', { class: 'alert-line' }, [icon('triangle-alert', 16), ` ${withName(n.name, a.message)} (${fmtTime(a.started_at)}부터)`])]);
    if (canMute && a.rule !== 'offline') {
      const b = el('button', { class: 'small', text: '알림 끄기…' });
      b.addEventListener('click', () => openMute(n, a));
      line.append(b);
    }
    return line;
  }));
  box.hidden = items.length === 0;
  const mbox = $('mutes-box');
  if (!mbox) return;
  const list = canMute ? mutes : [];
  mbox.hidden = list.length === 0;
  $('mutes-title').textContent = `꺼 둔 알림 ${list.length}개`;
  const names = Object.fromEntries(nodes.map((n) => [n.id, n.name]));
  $('mutes').replaceChildren(...list.map((m) => {
    const on = el('button', { class: 'small', text: '다시 켜기' });
    on.addEventListener('click', async () => {
      try { await api('/api/alerts/unmute', { node_id: m.node_id, rule: m.rule }); onAlertsChanged(); } catch (e) { show(e.message); }
    });
    const how = m.mode === 'muted' && m.until ? `${fmtTime(m.until)}까지` : MUTE_MODE[m.mode] || m.mode;
    return el('li', {}, [el('div', { class: 'li-row' }, [
      el('div', {}, [el('div', { 'data-no-i18n': '', text: withName(String(names[m.node_id] || m.node_id), m.message || m.rule) }),
        el('div', { class: 'meta', text: how })]), on])]);
  }));
}

// 터미널 신뢰 목록: 패스키 추가·삭제, 역할·서버 권한 변경은 관리자가 패스키로 승인해야 서버(Agent)에 반영된다.
// 서버는 승인 없는 변경을 받지 않는다 (Hub가 장악돼도 공격자 패스키를 넣을 수 없게).
let trustNodeNames = {};
function trustKeyLine(kind, k, names) {
  const scope = k.admin ? '관리자' : (k.logins || []).length
    ? `${window.t('서버 계정')}: ${k.logins.map((l) => `${l.account}@${trustNodeNames[l.node] || `#${l.node}`}`).join(', ')}`
    : `허락된 서버: ${k.nodes.join(', ')}`;
  return el('li', {}, [el('span', { text: kind }), ': ',
    el('span', { 'data-no-i18n': '', text: `${k.user} · ${names[k.id] || '-'}` }), ' (', el('span', { text: scope }), ')']);
}

let trustAdmin = null; // 관리자만 신뢰 목록을 본다 (처음 한 번 역할 확인)

async function loadTrust(nodes) {
  const box = $('trust-banner');
  if (trustAdmin === null) trustAdmin = await api('/api/summary').then((x) => x.role === 'admin', () => false);
  if (!trustAdmin) return;
  let st;
  try {
    st = await api('/api/terminal/trust');
  } catch (_) { box.hidden = true; return; }
  trustNodeNames = Object.fromEntries((st.nodes || []).map((n) => [n.id, n.name]));
  const items = [];
  if (st.pending) {
    const cur = new Map(st.keys.map((k) => [k.id, k]));
    const want = new Map(st.desired.map((k) => [k.id, k]));
    const lines = [];
    for (const [id, k] of want) {
      if (!cur.has(id)) lines.push(trustKeyLine('추가됨', k, st.key_names));
      else if (JSON.stringify(cur.get(id)) !== JSON.stringify(k)) lines.push(trustKeyLine('바뀜', k, st.key_names));
    }
    for (const [id, k] of cur) if (!want.has(id)) lines.push(trustKeyLine('제거됨', k, st.key_names));
    if ((st.backup_key || '') !== (st.desired_backup_key || ''))
      lines.push(el('li', {}, [st.desired_backup_key ? window.t('백업 복구 키 등록·변경') : window.t('백업 복구 키 제거'),
        ...(st.desired_backup_key ? [' ', el('code', { 'data-no-i18n': '', text: st.desired_backup_key.slice(0, 12) })] : [])]));
    const btn = el('button', { class: 'primary small', text: '패스키로 승인' });
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await passkeySign('/api/terminal/trust/options', {}, '/api/terminal/trust/sign');
        show('승인했습니다. 서버들에 반영합니다.', 'ok');
        setTimeout(() => loadTrust(nodes), 1500);
      } catch (e) {
        show(e.name ? friendlyWebAuthnError(e) : e.message);
      }
      btn.disabled = false;
    });
    items.push(el('strong', { text: '신뢰 목록에 승인되지 않은 변경이 있습니다.' }),
      el('p', { class: 'meta', text: '서버는 관리자 패스키로 승인한 목록의 패스키로만 터미널을 엽니다. 승인 전까지 아래 변경은 서버에 반영되지 않습니다.' }),
      el('ul', {}, lines),
      el('div', {}, [btn]));
  }
  const behind = st.nodes.filter((n) => n.connected && (n.error || (n.version || 0) < st.version));
  if (behind.length) {
    items.push(el('strong', { text: '터미널 신뢰 목록이 아직 반영되지 않은 서버' }),
      el('ul', {}, behind.map((n) => el('li', {}, [el('span', { 'data-no-i18n': '', text: n.name }), ': ',
        el('span', { text: n.error || `버전 ${n.version || 0} / ${st.version}` })]))));
  }
  box.replaceChildren(...items);
  box.hidden = items.length === 0;
}

function listOrNone(id, items, render, none) {
  const ul = $(id);
  ul.replaceChildren(...(items.length ? items.map(render) : [el('li', { class: 'none', text: none })]));
}

function letterAvatar(name) {
  let h = 0;
  for (const c of name) h = (h * 31 + c.codePointAt(0)) % 360;
  const d = el('span', { class: 'letter', text: (name.trim()[0] || '?').toUpperCase() });
  d.style.background = `hsl(${h} 55% 52%)`;
  return d;
}

function tileIcon(item) {
  const box = el('span', { class: 'ico' });
  const img = el('img', { alt: '', loading: 'lazy', src: item.icon_url });
  img.addEventListener('error', () => box.replaceChildren(letterAvatar(item.name)));
  box.append(img);
  return box;
}
