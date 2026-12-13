'use strict';
// 원격 화면 (docs/desktop.md): 서버의 계정별 가상 화면을 noVNC로 본다. 열 때마다 패스키로 서명하고,
// 서버(Agent)가 그 서명을 직접 확인한 뒤에만 화면을 잇는다. 닫아도 서버의 프로그램은 계속 돈다.

const dq = new URLSearchParams(location.search);
const DESK_KEY = 'douve.desk';
const DESK_DEFAULT = { resize: true, scale: true, clip: true };
let rfb = null;
let deskNode = null;

function deskPrefs() {
  let v = {};
  try { v = JSON.parse(localStorage.getItem(DESK_KEY) || '{}') || {}; } catch (_) { v = {}; }
  const out = {};
  for (const k of Object.keys(DESK_DEFAULT)) out[k] = typeof v[k] === 'boolean' ? v[k] : DESK_DEFAULT[k];
  return out;
}

function saveDeskPrefs(patch) {
  try { localStorage.setItem(DESK_KEY, JSON.stringify({ ...deskPrefs(), ...patch })); } catch (_) { /* */ }
  applyDeskPrefs();
}

function applyDeskPrefs() {
  if (!rfb) return;
  const p = deskPrefs();
  rfb.resizeSession = p.resize;
  rfb.scaleViewport = p.scale;
  rfb.clipViewport = !p.scale;
}

// 글만 든 요소 (verbatim이면 번역하지 않는다)
function mk(tag, text, verbatim) {
  const e = document.createElement(tag);
  if (verbatim) { e.dataset.noI18n = ''; e.textContent = text; } else e.textContent = window.t(text);
  return e;
}

function deskStatus(text) { $('desk-status').textContent = window.t(text); }

function setConnected(on) {
  for (const id of ['desk-paste', 'desk-full', 'desk-close']) $(id).hidden = !on;
  $('desk-connect').hidden = on;
  $('desk-user').disabled = on;
}

const deskUser = () => $('desk-user').value;

function helpBox(lines) {
  const box = $('desk-help');
  box.replaceChildren(...lines.map((l) => (typeof l === 'string' ? mk('p', l) : l)));
  box.hidden = lines.length === 0;
}

function installHelp() {
  helpBox([
    '이 서버에 가상 화면 프로그램(Xvnc)이 없습니다. 서버에서 설치한 뒤 다시 여세요.',
    mk('pre', 'sudo dnf install tigervnc-server            # Rocky · RHEL\nsudo apt install tigervnc-standalone-server   # Ubuntu · Debian', true),
    '화면에 띄울 데스크톱(예: xfce)도 필요합니다. 없으면 xterm 창 하나만 뜹니다.',
  ]);
}

function sessionOf(user) {
  const d = deskNode && deskNode.inventory && deskNode.inventory.desktop;
  return ((d && d.sessions) || []).find((s) => s.account === user);
}

function showSessionState(keepStatus) {
  const s = sessionOf(deskUser());
  $('desk-stop').hidden = !s;
  if (!rfb && !keepStatus) deskStatus(s ? '세션이 떠 있습니다 — 연결하면 이어서 봅니다' : '');
}

async function connectDesk() {
  const btn = $('desk-connect');
  btn.disabled = true;
  helpBox([]);
  deskStatus('패스키 확인 중…');
  const box = $('desk');
  let res;
  try {
    res = await passkeySign('/api/desktop/options', {
      node_id: deskNode.id, user: deskUser(),
      width: Math.max(640, Math.floor(box.clientWidth)), height: Math.max(480, Math.floor(box.clientHeight)),
    }, '/api/desktop/ticket');
  } catch (e) {
    btn.disabled = false;
    deskStatus('');
    if (e.message === 'desktop_not_installed') { installHelp(); return; }
    show(signErrorText(e));
    return;
  }
  if (res.warning) show(res.warning);
  deskStatus('연결 중…');
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  rfb = new NoVNC(box, `${proto}://${location.host}/api/desktop/ws?ticket=${encodeURIComponent(res.ticket)}`, { shared: true });
  applyDeskPrefs();
  rfb.addEventListener('connect', () => {
    deskStatus('연결됨');
    setConnected(true);
    $('desk-stop').hidden = false;
    btn.disabled = false;
    rfb.focus();
  });
  rfb.addEventListener('disconnect', (e) => {
    rfb = null;
    setConnected(false);
    btn.disabled = false;
    deskStatus(e.detail && e.detail.clean ? '닫았습니다 — 서버의 프로그램은 계속 돕니다' : '연결이 끊겼습니다 — 다시 연결하세요');
    refreshNode();
  });
  rfb.addEventListener('securityfailure', () => show('서버 화면이 접속을 거부했습니다.'));
  rfb.addEventListener('clipboard', (e) => {
    if (deskPrefs().clip && e.detail && typeof e.detail.text === 'string') copyOut(e.detail.text);
  });
}

// 서버 화면 → 내 클립보드. 브라우저가 사용자 동작 없이는 막으면 다음 누름·키 입력에 넣는다.
let clipPending = null;
function copyOut(text) {
  if (!text || text.length > 1024 * 1024) return;
  navigator.clipboard.writeText(text).catch(() => { clipPending = text; });
}
function flushClip() {
  if (clipPending === null) return;
  const text = clipPending;
  clipPending = null;
  navigator.clipboard.writeText(text).catch(() => {});
}

// 내 클립보드 → 서버 화면 (누를 때만: 브라우저가 클립보드 읽기를 사용자 동작에만 허용한다)
async function pasteIn() {
  if (!rfb) return;
  try {
    const text = await navigator.clipboard.readText();
    if (!text) { show('클립보드에 글이 없습니다.'); return; }
    rfb.clipboardPasteFrom(text);
    show('서버 화면의 클립보드로 보냈습니다. 화면에서 붙여 넣으세요.', 'ok');
  } catch (_) {
    show('이 브라우저가 클립보드 읽기를 허용하지 않았습니다.');
  }
  rfb.focus();
}

async function stopSession() {
  if (!confirm(window.t('이 계정의 화면 세션을 끝냅니다. 그 안에서 돌던 프로그램도 모두 끝납니다. 계속할까요?'))) return;
  try {
    await api('/api/desktop/stop', { node_id: deskNode.id, user: deskUser() });
    show('세션을 끝냈습니다.', 'ok');
    $('desk-stop').hidden = true;
    deskStatus('');
  } catch (e) { show(e.message); }
}

async function refreshNode() {
  try {
    deskNode = await entryNode(deskNode.id);
    showSessionState(true); // 방금 보여 준 "닫았습니다"·"끊겼습니다"는 그대로 둔다
  } catch (_) { /* 다음에 */ }
}

function initDeskView() {
  const dlg = $('desk-view-dialog');
  const map = { 'dv-resize': 'resize', 'dv-scale': 'scale', 'dv-clip': 'clip' };
  $('desk-view').hidden = false;
  $('desk-view').addEventListener('click', () => {
    const p = deskPrefs();
    for (const [id, k] of Object.entries(map)) $(id).checked = p[k];
    dlg.showModal();
  });
  for (const [id, k] of Object.entries(map)) $(id).addEventListener('change', () => saveDeskPrefs({ [k]: $(id).checked }));
  $('dv-close').addEventListener('click', () => { dlg.close(); if (rfb) rfb.focus(); });
}

async function initDesktop() {
  const nodeId = Number(dq.get('node'));
  try {
    deskNode = await entryNode(nodeId);
  } catch (e) {
    if (e.status === 401) { location.href = `/login?rd=${encodeURIComponent(location.pathname + location.search)}`; return; }
    show(e.message);
    return;
  }
  document.title = `Douve ${window.t('원격 화면')} · ${deskNode.name}`;
  $('desk-title').textContent = deskNode.name;
  const inv = deskNode.inventory || {};
  const users = inv.terminal_users || [];
  if (!deskNode.connected) { show('이 서버가 지금 Douve에 접속해 있지 않습니다.'); return; }
  if (!inv.desktop) {
    helpBox(['원격 화면이 꺼져 있거나, 이 서버의 Agent가 아직 지원하지 않는 판입니다.', '관리자가 설정 → 기능에서 "원격 화면"을 켜면 1분쯤 뒤부터 쓸 수 있습니다.']);
    return;
  }
  if (!users.length) { show('이 서버에서 화면을 열 수 있는 계정이 없습니다 (sudo/wheel 그룹의 일반 계정 필요).'); return; }
  const sel = $('desk-user');
  sel.replaceChildren(...users.map((u) => Object.assign(document.createElement('option'), { value: u, textContent: u })));
  if (dq.get('user') && users.includes(dq.get('user'))) sel.value = dq.get('user');
  sel.hidden = users.length < 2;
  sel.addEventListener('change', () => showSessionState());
  if (!inv.desktop.xvnc) { installHelp(); return; }
  initDeskView();
  $('desk-connect').hidden = false;
  $('desk-connect').addEventListener('click', connectDesk);
  $('desk-close').addEventListener('click', () => { if (rfb) rfb.disconnect(); });
  $('desk-stop').addEventListener('click', stopSession);
  $('desk-paste').addEventListener('click', pasteIn);
  $('desk-full').addEventListener('click', () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else $('desk').requestFullscreen().catch(() => {});
  });
  document.addEventListener('pointerdown', flushClip, true);
  document.addEventListener('keydown', flushClip, true);
  showSessionState();
  if (!inv.desktop.desktop) show('이 서버에서 데스크톱을 찾지 못했습니다. 계정이 따로 정해 두지 않았다면 빈 화면이나 xterm만 뜹니다.');
}

document.addEventListener('DOMContentLoaded', initDesktop);
