'use strict';
// 터미널 여러 개 (탭·나란히). 탭마다 터미널 화면(/terminal?node=&user=&tab=)을 같은 출처 iframe으로 넣는다 —
// 패스키 서명·끊겨도 이어서·찾기·보기·파일은 그 화면 그대로. 연 탭 목록은 이 탭(sessionStorage)에 두어
// 새로 고침하면 같은 탭들이 저마다 다시 붙는다.
// /terminals?from=<node>&user=<계정>: 터미널 화면의 "탭으로" — 그 세션을 첫 탭(tab id '')으로 이어받는다.

const TABS_KEY = 'douve.terms.tabs';
let tabs = []; // { id, node, user, name, state: 'opening'|'live'|'lost'|'ended' }
let active = '';
let side = false;
let nodes = [];

function saveTabs() {
  try { sessionStorage.setItem(TABS_KEY, JSON.stringify({ tabs: tabs.map(({ id, node, user, name }) => ({ id, node, user, name })), active, side })); } catch (_) { /* */ }
}

function loadTabs() {
  try {
    const v = JSON.parse(sessionStorage.getItem(TABS_KEY) || 'null');
    if (v && Array.isArray(v.tabs)) return v;
  } catch (_) { /* */ }
  return null;
}

const frameOf = (id) => document.querySelector(`iframe[data-tab="${CSS.escape(id)}"]`);

function render() {
  const bar = $('tabs');
  bar.replaceChildren(...tabs.map((t) => {
    const b = document.createElement('button');
    b.className = `term-tab state-${t.state || 'opening'}`;
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', String(t.id === active));
    b.dataset.tab = t.id;
    const label = document.createElement('span');
    label.dataset.noI18n = '';
    label.textContent = `${t.name || `#${t.node}`} · ${t.user}`;
    const x = document.createElement('span');
    x.className = 'tab-close';
    x.textContent = '✕';
    x.title = window.t('탭 닫기 (셸도 끝냄)');
    x.setAttribute('role', 'button');
    x.addEventListener('click', (e) => { e.stopPropagation(); closeTab(t.id); });
    b.append(label, x);
    b.addEventListener('click', () => select(t.id));
    return b;
  }));
  for (const f of document.querySelectorAll('#panes iframe')) {
    f.hidden = !side && f.dataset.tab !== active;
    f.classList.toggle('active', f.dataset.tab === active);
  }
  $('panes').classList.toggle('split', side);
  // 나란히: 둘까지는 옆으로, 셋부터는 2열 격자 (CSSOM — CSP상 style 속성 대신)
  $('panes').style.setProperty('grid-template-columns', side ? `repeat(${Math.min(Math.max(tabs.length, 1), 2)}, minmax(0, 1fr))` : '');
  $('layout').setAttribute('aria-pressed', String(side));
  $('empty').hidden = tabs.length > 0;
  saveTabs();
}

function select(id) {
  active = id;
  render();
  const f = frameOf(id);
  try { f && f.contentWindow.term && f.contentWindow.term.focus(); } catch (_) { /* 아직 로드 중 */ }
}

function openTab(t) {
  tabs.push(t);
  const f = document.createElement('iframe');
  f.dataset.tab = t.id;
  f.title = `${t.name || t.node} · ${t.user}`;
  f.src = `/terminal?node=${t.node}&user=${encodeURIComponent(t.user)}&tab=${encodeURIComponent(t.id)}`;
  $('panes').append(f);
  active = t.id;
  render();
}

// 닫기: 그 화면의 "닫기"처럼 서버 셸까지 끝낸 뒤 탭을 뺀다
function closeTab(id) {
  const f = frameOf(id);
  try { f && f.contentWindow.closeSession && f.contentWindow.closeSession(); } catch (_) { /* */ }
  setTimeout(() => f && f.remove(), 300); // close 메시지가 나갈 틈
  const i = tabs.findIndex((t) => t.id === id);
  tabs = tabs.filter((t) => t.id !== id);
  if (active === id) active = tabs.length ? tabs[Math.max(0, i - 1)].id : '';
  render();
  if (active) select(active);
}

// 탭 화면이 알려 주는 상태 (같은 출처만)
window.addEventListener('message', (e) => {
  if (e.origin !== location.origin || !e.data || e.data.type !== 'douve-term') return;
  const t = tabs.find((x) => x.id === e.data.tab);
  if (!t) return;
  t.state = e.data.state;
  if (e.data.user) t.user = e.data.user;
  render();
});

const newId = () => Math.random().toString(36).slice(2, 10);

async function loadNodes() {
  const r = await api('/api/nodes');
  nodes = (r.nodes || []).filter((n) => n.connected && (n.terminal_users || []).length);
  return nodes;
}

function fillUsers() {
  const n = nodes.find((x) => String(x.id) === $('add-node').value);
  const users = n ? n.terminal_users : [];
  $('add-user').replaceChildren(...users.map((u) => Object.assign(document.createElement('option'), { value: u, textContent: u })));
  $('add-user').hidden = users.length < 2;
}

async function openAdd() {
  try { await loadNodes(); } catch (e) { show(e.message); return; }
  if (!nodes.length) { show('터미널을 열 수 있는 서버가 없습니다 (접속 중이고 sudo/wheel 계정이 있는 서버).'); return; }
  $('add-node').replaceChildren(...nodes.map((n) => Object.assign(document.createElement('option'), { value: String(n.id), textContent: n.name })));
  fillUsers();
  $('add-dialog').showModal();
}

function initTerminals() {
  $('tab-add').addEventListener('click', openAdd);
  $('empty-add').addEventListener('click', openAdd);
  $('add-node').addEventListener('change', fillUsers);
  $('add-cancel').addEventListener('click', () => $('add-dialog').close());
  $('add-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const n = nodes.find((x) => String(x.id) === $('add-node').value);
    if (!n) return;
    $('add-dialog').close();
    openTab({ id: newId(), node: n.id, user: $('add-user').value, name: n.name, state: 'opening' });
  });
  $('layout').addEventListener('click', () => { side = !side; render(); });
  window.addEventListener('beforeunload', (e) => { if (tabs.some((t) => t.state === 'live')) e.preventDefault(); });

  const q = new URLSearchParams(location.search);
  const saved = loadTabs();
  if (saved) {
    side = !!saved.side;
    for (const t of saved.tabs) openTab({ ...t, state: 'opening' });
    if (saved.active && tabs.some((t) => t.id === saved.active)) select(saved.active);
  }
  // 터미널 화면의 "탭으로": 그 세션을 이어받는다 (같은 재접속 토큰 — tab id '')
  const from = Number(q.get('from'));
  if (from && q.get('user') && !tabs.some((t) => t.id === '')) {
    openTab({ id: '', node: from, user: q.get('user'), name: q.get('name') || '', state: 'opening' });
    history.replaceState(null, '', '/terminals');
  }
  render();
  if (!tabs.length) openAdd();
}

document.addEventListener('DOMContentLoaded', () => {
  initTerminals();
});
