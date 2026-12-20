'use strict';
// 웹 터미널. app.js의 api/withReauth/show·패스키 도우미, view.js의 글꼴 고르기, xterm.js(Terminal, FitAddon)를 쓴다.
// /terminal?node=<id>[&user=<계정>]  실시간 터미널
// /terminal?replay=<녹화 파일>        녹화 재생
//
// 끊겨도 이어서: 사용자가 닫지 않았는데 연결이 끊기면(절전·와이파이) 셸은 서버에 그대로 있다. 열 때 받은
// 재접속 토큰(이 탭의 sessionStorage)으로 10분 안에 저절로 다시 붙고, 새로 고침해도 다시 붙는다 (패스키 없이).

const q = new URLSearchParams(location.search);
// 탭 화면(/terminals) 안: tab id가 있다 (첫 탭으로 이어받은 세션은 '')
const embedded = q.has('tab') && window.parent !== window;
const tabId = embedded ? q.get('tab') : '';

// 탭 화면에 상태 알리기 (같은 출처만)
function tell(state) {
  if (embedded) window.parent.postMessage({ type: 'douve-term', tab: tabId, state, user: live && live.user }, location.origin);
}
let term = null;
let fit = null;
let ws = null;

const enc = new TextEncoder();
const toB64 = (s) => {
  let bin = '';
  for (const b of enc.encode(s)) bin += String.fromCharCode(b);
  return btoa(bin);
};
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function status(text) { $('term-status').textContent = text; }

// ---------- 보기 (색 테마·글꼴·크기·줄 간격·커서) — 이 브라우저에 저장 ----------

const ANSI_GITHUB = { black: '#24292f', red: '#cf222e', green: '#116329', yellow: '#4d2d00', blue: '#0969da', magenta: '#8250df',
  cyan: '#1b7c83', white: '#6e7781', brightBlack: '#57606a', brightRed: '#a40e26', brightGreen: '#1a7f37', brightYellow: '#633c01',
  brightBlue: '#218bff', brightMagenta: '#a475f9', brightCyan: '#3192aa', brightWhite: '#8c959f' };
const ANSI_SOLARIZED = { black: '#073642', red: '#dc322f', green: '#859900', yellow: '#b58900', blue: '#268bd2', magenta: '#d33682',
  cyan: '#2aa198', white: '#eee8d5', brightBlack: '#002b36', brightRed: '#cb4b16', brightGreen: '#586e75', brightYellow: '#657b83',
  brightBlue: '#839496', brightMagenta: '#6c71c4', brightCyan: '#93a1a1', brightWhite: '#fdf6e3' };
const TERM_THEMES = {
  'douve-light': { name: 'Douve 밝게', background: '#ffffff', foreground: '#16181d', cursor: '#16181d', selectionBackground: '#c9d6ff', ...ANSI_GITHUB },
  'douve-dark': { name: 'Douve 어둡게', background: '#0f1115', foreground: '#e8eaee', cursor: '#e8eaee', selectionBackground: '#2b3a5c' },
  black: { name: '검정', background: '#000000', foreground: '#e6e6e6', cursor: '#e6e6e6', selectionBackground: '#333a4a' },
  paper: { name: '종이', background: '#fffcf6', foreground: '#2a251f', cursor: '#2a251f', selectionBackground: '#eadfc8', ...ANSI_GITHUB },
  'github-light': { name: 'GitHub Light', background: '#ffffff', foreground: '#24292f', cursor: '#0969da', selectionBackground: '#b6e3ff', ...ANSI_GITHUB },
  'solarized-light': { name: 'Solarized Light', background: '#fdf6e3', foreground: '#657b83', cursor: '#586e75', selectionBackground: '#eee8d5', ...ANSI_SOLARIZED },
  'solarized-dark': { name: 'Solarized Dark', background: '#002b36', foreground: '#839496', cursor: '#93a1a1', selectionBackground: '#073642', ...ANSI_SOLARIZED },
  dracula: { name: 'Dracula', background: '#282a36', foreground: '#f8f8f2', cursor: '#f8f8f2', selectionBackground: '#44475a',
    black: '#21222c', red: '#ff5555', green: '#50fa7b', yellow: '#f1fa8c', blue: '#bd93f9', magenta: '#ff79c6', cyan: '#8be9fd', white: '#f8f8f2',
    brightBlack: '#6272a4', brightRed: '#ff6e6e', brightGreen: '#69ff94', brightYellow: '#ffffa5', brightBlue: '#d6acff', brightMagenta: '#ff92df', brightCyan: '#a4ffff', brightWhite: '#ffffff' },
  nord: { name: 'Nord', background: '#2e3440', foreground: '#d8dee9', cursor: '#d8dee9', selectionBackground: '#434c5e',
    black: '#3b4252', red: '#bf616a', green: '#a3be8c', yellow: '#ebcb8b', blue: '#81a1c1', magenta: '#b48ead', cyan: '#88c0d0', white: '#e5e9f0',
    brightBlack: '#4c566a', brightRed: '#bf616a', brightGreen: '#a3be8c', brightYellow: '#ebcb8b', brightBlue: '#81a1c1', brightMagenta: '#b48ead', brightCyan: '#8fbcbb', brightWhite: '#eceff4' },
  'gruvbox-dark': { name: 'Gruvbox Dark', background: '#282828', foreground: '#ebdbb2', cursor: '#ebdbb2', selectionBackground: '#504945',
    black: '#282828', red: '#cc241d', green: '#98971a', yellow: '#d79921', blue: '#458588', magenta: '#b16286', cyan: '#689d6a', white: '#a89984',
    brightBlack: '#928374', brightRed: '#fb4934', brightGreen: '#b8bb26', brightYellow: '#fabd2f', brightBlue: '#83a598', brightMagenta: '#d3869b', brightCyan: '#8ec07c', brightWhite: '#ebdbb2' },
  'one-dark': { name: 'One Dark', background: '#282c34', foreground: '#abb2bf', cursor: '#528bff', selectionBackground: '#3e4451',
    black: '#282c34', red: '#e06c75', green: '#98c379', yellow: '#e5c07b', blue: '#61afef', magenta: '#c678dd', cyan: '#56b6c2', white: '#abb2bf',
    brightBlack: '#5c6370', brightRed: '#e06c75', brightGreen: '#98c379', brightYellow: '#e5c07b', brightBlue: '#61afef', brightMagenta: '#c678dd', brightCyan: '#56b6c2', brightWhite: '#ffffff' },
  'tokyo-night': { name: 'Tokyo Night', background: '#1a1b26', foreground: '#c0caf5', cursor: '#c0caf5', selectionBackground: '#33467c',
    black: '#15161e', red: '#f7768e', green: '#9ece6a', yellow: '#e0af68', blue: '#7aa2f7', magenta: '#bb9af7', cyan: '#7dcfff', white: '#a9b1d6',
    brightBlack: '#414868', brightRed: '#f7768e', brightGreen: '#9ece6a', brightYellow: '#e0af68', brightBlue: '#7aa2f7', brightMagenta: '#bb9af7', brightCyan: '#7dcfff', brightWhite: '#c0caf5' },
};
const TERM_KEY = 'douve.term';
const TERM_DEFAULT = { theme: 'auto', font: '', size: 14, lineHeight: 1.1, cursor: 'bar', blink: true, pasteConfirm: true, keys: false, copyOnSelect: false, osc52: true };
const MONO_DEFAULT = 'ui-monospace, "SFMono-Regular", Menlo, Consolas, "Noto Sans Mono CJK KR", monospace';

function termPrefs() {
  let v = {};
  try { v = JSON.parse(localStorage.getItem(TERM_KEY) || '{}') || {}; } catch (_) { v = {}; }
  return {
    theme: v.theme === 'auto' || TERM_THEMES[v.theme] ? v.theme : TERM_DEFAULT.theme,
    font: window.douveView.cleanFont(v.font),
    size: Number.isInteger(v.size) && v.size >= 9 && v.size <= 32 ? v.size : TERM_DEFAULT.size,
    lineHeight: [1, 1.1, 1.2, 1.3, 1.5].includes(v.lineHeight) ? v.lineHeight : TERM_DEFAULT.lineHeight,
    cursor: ['block', 'bar', 'underline'].includes(v.cursor) ? v.cursor : TERM_DEFAULT.cursor,
    blink: typeof v.blink === 'boolean' ? v.blink : TERM_DEFAULT.blink,
    pasteConfirm: typeof v.pasteConfirm === 'boolean' ? v.pasteConfirm : TERM_DEFAULT.pasteConfirm,
    keys: typeof v.keys === 'boolean' ? v.keys : TERM_DEFAULT.keys, // 폰 키 줄 (터치 화면은 항상)
    copyOnSelect: typeof v.copyOnSelect === 'boolean' ? v.copyOnSelect : TERM_DEFAULT.copyOnSelect,
    osc52: typeof v.osc52 === 'boolean' ? v.osc52 : TERM_DEFAULT.osc52, // 서버 프로그램의 복사(OSC 52)를 내 클립보드로
  };
}

// 자동: 화면 테마에 맞춘다
function termTheme(p) {
  if (p.theme !== 'auto') return TERM_THEMES[p.theme];
  const ui = window.douveView.read().theme;
  if (ui === 'black' || ui === 'paper') return TERM_THEMES[ui];
  return TERM_THEMES[window.douveView.dark() ? 'douve-dark' : 'douve-light'];
}

function termOptions(p) {
  const font = p.font || window.douveView.read().mono;
  const { name, ...theme } = termTheme(p);
  return { theme, fontFamily: font ? `"${font}", ${MONO_DEFAULT}` : MONO_DEFAULT, fontSize: p.size, lineHeight: p.lineHeight,
    cursorStyle: p.cursor, cursorBlink: p.blink };
}

// 바뀐 보기를 터미널에 (글꼴·크기가 바뀌면 칸 수도 다시)
function applyPrefs() {
  if (!term) return;
  const o = termOptions(termPrefs());
  for (const [k, v] of Object.entries(o)) term.options[k] = v;
  $('term').style.setProperty('background', o.theme.background); // 테두리 여백도 같은 색으로 (CSSOM)
  // 한글 입력 중 글자(조합 창)도 터미널 색으로 — xterm 기본은 검은 상자라 옆 글자를 가린다
  $('term').style.setProperty('--term-bg', o.theme.background);
  $('term').style.setProperty('--term-fg', o.theme.foreground);
  fitNow();
}

function saveTermPrefs(v) {
  const next = { ...termPrefs(), ...v };
  try { localStorage.setItem(TERM_KEY, JSON.stringify(next)); } catch (_) { /* 이번 화면에만 */ }
  applyPrefs();
  window.dispatchEvent(new Event('douve-term-prefs'));
}

function fitNow() {
  if (!fit) return;
  fit.fit();
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'resize', c: term.cols, r: term.rows }));
}

function initViewDialog() {
  const dlg = $('view-dialog');
  if (!dlg) return;
  $('term-view').hidden = false;
  const fill = () => {
    const p = termPrefs();
    const sel = $('tv-theme');
    sel.replaceChildren(Object.assign(document.createElement('option'), { value: 'auto', textContent: window.t('화면 테마 따라') }),
      ...Object.entries(TERM_THEMES).map(([k, t]) => Object.assign(document.createElement('option'), { value: k, textContent: window.t(t.name) })));
    sel.value = p.theme;
    $('tv-font').replaceChildren(fontPicker('tv-font-sel', FONT_MONO, p.font, '화면 설정의 고정폭 글꼴', (f) => saveTermPrefs({ font: f })));
    $('tv-size').value = String(p.size);
    $('tv-size-v').textContent = String(p.size);
    $('tv-line').value = String(p.lineHeight);
    $('tv-cursor').value = p.cursor;
    $('tv-blink').checked = p.blink;
    $('tv-paste').checked = p.pasteConfirm;
    $('tv-keys').checked = p.keys;
    $('tv-copysel').checked = p.copyOnSelect;
    $('tv-osc52').checked = p.osc52;
  };
  $('term-view').addEventListener('click', () => { fill(); dlg.showModal(); });
  $('tv-theme').addEventListener('change', () => saveTermPrefs({ theme: $('tv-theme').value }));
  $('tv-size').addEventListener('input', () => { $('tv-size-v').textContent = $('tv-size').value; saveTermPrefs({ size: Number($('tv-size').value) }); });
  $('tv-line').addEventListener('change', () => saveTermPrefs({ lineHeight: Number($('tv-line').value) }));
  $('tv-cursor').addEventListener('change', () => saveTermPrefs({ cursor: $('tv-cursor').value }));
  $('tv-blink').addEventListener('change', () => saveTermPrefs({ blink: $('tv-blink').checked }));
  $('tv-paste').addEventListener('change', () => saveTermPrefs({ pasteConfirm: $('tv-paste').checked }));
  $('tv-keys').addEventListener('change', () => saveTermPrefs({ keys: $('tv-keys').checked }));
  $('tv-copysel').addEventListener('change', () => saveTermPrefs({ copyOnSelect: $('tv-copysel').checked }));
  $('tv-osc52').addEventListener('change', () => saveTermPrefs({ osc52: $('tv-osc52').checked }));
  $('tv-reset').addEventListener('click', () => {
    try { localStorage.removeItem(TERM_KEY); } catch (_) { /* */ }
    applyPrefs();
    window.dispatchEvent(new Event('douve-term-prefs'));
    fill();
  });
  $('tv-close').addEventListener('click', () => { dlg.close(); term && term.focus(); });
  window.addEventListener('douve-view', applyPrefs); // 화면 테마·고정폭 글꼴이 바뀌면 (자동일 때)
  window.addEventListener('storage', (e) => { if (e.key === TERM_KEY || e.key === 'douve.view') applyPrefs(); }); // 다른 탭에서 바꿈
}

function makeTerminal() {
  term = new Terminal({ ...termOptions(termPrefs()), scrollback: 5000 });
  fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('term'));
  applyPrefs();
  window.addEventListener('resize', fitNow);
  term.onData((d) => sendInput(ctrlTransform(d)));
}

// ---------- 연결·끊겨도 이어서 ----------

let live = null;      // { nodeId, user, sid, resume } — 열린 세션 (재접속 토큰이 있으면 다시 붙을 수 있다)
let got = 0;          // 이 화면이 받은 출력 바이트 (다시 붙을 때 그 뒤부터 받는다)
let ended = false;    // 서버에서 세션이 끝났다
let closing = false;  // 사용자가 닫는 중
let retryTimer = null;
let retryDelay = 1000;
let lostAt = 0;
let resuming = false;  // 다시 붙는 중 (아직 resumed를 받지 않음)
let refused = false;   // 다시 붙기를 거절당함
const RESUME_WINDOW = 10 * 60 * 1000;

const resumeKey = (nodeId) => `douve.term.${nodeId}${tabId ? `.${tabId}` : ''}`;
function saveResume() {
  try { sessionStorage.setItem(resumeKey(live.nodeId), JSON.stringify({ sid: live.sid, resume: live.resume, user: live.user })); } catch (_) { /* */ }
}
function loadResume(nodeId) {
  try {
    const v = JSON.parse(sessionStorage.getItem(resumeKey(nodeId)) || 'null');
    return v && v.sid && v.resume ? v : null;
  } catch (_) { return null; }
}
function clearResume(nodeId) { try { sessionStorage.removeItem(resumeKey(nodeId)); } catch (_) { /* */ } }

function showReconnect(text) {
  $('term-close').hidden = true;
  $('term-connect').textContent = text;
  $('term-connect').hidden = false;
}

function socketURL(query) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${location.host}/api/terminal/ws?${query}`;
}

function attach(socket) {
  ws = socket;
  socket.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.t === 'out') {
      const b = fromB64(m.d);
      got += b.length;
      term.write(b);
    } else if (m.t === 'cwd') {
      for (const f of cwdWaiters.splice(0)) f(m.path || '');
    } else if (m.t === 'opened' || m.t === 'resumed') {
      if (m.t === 'opened') {
        rememberTerminal(live.nodeId, document.title.replace(/^.*· /, ''), live.user);
        live.sid = m.sid;
        live.resume = m.resume;
        if (live.resume) saveResume();
      } else {
        got = m.from; // 서버가 이 위치부터 다시 보낸다
      }
      retryDelay = 1000;
      lostAt = 0;
      resuming = false;
      tell('live');
      status(`${live.user} · ${m.t === 'opened' ? '연결됨 (화면 출력은 녹화됩니다)' : '다시 연결됨'}`);
      $('term-connect').hidden = true;
      $('term-close').hidden = false;
      fitNow();
      term.focus();
    } else if (m.t === 'exit') {
      ended = true;
      clearResume(live.nodeId);
      if (resuming) { refused = true; return; }
      tell('ended'); // 다시 붙지 못함 (세션이 끝남) — 아래 onclose에서
      term.write(`\r\n\x1b[2m[${window.t(m.error ? `연결 종료: ${m.error}` : '연결 종료')}]\x1b[0m\r\n`);
    }
  };
  socket.onclose = () => {
    if (ws !== socket) return; // 이미 다른 연결로 바뀜
    ws = null;
    if (refused) {
      refused = false;
      resuming = false;
      live.resume = '';
      if (got === 0) { connect(live.nodeId, live.user); return; } // 새로 고침했는데 세션이 이미 끝남: 새로 연다
      status('세션이 끝나 다시 붙을 수 없습니다');
      showReconnect('새로 연결');
      return;
    }
    if (ended || closing || !live || !live.resume) {
      tell('ended');
      status(`${live ? live.user : ''} · 연결 끊김`);
      showReconnect('다시 연결');
      return;
    }
    // 그냥 끊겼다: 셸은 서버에 그대로 있다 — 저절로 다시 붙는다
    if (!lostAt) lostAt = Date.now();
    scheduleResume();
  };
}

function scheduleResume() {
  clearTimeout(retryTimer);
  if (Date.now() - lostAt > RESUME_WINDOW) {
    status(`${live.user} · 연결 끊김`);
    showReconnect('다시 연결');
    return;
  }
  tell('lost');
  status('연결이 끊겼습니다 — 다시 연결하는 중…');
  $('term-close').hidden = true;
  retryTimer = setTimeout(resume, retryDelay);
  retryDelay = Math.min(retryDelay * 2, 15000);
}

function resume() {
  clearTimeout(retryTimer);
  if (!live || !live.resume || ws) return;
  resuming = true;
  attach(new WebSocket(socketURL(`sid=${encodeURIComponent(live.sid)}&resume=${encodeURIComponent(live.resume)}&from=${got}`)));
}

async function connect(nodeId, user) {
  clearTimeout(retryTimer);
  $('term-connect').hidden = true;
  status('패스키 확인 중…');
  let ticket;
  try {
    // 서버(Agent)가 이 서명을 직접 확인한다: 이 서버, 이 계정, 지금
    ({ ticket } = await passkeySign('/api/terminal/options', { node_id: nodeId, user, cols: term.cols, rows: term.rows }, '/api/terminal/ticket'));
  } catch (e) {
    status('');
    show(e.message === 'passkey_required'
      ? '터미널을 열려면 패스키가 필요합니다. 계정 화면에서 이 기기에 패스키를 등록하세요 (서버가 터미널을 열 때마다 그 서명을 직접 확인합니다).'
      : signErrorText(e));
    $('term-connect').hidden = false;
    return;
  }
  show('', 'ok');
  status('연결 중…');
  if (got > 0) term.write('\r\n');
  live = { nodeId, user, sid: '', resume: '' };
  ended = false;
  closing = false;
  lostAt = 0;
  attach(new WebSocket(socketURL(`ticket=${encodeURIComponent(ticket)}`)));
}

// 사용자가 닫기: 서버의 셸까지 끝낸다
function closeSession() {
  closing = true;
  clearTimeout(retryTimer);
  if (live) clearResume(live.nodeId);
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({ t: 'close' }));
  } else {
    showReconnect('다시 연결');
  }
}

// ---------- 출력 검색 (Ctrl+Shift+F) ----------
// xterm 버퍼를 줄 단위로 찾아 고르고 그 줄로 스크롤한다 (줄바꿈으로 이어진 줄은 이어서 본다).
let searchHit = null; // { row, col, len }

function bufferLines() {
  const buf = term.buffer.active;
  const out = []; // { row, text, starts: [각 화면 줄이 text에서 시작하는 위치] }
  for (let i = 0; i < buf.length; i++) {
    const line = buf.getLine(i);
    if (!line) continue;
    const text = line.translateToString(true);
    if (line.isWrapped && out.length) {
      const last = out[out.length - 1];
      last.starts.push(last.text.length);
      last.rows.push(i);
      last.text += text;
    } else {
      out.push({ row: i, rows: [i], starts: [0], text });
    }
  }
  return out;
}

function findText(query, back) {
  if (!query) return false;
  const q = query.toLowerCase();
  const lines = bufferLines();
  // 이어서 찾을 위치: 지난번 찾은 곳 (없으면 화면 맨 아래부터 위로 / 맨 위부터 아래로)
  const pos = (l, idx) => {
    let k = 0;
    while (k + 1 < l.starts.length && l.starts[k + 1] <= idx) k++;
    return { row: l.rows[k], col: idx - l.starts[k] };
  };
  const hits = [];
  for (const l of lines) {
    const t = l.text.toLowerCase();
    for (let i = t.indexOf(q); i >= 0; i = t.indexOf(q, i + 1)) hits.push(pos(l, i));
  }
  if (!hits.length) { searchHit = null; term.clearSelection(); return false; }
  const key = (h) => h.row * 100000 + h.col;
  let next;
  if (!searchHit) next = back ? hits[hits.length - 1] : hits[0];
  else if (back) next = [...hits].reverse().find((h) => key(h) < key(searchHit)) || hits[hits.length - 1];
  else next = hits.find((h) => key(h) > key(searchHit)) || hits[0];
  searchHit = { ...next, len: query.length };
  term.select(next.col, next.row, query.length);
  term.scrollToLine(Math.max(0, next.row - Math.floor(term.rows / 2)));
  $('search-count').textContent = `${hits.findIndex((h) => key(h) === key(next)) + 1}/${hits.length}`;
  return true;
}

function initSearch() {
  const bar = $('term-search');
  if (!bar) return;
  const open = () => { bar.hidden = false; $('search-q').focus(); $('search-q').select(); };
  const close = () => { bar.hidden = true; searchHit = null; term.clearSelection(); term.focus(); };
  $('term-find').hidden = false;
  $('term-find').addEventListener('click', open);
  $('search-q').addEventListener('input', () => { searchHit = null; if (!findText($('search-q').value, true)) $('search-count').textContent = $('search-q').value ? '0' : ''; });
  $('search-q').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); findText($('search-q').value, !e.shiftKey); }
    else if (e.key === 'Escape') { e.preventDefault(); close(); }
  });
  $('search-prev').addEventListener('click', () => findText($('search-q').value, true));
  $('search-next').addEventListener('click', () => findText($('search-q').value, false));
  $('search-close').addEventListener('click', close);
  // Ctrl+Shift+F (셸의 Ctrl+F는 그대로 둔다)
  term.attachCustomKeyEventHandler((e) => {
    if (e.type === 'keydown' && e.ctrlKey && e.shiftKey && (e.key === 'F' || e.key === 'f')) { e.preventDefault(); open(); return false; }
    return clipboardKey(e);
  });
}

// ---------- 클립보드 ----------
// 복사: Ctrl+Shift+C, 선택한 채 Ctrl+C(선택이 없으면 평소처럼 셸에 전달), 보기 설정의 "선택하면 바로 복사".
// OSC 52: 서버의 프로그램(tmux·vim 등)이 "복사"한 내용을 내 클립보드에 넣는다. 쓰기만 받고 읽기 요청("?")은 무시한다 —
// 서버가 내 클립보드를 읽지는 못하지만, 내용을 바꿔 놓을 수는 있다 (보기 설정에서 끌 수 있음, SECURITY.md).

const OSC52_MAX = 1024 * 1024; // base64 길이

function legacyCopy(text) {
  const ta = Object.assign(document.createElement('textarea'), { value: text });
  ta.style.cssText = 'position:fixed;left:-9999px;top:0';
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
  ta.remove();
  if (term) term.focus();
  return ok;
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) { return legacyCopy(text); }
}

function copySelection() {
  const text = term.getSelection();
  if (!text) return false;
  copyText(text).then((ok) => { if (!ok) show('클립보드에 복사하지 못했습니다.'); });
  return true;
}

// 키 처리기: 처리했으면 false (xterm이 셸로 보내지 않는다)
function clipboardKey(e) {
  if (e.type !== 'keydown' || !e.ctrlKey || e.altKey || e.metaKey || (e.key !== 'c' && e.key !== 'C')) return true;
  if (!e.shiftKey && !term.hasSelection()) return true; // 선택이 없는 Ctrl+C는 인터럽트
  e.preventDefault(); // Ctrl+Shift+C가 브라우저 개발자 도구를 열지 않게
  if (copySelection() && !e.shiftKey) term.clearSelection(); // 다음 Ctrl+C는 인터럽트로
  return false;
}

function osc52Text(data) {
  const i = data.indexOf(';');
  const b64 = i < 0 ? '' : data.slice(i + 1);
  if (!b64 || b64 === '?' || b64.length > OSC52_MAX) return null; // 읽기 요청·빈 값(지우기)·너무 큰 값은 무시
  try {
    return new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
  } catch (_) { return null; }
}

function initClipboard() {
  let pending = null; // 브라우저가 사용자 동작 없이는 복사를 막았을 때: 다음 누름·키 입력에 복사
  const flush = () => {
    if (pending === null) return;
    const text = pending;
    pending = null;
    copyText(text);
  };
  document.addEventListener('pointerdown', flush, true);
  document.addEventListener('keydown', flush, true);
  term.parser.registerOscHandler(52, (data) => {
    if (!termPrefs().osc52) return true;
    const text = osc52Text(data);
    if (text === null) return true;
    navigator.clipboard.writeText(text).catch(() => {
      pending = text;
      show('서버에서 복사한 내용이 있습니다. 화면을 한 번 누르거나 키를 누르면 클립보드에 넣습니다.', 'ok');
    });
    return true;
  });
  term.onSelectionChange(() => {
    if (termPrefs().copyOnSelect && term.hasSelection()) copySelection();
  });
}

// ---------- 여러 줄 붙여넣기 확인 ----------
// 여러 줄을 붙여 넣으면 줄마다 바로 실행될 수 있다 — 먼저 보여 주고 묻는다 (보기 설정에서 끌 수 있음).

let pasteText = '';

function initPaste() {
  const dlg = $('paste-dialog');
  if (!dlg) return;
  term.textarea.addEventListener('paste', (e) => {
    const text = (e.clipboardData && e.clipboardData.getData('text/plain')) || '';
    const lines = text.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    if (lines.length < 2 || !termPrefs().pasteConfirm) return; // 한 줄은 그대로
    e.preventDefault();
    e.stopImmediatePropagation();
    pasteText = text;
    $('paste-count').textContent = String(lines.length);
    $('paste-preview').textContent = lines.slice(0, 20).join('\n') + (lines.length > 20 ? `\n… (+${lines.length - 20})` : '');
    dlg.showModal();
  }, true); // xterm보다 먼저
  $('paste-go').addEventListener('click', () => { dlg.close(); term.paste(pasteText); pasteText = ''; term.focus(); });
  $('paste-one').addEventListener('click', () => { dlg.close(); term.paste(pasteText.replace(/\r?\n/g, ' ').trim()); pasteText = ''; term.focus(); });
  $('paste-cancel').addEventListener('click', () => { dlg.close(); pasteText = ''; term.focus(); });
}

// ---------- 명령 (자주 쓰는 명령 넣기, commands.js) ----------
// 고르면 터미널에 한 줄로 넣기만 한다 (줄바꿈 없음 → 실행은 사람이 Enter로).

function initCommands(nodeId, withApps) {
  const dlg = $('cmds-dialog');
  const mk = (tag, props = {}, kids = []) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
  const put = (cmd) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) { show('터미널이 연결되어 있지 않습니다.'); return; }
    dlg.close();
    term.paste(oneLineCommand(cmd));
    term.focus();
  };
  const row = ([label, cmd], extra) => {
    const go = mk('button', { type: 'button', className: 'small', textContent: window.t('넣기') });
    go.addEventListener('click', () => put(cmd));
    const code = mk('code', { textContent: cmd });
    code.dataset.noI18n = '';
    const name = mk('div', { className: 'meta', textContent: label });
    return mk('li', {}, [mk('div', { className: 'li-row nowrap' }, [mk('div', { className: 'cmd' }, [name, code]), ...(extra || []), go])]);
  };
  const section = (title, items, note) => mk('div', { className: 'stack' }, [
    mk('strong', { textContent: title }, note ? [' ', note] : []), mk('ul', { className: 'list' }, items)]);
  let apps = null; // 이 서버의 앱 (한 번만 읽는다)

  async function render() {
    const parts = [];
    if (withApps && apps === null) {
      try {
        const d = await api('/api/compose');
        apps = ((d.nodes || []).find((n) => n.id === nodeId) || {}).apps || [];
      } catch (_) { apps = []; } // 권한이 없거나 못 읽으면 앱 명령만 빠진다
    }
    for (const a of apps || []) {
      const who = mk('span', { className: 'meta', textContent: a.owner ? `${a.name} (${a.owner})` : a.name });
      who.dataset.noI18n = '';
      parts.push(section(window.t('앱'), appCommands(a).filter(([l, c]) => c && l !== '설정 파일') // 파일 경로는 명령이 아니다
        .map(([l, c]) => row([window.t(l), c])), who));
    }
    parts.push(section(window.t('서버'), SERVER_COMMANDS.map(([l, c]) => row([window.t(l), c]))));
    const mine = myCommands();
    const here = mine.filter((x) => x.node == null || x.node === nodeId);
    if (here.length) {
      parts.push(section(window.t('내 명령'), here.map((x) => {
        const del = mk('button', { type: 'button', className: 'small', textContent: window.t('지우기') });
        del.addEventListener('click', () => { saveMyCommands(myCommands().filter((y) => !(y.cmd === x.cmd && y.node === x.node))); render(); });
        const label = x.label || (x.node == null ? window.t('모든 서버') : window.t('이 서버만'));
        return row([label, x.cmd], [del]);
      })));
    }
    $('cmds-list').replaceChildren(...parts);
  }

  $('term-cmds').hidden = false;
  $('term-cmds').addEventListener('click', () => { render(); dlg.showModal(); });
  $('cmds-close').addEventListener('click', () => { dlg.close(); term.focus(); });
  $('cmds-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const cmd = oneLineCommand($('cmds-cmd').value);
    if (!cmd) return;
    const node = $('cmds-here').checked ? nodeId : null;
    const list = myCommands().filter((x) => !(x.cmd === cmd && x.node === node));
    if (list.length >= MY_COMMANDS_MAX) { show('내 명령은 50개까지입니다.'); return; }
    list.push({ label: $('cmds-label').value.trim().slice(0, 60), cmd, node });
    if (!saveMyCommands(list)) { show('이 브라우저에 저장할 수 없습니다.'); return; }
    $('cmds-cmd').value = '';
    $('cmds-label').value = '';
    render();
  });
}

// ---------- 폰 키 줄 (터치 화면) ----------
// 화면 키보드에 없는 키: Esc, Tab, Ctrl(다음 글자 한 번), 화살표, 자주 쓰는 기호.

let ctrlOnce = false;

function sendInput(d) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'in', d: toB64(d) }));
}

// Ctrl이 켜져 있으면 다음 한 글자를 제어 문자로 (a-z, [ \\ ] ^ _ 와 ?)
function ctrlTransform(d) {
  if (!ctrlOnce || d.length !== 1) return d;
  ctrlOnce = false;
  $('key-ctrl')?.setAttribute('aria-pressed', 'false');
  const c = d.toUpperCase().charCodeAt(0);
  if (c >= 64 && c <= 95) return String.fromCharCode(c - 64);
  if (d === '?') return '\x7f';
  return d;
}

function initKeyRow() {
  const row = $('term-keys');
  if (!row) return;
  const coarse = matchMedia('(pointer: coarse)').matches;
  row.hidden = !(coarse || termPrefs().keys);
  const arrow = (k) => (term.modes.applicationCursorKeysMode ? `\x1bO${k}` : `\x1b[${k}`);
  const keys = { esc: () => '\x1b', tab: () => '\t', up: () => arrow('A'), down: () => arrow('B'), right: () => arrow('C'), left: () => arrow('D') };
  for (const b of row.querySelectorAll('button[data-key]')) {
    b.addEventListener('pointerdown', (e) => e.preventDefault()); // 화면 키보드가 닫히지 않게 (포커스 유지)
    b.addEventListener('click', () => {
      const k = b.dataset.key;
      if (k === 'ctrl') {
        ctrlOnce = !ctrlOnce;
        b.setAttribute('aria-pressed', String(ctrlOnce));
      } else if (keys[k]) {
        sendInput(keys[k]());
      } else {
        sendInput(ctrlTransform(k));
      }
      term.focus();
    });
  }
  window.addEventListener('douve-term-prefs', () => { row.hidden = !(coarse || termPrefs().keys); fitNow(); });
}

// ---------- 최근 터미널 (이 브라우저) ----------
const RECENT_KEY = 'douve.term.recent';

function rememberTerminal(nodeId, name, user) {
  let list = [];
  try { list = JSON.parse(localStorage.getItem(RECENT_KEY) || '[]') || []; } catch (_) { list = []; }
  list = [{ node: nodeId, name, user, at: Date.now() }, ...list.filter((x) => !(x.node === nodeId && x.user === user))].slice(0, 6);
  try { localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch (_) { /* */ }
}

function lastUser(nodeId) {
  try { return (JSON.parse(localStorage.getItem(RECENT_KEY) || '[]') || []).find((x) => x.node === nodeId)?.user || ''; } catch (_) { return ''; }
}

// ---------- 파일 올리기·내려받기 ----------
// 파일마다 패스키로 "이 서버·계정·경로(·크기·SHA-256)"에 서명하고, 서버(Agent)가 그 서명과 내용을 직접 확인한다.

const FILE_WINDOW = 2 << 20; // 서버가 받았다고 알리기 전에 보낼 수 있는 양
const FILE_CHUNK = 192 << 10;

function bytesToB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192));
  return btoa(s);
}

async function sha256Hex(buf) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  return Array.from(h, (b) => b.toString(16).padStart(2, '0')).join('');
}

// "~/a" → "a" (Agent는 홈 기준 상대 경로로 받는다)
function normPath(p) {
  p = p.trim();
  return p.startsWith('~/') ? p.slice(2) : p;
}

function fileStatus(text) { $('files-status').textContent = text; }

async function fileSocket(body) {
  const { ticket } = await passkeySign('/api/files/options', body, '/api/files/ticket');
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  return new WebSocket(`${proto}://${location.host}/api/files/ws?ticket=${encodeURIComponent(ticket)}`);
}

async function uploadFile(nodeId, user, file, path, say = fileStatus) {
  if (file.size > 100 << 20) throw new Error('파일은 100MB까지입니다');
  say('파일 확인 중…');
  const buf = new Uint8Array(await file.arrayBuffer());
  const sha = await sha256Hex(buf);
  say('패스키로 승인하세요…');
  const ws = await fileSocket({ node_id: nodeId, user, op: 'put', path, size: buf.length, sha256: sha });
  return new Promise((resolve, reject) => {
    let sent = 0, acked = 0, ended = false;
    const pump = () => {
      while (sent < buf.length && sent - acked < FILE_WINDOW) {
        const end = Math.min(sent + FILE_CHUNK, buf.length);
        ws.send(JSON.stringify({ t: 'chunk', d: bytesToB64(buf.subarray(sent, end)) }));
        sent = end;
      }
      if (sent === buf.length && !ended) { ended = true; ws.send(JSON.stringify({ t: 'end' })); }
      say(`올리는 중… ${Math.round((acked / Math.max(buf.length, 1)) * 100)}%`);
    };
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.t === 'ready') pump();
      else if (m.t === 'ack') { acked = m.n; pump(); }
      else if (m.t === 'done') resolve(m);
      else if (m.t === 'error') reject(new Error(m.error));
    };
    ws.onclose = () => reject(new Error('연결이 끊겼습니다'));
  });
}

async function downloadFile(nodeId, user, path) {
  fileStatus('패스키로 승인하세요…');
  const ws = await fileSocket({ node_id: nodeId, user, op: 'get', path });
  const parts = [];
  let got = 0;
  const done = await new Promise((resolve, reject) => {
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.t === 'data') { const b = fromB64(m.d); parts.push(b); got += b.length; fileStatus(`받는 중… ${(got / 1048576).toFixed(1)}MB`); }
      else if (m.t === 'done') resolve(m);
      else if (m.t === 'error') reject(new Error(m.error));
    };
    ws.onclose = () => reject(new Error('연결이 끊겼습니다'));
  });
  const all = new Uint8Array(got);
  let off = 0;
  for (const p of parts) { all.set(p, off); off += p.length; }
  if (all.length !== done.size || (await sha256Hex(all)) !== done.sha256) throw new Error('받은 내용이 서버의 파일과 다릅니다');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([all]));
  a.download = path.split('/').pop() || 'download';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  return done;
}

function initFiles(nodeId, userOf) {
  const dlg = $('files-dialog');
  $('term-files').hidden = false;
  $('term-files').addEventListener('click', async () => {
    $('files-user').textContent = userOf();
    fileStatus('');
    // 지금 셸이 있는 폴더를 기본으로 (모르면 홈 기준 상대 경로)
    const cwd = await askCwd();
    filesCwd = cwd;
    $('files-cwd').textContent = cwd ? `${window.t('지금 폴더')}: ${cwd}` : '';
    if (cwd && !$('down-path').value) $('down-path').value = `${cwd}/`;
    if (cwd && !$('up-path').value) $('up-path').value = `${cwd}/`;
    dlg.showModal();
  });
  $('files-close').addEventListener('click', () => dlg.close());
  $('up-file').addEventListener('change', () => {
    const f = $('up-file').files[0];
    const v = $('up-path').value;
    if (f && (!v || v.endsWith('/'))) $('up-path').value = v + f.name; // 폴더만 적혀 있으면 파일 이름을 붙인다
  });
  const busy = (on) => { $('up-go').disabled = on; $('down-go').disabled = on; };
  const why = signErrorText;
  $('up-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    busy(true);
    try {
      const r = await uploadFile(nodeId, userOf(), $('up-file').files[0], normPath($('up-path').value));
      fileStatus(`올렸습니다 (${r.size}바이트)`);
    } catch (e) { fileStatus(why(e)); }
    busy(false);
  });
  $('down-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    busy(true);
    try {
      const r = await downloadFile(nodeId, userOf(), normPath($('down-path').value));
      fileStatus(`내려받았습니다 (${r.size}바이트)`);
    } catch (e) { fileStatus(why(e)); }
    busy(false);
  });
}

// ---------- 지금 셸 폴더 · 끌어다 놓아 올리기 ----------

const cwdWaiters = [];
let filesCwd = '';

// 서버에 지금 셸이 있는 폴더를 묻는다 (2초 안에 답이 없으면 "" — 홈 기준)
function askCwd() {
  return new Promise((resolve) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) { resolve(''); return; }
    cwdWaiters.push(resolve);
    ws.send(JSON.stringify({ t: 'cwd' }));
    setTimeout(() => { const i = cwdWaiters.indexOf(resolve); if (i >= 0) { cwdWaiters.splice(i, 1); resolve(''); } }, 2000);
  });
}

const DROP_MAX = 20;
let dropFiles = [];

function initDrop(nodeId, userOf) {
  const box = $('term');
  const hint = $('drop-hint');
  const dlg = $('drop-dialog');
  if (!hint || !dlg) return;
  const hasFiles = (e) => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
  let depth = 0;
  box.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth++; hint.hidden = false; });
  box.addEventListener('dragover', (e) => { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = ws ? 'copy' : 'none'; });
  box.addEventListener('dragleave', () => { if (--depth <= 0) { depth = 0; hint.hidden = true; } });
  box.addEventListener('drop', async (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    hint.hidden = true;
    if (!ws) { show('터미널이 연결되어 있을 때 올릴 수 있습니다.'); return; }
    const files = [...e.dataTransfer.files].filter((f) => f.size > 0 || f.type); // 폴더는 빼고
    if (!files.length) { show('폴더는 올릴 수 없습니다. 파일을 놓으세요 (폴더는 묶어서).'); return; }
    if (files.length > DROP_MAX) { show(`한 번에 ${DROP_MAX}개까지 올릴 수 있습니다.`); return; }
    const big = files.find((f) => f.size > 100 << 20);
    if (big) { show(`${big.name}: 파일은 100MB까지입니다`); return; }
    dropFiles = files;
    const cwd = await askCwd();
    $('drop-user').textContent = userOf();
    $('drop-dir').value = cwd;
    $('drop-dir').placeholder = window.t('비우면 홈 폴더');
    $('drop-list').replaceChildren(...files.map((f, i) => {
      const li = document.createElement('li');
      li.className = 'li-row';
      li.dataset.i = String(i);
      const name = Object.assign(document.createElement('span'), { textContent: f.name });
      name.dataset.noI18n = '';
      const st = Object.assign(document.createElement('span'), { className: 'meta drop-st', textContent: fmtSize(f.size) });
      li.append(name, st);
      return li;
    }));
    $('drop-go').disabled = false;
    $('drop-cancel').textContent = window.t('취소');
    dlg.showModal();
  });
  $('drop-cancel').addEventListener('click', () => { dropFiles = []; dlg.close(); term.focus(); });
  $('drop-go').addEventListener('click', async () => {
    const dir = normPath($('drop-dir').value).replace(/\/+$/, '');
    $('drop-go').disabled = true;
    let okN = 0;
    for (const [i, f] of dropFiles.entries()) {
      const st = $('drop-list').querySelector(`li[data-i="${i}"] .drop-st`);
      const say = (t) => { st.textContent = t; };
      try {
        await uploadFile(nodeId, userOf(), f, dir ? `${dir}/${f.name}` : f.name, say);
        say('올렸습니다');
        okN++;
      } catch (err) {
        say(err.name ? friendlyWebAuthnError(err) : err.message);
        st.classList.add('warn-line');
        if (err.name === 'NotAllowedError') break; // 패스키를 취소했으면 나머지도 멈춘다
      }
    }
    $('drop-cancel').textContent = window.t('닫기');
    show(`${okN}/${dropFiles.length} ${window.t('파일을 올렸습니다')}`, okN === dropFiles.length ? 'ok' : undefined);
  });
}

function fmtSize(n) {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

async function initLive() {
  const nodeId = Number(q.get('node'));
  const node = await entryNode(nodeId);
  document.title = `Douve 터미널 · ${node.name}`;
  $('term-title').textContent = node.name;
  const users = (node.inventory && node.inventory.terminal_users) || [];
  if (!node.connected) { show('이 서버가 지금 Douve에 접속해 있지 않습니다.'); return; }
  if (!users.length) { show('이 서버에서 터미널을 열 수 있는 계정이 없습니다 (sudo/wheel 그룹의 일반 계정 필요).'); return; }
  const sel = $('term-user');
  sel.replaceChildren(...users.map((u) => Object.assign(document.createElement('option'), { value: u, textContent: u })));
  const last = lastUser(nodeId);
  if (q.get('user') && users.includes(q.get('user'))) sel.value = q.get('user');
  else if (users.includes(last)) sel.value = last; // 이 서버에서 마지막으로 쓴 계정
  sel.hidden = users.length < 2;
  makeTerminal();
  initViewDialog();
  initSearch();
  initPaste();
  initClipboard();
  initKeyRow();
  initCommands(nodeId, !node.member);
  if (!node.member) { // 파일 전송은 서버 작업이라 일반 사용자에게는 없다 (douve ssh의 scp를 쓴다)
    initFiles(nodeId, () => sel.value);
    initDrop(nodeId, () => sel.value);
  }
  $('term-connect').addEventListener('click', () => {
    // 끊긴 세션이 아직 서버에 있으면 다시 붙고, 아니면 새로 연다 (패스키)
    if (live && live.resume && !ended && !closing && live.user === sel.value) { lostAt = Date.now(); retryDelay = 1000; resume(); } else connect(nodeId, sel.value);
  });
  $('term-close').addEventListener('click', closeSession);
  // 다시 보이거나 네트워크가 돌아오면 기다리지 말고 바로 다시 붙기
  const nudge = () => { if (!ws && live && live.resume && !ended && !closing && lostAt) { retryDelay = 1000; resume(); } };
  window.addEventListener('online', nudge);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) nudge(); });
  // 탭을 닫거나 다른 곳으로 가면 묻는다 (새로 고침은 다시 붙으므로 셸은 10분 동안 살아 있다). 탭 화면 안이면 탭 화면이 묻는다.
  if (!embedded) window.addEventListener('beforeunload', (e) => { if (ws) { e.preventDefault(); } });
  if (embedded) {
    document.body.classList.add('embedded');
  } else {
    // 탭으로: 이 세션을 탭 화면의 첫 탭으로 (같은 재접속 토큰이라 패스키 없이 이어받는다)
    $('term-tabs').hidden = false;
    $('term-tabs').addEventListener('click', () => {
      const go = () => { location.href = `/terminals?from=${nodeId}&user=${encodeURIComponent(sel.value)}&name=${encodeURIComponent(node.name)}`; };
      if (ws) { const s = ws; ws = null; s.onclose = null; s.close(); } // 그냥 끊기 (닫기 아님 — 셸은 남는다)
      go();
    });
  }
  const saved = loadResume(nodeId);
  if (saved && users.includes(saved.user)) {
    sel.value = saved.user;
    live = { nodeId, user: saved.user, sid: saved.sid, resume: saved.resume };
    lostAt = Date.now();
    status('다시 연결하는 중…');
    resume();
  } else {
    connect(nodeId, sel.value);
  }
}

// ---------- 녹화 재생기 (asciicast v2) ----------
// 재생·멈춤, 속도, 시간 이동(처음부터 그 시각까지 다시 그림), 쉬는 시간 줄이기(2초 넘는 공백), 녹화 전체에서 찾기.

const ANSI_RE = /\x1b\[[0-9;?<=>]*[ -/]*[@-~]|\x1b[\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b./g;
const fmtClock = (t) => `${Math.floor(t / 60)}:${String(Math.floor(t % 60)).padStart(2, '0')}`;

function makePlayer(header, events) {
  const p = { at: [], idx: 0, clock: 0, playing: false, speed: 1, skip: true, last: 0, text: '', offs: [], findFrom: 0 };
  // 시각표: 쉬는 시간 줄이기를 켜면 2초 넘는 공백을 2초로
  p.retime = () => {
    let clock = 0;
    let prev = 0;
    p.at = events.map(([t]) => {
      const gap = t - prev;
      prev = t;
      clock += p.skip ? Math.min(gap, 2) : gap;
      return clock;
    });
    p.total = p.at.length ? p.at[p.at.length - 1] : 0;
  };
  // 찾기용 글자 (색·커서 제어 문자 뺀 출력), 이벤트마다 시작 위치
  for (const [, kind, data] of events) {
    p.offs.push(p.text.length);
    if (kind === 'o') p.text += data.replace(ANSI_RE, '').toLowerCase();
  }
  const apply = (i) => {
    const [, kind, data] = events[i];
    if (kind === 'o') term.write(data);
    else if (kind === 'r') { const [c, r] = data.split('x').map(Number); if (c && r) term.resize(c, r); }
  };
  p.seek = (t) => {
    t = Math.max(0, Math.min(t, p.total));
    if (t < p.clock || p.idx === 0) { // 뒤로: 처음부터 다시 그린다
      term.reset();
      term.resize(header.width || 80, header.height || 24);
      p.idx = 0;
    }
    let chunk = '';
    while (p.idx < events.length && p.at[p.idx] <= t) {
      if (events[p.idx][1] === 'o') chunk += events[p.idx][2];
      else { if (chunk) { term.write(chunk); chunk = ''; } apply(p.idx); }
      p.idx++;
    }
    if (chunk) term.write(chunk);
    p.clock = t;
    p.ui();
  };
  p.step = (now) => {
    if (!p.playing) return;
    const dt = p.last ? (now - p.last) / 1000 : 0;
    p.last = now;
    p.clock = Math.min(p.clock + dt * p.speed, p.total);
    while (p.idx < events.length && p.at[p.idx] <= p.clock) apply(p.idx++);
    if (p.idx >= events.length) p.playing = false;
    p.ui();
    if (p.playing) requestAnimationFrame(p.step);
  };
  p.play = (on) => {
    if (on && p.idx >= events.length) { p.clock = 0; p.idx = 0; p.seek(0); }
    p.playing = on;
    p.last = 0;
    if (on) requestAnimationFrame(p.step);
    p.ui();
  };
  // 녹화 전체에서 찾기: 다음 위치의 이벤트까지 감고 화면에서도 고른다
  p.find = (query) => {
    const qy = query.trim().toLowerCase();
    if (!qy) return null;
    let i = p.text.indexOf(qy, p.findFrom);
    if (i < 0) i = p.text.indexOf(qy); // 끝까지 갔으면 처음부터
    if (i < 0) return { n: 0 };
    p.findFrom = i + 1;
    let ev = 0;
    while (ev + 1 < p.offs.length && p.offs[ev + 1] <= i + qy.length - 1) ev++; // 찾은 글자의 끝이 든 이벤트
    p.play(false);
    p.seek(p.at[ev]);
    let n = 0;
    for (let k = p.text.indexOf(qy); k >= 0; k = p.text.indexOf(qy, k + 1)) n++;
    let nth = 0;
    for (let k = p.text.indexOf(qy); k >= 0 && k <= i; k = p.text.indexOf(qy, k + 1)) nth++;
    // xterm은 나중에 그리므로 다 그린 뒤 화면에서도 고른다
    term.write('', () => { searchHit = null; findText(query, true); });
    return { n, nth };
  };
  p.ui = () => {
    $('rp-time').textContent = `${fmtClock(p.clock)} / ${fmtClock(p.total)}`;
    if (!p.dragging) $('rp-seek').value = String(p.total ? Math.round((p.clock / p.total) * 1000) : 0);
    $('rp-play').textContent = window.t(p.playing ? '멈춤' : p.idx >= events.length ? '처음부터' : '재생');
  };
  p.retime();
  return p;
}

async function initReplay() {
  const name = q.get('replay');
  $('term-title').textContent = `녹화 · ${name}`;
  let text;
  try {
    text = await withReauth(async () => {
      const r = await fetch(`/api/terminal/recordings/${encodeURIComponent(name)}`, { credentials: 'same-origin' });
      if (!r.ok) {
        let msg = `요청 실패 (${r.status})`;
        try { msg = (await r.json()).error || msg; } catch (_) { /* */ }
        const err = new Error(msg);
        err.status = r.status;
        throw err;
      }
      return r.text();
    });
  } catch (e) { show(e.message); return; }
  const lines = text.split('\n').filter(Boolean);
  const header = JSON.parse(lines.shift());
  const events = [];
  for (const l of lines) {
    try { const e = JSON.parse(l); if (Array.isArray(e) && e.length === 3) events.push(e); } catch (_) { /* 깨진 줄은 건너뛴다 */ }
  }
  makeTerminal();
  initViewDialog();
  initSearch();
  window.removeEventListener('resize', fitNow); // 재생은 녹화한 칸 수 그대로
  term.resize(header.width || 80, header.height || 24);
  status(`${header.title || ''} · ${new Date(header.timestamp * 1000).toLocaleString(window.douveLocale)}`);

  const p = makePlayer(header, events);
  window.douvePlayer = p; // 시험용
  $('replay-bar').hidden = false;
  $('rp-play').addEventListener('click', () => p.play(!p.playing));
  $('rp-speed').addEventListener('change', () => { p.speed = Number($('rp-speed').value); });
  $('rp-skip').addEventListener('change', () => {
    const frac = p.total ? p.clock / p.total : 0;
    p.skip = $('rp-skip').checked;
    p.retime();
    p.clock = 0; p.idx = 0;
    p.seek(frac * p.total);
  });
  $('rp-seek').addEventListener('input', () => { p.dragging = true; p.seek((Number($('rp-seek').value) / 1000) * p.total); });
  $('rp-seek').addEventListener('change', () => { p.dragging = false; });
  const find = () => {
    const r = p.find($('rp-q').value);
    $('rp-found').textContent = r ? (r.n ? `${r.nth}/${r.n}` : '0') : '';
  };
  $('rp-find').addEventListener('click', find);
  $('rp-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); find(); } });
  $('rp-q').addEventListener('input', () => { p.findFrom = 0; $('rp-found').textContent = ''; });
  p.play(true);
}

document.addEventListener('DOMContentLoaded', () => {
  const run = q.get('replay') ? initReplay : initLive;
  run().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname + location.search)}`;
    else show(e.message);
  });
});
