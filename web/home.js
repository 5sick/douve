'use strict';
// 홈 (/): 확인할 것(알림·보안 이슈·업데이트 승인) + 내가 들어갈 수 있는 앱·서버 계정.

function homeTile(item) {
  const a = el('a', { class: 'tile', href: item.url });
  a.append(tileIcon(item), el('span', { class: 'txt' }, [
    el('div', { class: 'name', text: item.name }),
    el('div', { class: 'desc', text: item.description || item.url.replace(/^https?:\/\//, '') }),
  ]));
  const dot = el('span', { class: `dot ${item.health === 'up' ? 'on' : item.health === 'down' ? 'off' : ''}` });
  dot.title = item.health === 'up' ? '정상' : item.health === 'down' ? '응답 없음' : '확인 전';
  a.append(el('span', { class: 'state' }, [dot]));
  return a;
}

// 일반 사용자의 서버 계정: 그 계정으로 터미널·원격 화면을 연다
function loginTiles(l) {
  const tile = (href, ic, what) => {
    const a = el('a', { class: 'tile', href });
    const box = el('span', { class: 'ico' });
    box.append(icon(ic, 22));
    a.append(box, el('span', { class: 'txt' }, [
      el('div', { class: 'name', 'data-no-i18n': '', text: l.name }),
      el('div', { class: 'desc', text: `${window.t(what)} · ${l.account}` }),
    ]));
    const dot = el('span', { class: `dot ${l.connected ? 'on' : 'off'}` });
    dot.title = l.connected ? '정상' : '응답 없음';
    a.append(el('span', { class: 'state' }, [dot]));
    return a;
  };
  const out = [];
  if (l.terminal) out.push(tile(`/terminal?node=${l.node_id}&user=${encodeURIComponent(l.account)}`, 'terminal', '터미널'));
  if (l.desktop) out.push(tile(`/desktop?node=${l.node_id}&user=${encodeURIComponent(l.account)}`, 'app-window', '원격 화면'));
  return out;
}

// 확인할 것 한 줄: 무엇이 · 어디서 · 언제부터, 누르면 그 화면으로
function todoRow(x) {
  let ic = 'bell';
  let what = x.text;
  if (x.kind === 'security') { ic = 'shield-check'; what = `보안 이슈 ${x.count}건`; }
  if (x.kind === 'release') { ic = 'server'; what = `Douve Agent ${x.version} 업데이트 승인 대기`; }
  // 서버 이름과 시각은 따로 번역되게 나눈다 (합치면 "{a}부터"가 서버 이름까지 삼킨다)
  const sub = [x.where ? el('span', { 'data-no-i18n': '', text: x.where }) : null,
    x.since ? el('span', { text: `${fmtTime(x.since)}부터` }) : null].filter(Boolean);
  const meta = sub.length ? el('div', { class: 'meta' }, sub.flatMap((n, i) => i ? [' · ', n] : [n])) : '';
  const a = el('a', { class: 'li-row todo', href: x.href });
  a.append(el('span', { class: 'row' }, [icon(ic, 17), el('span', {}, [
    el('span', x.kind === 'alert' ? { 'data-no-i18n': '', text: what } : { text: what }), // 알림 문구는 Hub가 알림 언어로 만든다
    meta,
  ])]), icon('chevron-right', 16));
  return el('li', {}, [a]);
}

function renderHome(d) {
  const canSee = d.role === 'admin' || d.role === 'operator';
  $('todo-box').hidden = !canSee;
  if (canSee) listOrNone('todo', d.todo, todoRow, '확인할 것 없음');
  const groups = new Map();
  for (const it of d.items) {
    const g = it.group || '앱';
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(it);
  }
  for (const list of groups.values()) list.sort((a, b) => a.position - b.position || a.name.localeCompare(b.name));
  const nodes = [];
  const logins = d.logins || [];
  if (logins.length) {
    nodes.push(el('h2', { text: '내 서버' }), el('div', { class: 'tiles' }, logins.flatMap(loginTiles)),
      el('p', { class: 'meta', text: '열 때마다 패스키로 승인합니다. 내 컴퓨터의 터미널에서는 douve ssh로 접속할 수 있습니다 (계정 화면 참고).' }));
  }
  for (const [g, list] of groups) nodes.push(el('h2', { text: g }), el('div', { class: 'tiles' }, list.map(homeTile)));
  if (!groups.size && !logins.length) {
    nodes.push(el('h2', { text: '앱' }), el('p', { class: 'meta', text: canSee
      ? '아직 들어갈 앱이 없습니다. 앱 화면에서 주소를 붙이면 여기에 나타납니다.'
      : '아직 허락받은 앱이 없습니다. 관리자에게 요청하세요.' }));
  }
  $('groups').replaceChildren(...nodes);
}

async function loadHome() {
  renderHome(await api('/api/home'));
}

async function initHome() {
  $('today').textContent = new Date().toLocaleDateString(window.douveLocale, { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' });
  await loadHome().catch((e) => {
    if (e.status === 401) location.href = '/login?rd=/';
    else show(e.message);
  });
  setInterval(() => { if (!document.hidden) loadHome().catch(() => {}); }, 60000);
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'home') initHome(); });
