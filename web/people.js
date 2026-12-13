'use strict';
// 사람 화면 (/people): 초대, 사용자·역할·권한. 출입 기록은 /access, 터미널 녹화는 /recordings.

async function initPeople() {
  let invitePick = null;
  const syncInvite = async () => {
    const t = await accessTargets();
    invitePick = accessPicker($('invite-role').value, [], [], t);
    $('invite-access').replaceChildren(invitePick.el);
  };
  $('invite-role').addEventListener('change', () => syncInvite().catch(() => {}));
  syncInvite().catch(() => {});
  $('invite-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const r = await withReauth(() => api('/api/invites/create', {
        email: $('invite-email').value.trim(), role: $('invite-role').value, ...(invitePick ? invitePick.value() : {}),
      }));
      $('invite-link').textContent = r.link;
      $('invite-result').hidden = false;
      show(`${r.email} 초대 링크를 만들었습니다. 안전한 경로(직접 메시지 등)로 전달하세요.`, 'ok');
    } catch (e) { show(e.message); }
  });
  $('invite-copy').addEventListener('click', () => navigator.clipboard.writeText($('invite-link').textContent).then(() => show('복사했습니다.', 'ok')));
  await loadUsers().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
}

// ---------- 사용자·역할 ----------

const ROLE_LABEL = { admin: '관리자', operator: '운영자', app: '일반 사용자' };
let targetsCache = null;
async function accessTargets() {
  if (!targetsCache) {
    const [{ nodes }, { services }] = await Promise.all([api('/api/nodes'), api('/api/services')]);
    targetsCache = { nodes: nodes.map((n) => ({ id: n.id, name: n.name })), services: services.map((v) => ({ id: v.id, name: v.name, host: v.host })) };
  }
  return targetsCache;
}

// 역할에 맞는 권한 고르기: 운영자는 서버(그 서버의 앱 포함) + 앱, 앱만은 앱
function accessPicker(role, nodeIds, serviceIds, t, logins = []) {
  const boxes = { nodes: [], services: [] };
  const accounts = [];
  const group = (title, kind, list, chosen, label) => {
    if (!list.length) return el('p', { class: 'meta', text: `${title}: 없음` });
    const wrap = el('div', { class: 'checks' });
    for (const x of list) {
      const c = el('input', { type: 'checkbox' });
      c.checked = chosen.includes(x.id);
      c.dataset.id = x.id;
      boxes[kind].push(c);
      wrap.append(el('label', { class: 'check' }, [c, ' ', label(x)]));
    }
    return el('div', { class: 'stack' }, [el('div', { class: 'meta', text: title }), wrap]);
  };
  const parts = [];
  if (role === 'operator') parts.push(group('허락할 서버', 'nodes', t.nodes, nodeIds, (n) => n.name));
  if (role !== 'admin') parts.push(group(role === 'operator' ? '따로 허락할 앱 (다른 서버의 앱)' : '허락할 앱', 'services', t.services, serviceIds, (v) => `${v.name} (${v.host})`));
  if (role === 'app' && t.nodes.length) {
    // 서버 계정: 그 서버에 그 리눅스 계정으로만 들어간다 (터미널·원격 화면·douve ssh). sudo 없는 계정이어야 한다
    const rows = t.nodes.map((n) => {
      const inp = el('input', { maxlength: '32', placeholder: '없음', autocomplete: 'off', spellcheck: 'false' });
      inp.value = (logins.find((l) => l.node === n.id) || {}).account || '';
      inp.dataset.id = n.id;
      accounts.push(inp);
      return el('label', { class: 'field' }, [el('span', { 'data-no-i18n': '', text: n.name }), ' ', inp]);
    });
    parts.push(el('div', { class: 'stack' }, [el('div', { class: 'meta', text: '서버 계정 (비워 두면 그 서버에는 못 들어감)' }), ...rows,
      el('div', { class: 'meta hint', text: '그 서버에 이미 있는, sudo 권한이 없는 계정 이름을 적으세요. 그 계정으로 터미널·원격 화면·douve ssh만 열 수 있고 서버 관리 화면은 보이지 않습니다. 저장한 뒤 "터미널 신뢰 목록" 변경을 패스키로 승인해야 적용됩니다.' })]));
  }
  const ids = (kind) => boxes[kind].filter((c) => c.checked).map((c) => Number(c.dataset.id));
  return { el: el('div', { class: 'stack' }, parts), value: () => ({ nodes: ids('nodes'), services: ids('services'),
      logins: accounts.filter((i) => i.value.trim()).map((i) => ({ node: Number(i.dataset.id), account: i.value.trim() })) }) };
}

function accessSummary(u, t) {
  if (u.role === 'admin') return '모든 서버·앱';
  const name = (list, id) => (list.find((x) => x.id === id) || { name: `#${id}` }).name;
  const parts = [];
  if (u.role === 'operator') parts.push(`서버: ${u.nodes.map((id) => name(t.nodes, id)).join(', ') || '없음'}`);
  if (u.role === 'app' && (u.logins || []).length) parts.push(`서버 계정: ${u.logins.map((l) => `${l.account}@${name(t.nodes, l.node)}`).join(', ')}`);
  parts.push(`앱: ${u.services.map((id) => name(t.services, id)).join(', ') || (u.role === 'operator' ? '서버의 앱' : '없음')}`);
  return parts.join(' · ');
}

function userRow(u, t) {
  const editor = el('div', { class: 'stack' });
  editor.hidden = true;
  const role = el('select', {}, Object.entries(ROLE_LABEL).map(([k, v]) => {
    const o = el('option', { value: k, text: v });
    o.selected = k === u.role;
    return o;
  }));
  let pick = accessPicker(u.role, u.nodes, u.services, t, u.logins);
  const pickBox = el('div', {}, [pick.el]);
  role.addEventListener('change', () => { pick = accessPicker(role.value, u.nodes, u.services, t, u.logins); pickBox.replaceChildren(pick.el); });
  const save = el('button', { class: 'small primary', type: 'button', text: '저장' });
  save.addEventListener('click', async () => {
    try {
      await withReauth(() => api('/api/users/update', { id: u.id, role: role.value, ...pick.value() }));
      show('권한을 바꿨습니다.', 'ok');
      await loadUsers();
    } catch (e) { show(e.message); }
  });
  editor.append(el('label', { class: 'field' }, ['역할 ', role]), pickBox, el('div', { class: 'row end' }, [save]));
  const edit = el('button', { class: 'small', type: 'button', text: '권한' });
  edit.addEventListener('click', () => { editor.hidden = !editor.hidden; });
  const buttons = [edit];
  if (!u.me) {
    const del = el('button', { class: 'small danger', type: 'button', text: '삭제' });
    del.addEventListener('click', async () => {
      if (!confirm(`${u.email} 사용자를 삭제할까요? 패스키와 로그인 세션도 함께 지워집니다.`)) return;
      try { await withReauth(() => api('/api/users/delete', { id: u.id })); show('삭제했습니다.', 'ok'); await loadUsers(); } catch (e) { show(e.message); }
    });
    buttons.push(del);
  }
  const seen = u.last_login_at ? `마지막 로그인 ${new Date(u.last_login_at * 1000).toLocaleString()}` : '로그인한 적 없음';
  return el('li', {}, [
    el('div', { class: 'li-row' }, [
      el('div', {}, [el('strong', { text: u.email }), ' ', el('span', { class: 'tag', text: ROLE_LABEL[u.role] || u.role }),
        ...(u.me ? [' ', el('span', { class: 'tag', text: '나' })] : []),
        el('div', { class: 'meta', text: accessSummary(u, t) }),
        el('div', { class: 'meta', text: `${seen} · 패스키 ${u.passkeys}개` })]),
      el('div', { class: 'row' }, buttons),
    ]),
    editor,
  ]);
}

async function loadUsers() {
  const [{ users }, t] = await Promise.all([api('/api/users'), accessTargets()]);
  $('users').replaceChildren(...users.map((u) => userRow(u, t)));
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'people') initPeople(); });
