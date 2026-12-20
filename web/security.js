'use strict';
// 보안 화면 (/security): 보안 사건, 보안 점검표·고치기.

const SEV = { crit: '심각', warn: '주의', info: '기록' };
const STATUS = { acked: '확인함 (24시간 조용)', ignored: '문제 없음 (무시 중)', open: '열림' };

async function securityAction(fps, mode) {
  try {
    await withReauth(() => api('/api/security/resolve', { fingerprints: fps, mode }));
    show(mode === 'ignore' ? '앞으로 같은 일은 알리지 않습니다.' : '확인했습니다. 다시 생기면 알립니다.', 'ok');
    await (document.body.dataset.page === 'node' ? loadNodeSecurity() : loadSecurity());
  } catch (e) { show(e.message); }
}

function issueRow(i) {
  const head = el('div', { class: 'li-row' }, [
    el('div', {}, [el('span', { class: `tag sev-${i.severity}`, text: SEV[i.severity] || i.severity }), el('strong', { text: ` ${i.summary}` })]),
    el('span', { class: 'meta', text: i.node }),
  ]);
  // 무엇을 하면 되는지 먼저 (열려 있는 이슈만)
  const todo = i.todo && i.status === 'open'
    ? el('div', { class: 'todo' }, [el('strong', { text: '할 일: ' }), el('span', { text: i.todo })]) : '';
  const meta = el('div', { class: 'meta', text: `${i.count}회 · 처음 ${fmtTime(i.first_seen)} · 마지막 ${fmtTime(i.last_seen)}${i.status !== 'open' ? ` · ${STATUS[i.status]}${i.acked_by ? ` (${i.acked_by})` : ''}` : ''}` });
  const actions = el('div', { class: 'row end' });
  if (i.status === 'open') {
    const ok = el('button', { class: 'small', text: '확인함 · 24시간 조용히' });
    ok.title = '확인했습니다. 24시간 동안 같은 일로 알리지 않고, 그 뒤 또 생기면 알립니다';
    ok.addEventListener('click', () => securityAction([i.fingerprint], 'ack'));
    const ign = el('button', { class: 'small primary', text: '문제 없음 · 앞으로 무시' });
    ign.addEventListener('click', () => securityAction([i.fingerprint], 'ignore'));
    actions.append(ok, ign);
  } else if (i.status === 'ignored') {
    const re = el('button', { class: 'small', text: '다시 알리기' });
    re.addEventListener('click', async () => {
      try { await api('/api/security/reopen', { fingerprint: i.fingerprint }); await loadSecurity(); } catch (e) { show(e.message); }
    });
    actions.append(re);
  }
  const hint = i.status !== 'ignored' && i.count >= 5
    ? el('div', { class: 'meta hint', text: '자주 반복되는 일입니다. 정상 작업(예: 정기 점검)이라면 "문제 없음 · 앞으로 무시"를 누르세요.' })
    : '';
  return el('li', {}, [head, todo, meta, hint, actions]);
}

async function loadSecurity() {
  const d = await api('/api/security?kind=none');
  const open = d.issues.filter((i) => i.status === 'open');
  const closed = d.issues.filter((i) => i.status !== 'open');
  $('summary').textContent = open.length ? `확인이 필요한 이슈 ${open.length}건` : '확인이 필요한 이슈 없음 ✓';
  listOrNone('open', open, issueRow, '없음 ✓');
  listOrNone('closed', closed.slice(0, 50), issueRow, '없음');
  $('closed-title').textContent = `처리한 이슈 ${closed.length}건`;
  $('closed-box').hidden = !closed.length;
  $('ack-all').hidden = open.length < 2;
  $('ack-all').onclick = () => securityAction(open.map((i) => i.fingerprint), 'ack');
}

// ---------- 보안 점검표 ----------
// 항목 문구는 화면에서 만든다 (Agent는 id·상태·사실만 보낸다)
const CHECK_TEXT = {
  ssh_password: { title: 'SSH 비밀번호 로그인', ok: '꺼짐 (키로만 로그인)', fail: '켜져 있음 — 약한 비밀번호 하나로 서버가 뚫릴 수 있습니다',
    fix: '비밀번호·키보드 입력 SSH 로그인을 끕니다 (/etc/ssh/sshd_config.d/00-douve.conf, sshd -t로 검사한 뒤 적용, 실패하면 되돌림). 키가 없는 계정은 SSH로 들어올 수 없게 됩니다. Douve 터미널은 그대로입니다.' },
  ssh_root: { title: 'SSH root 로그인', ok: '막힘', warn: '키로는 root 로그인 가능', fail: '비밀번호로도 root 로그인 가능',
    fix: 'SSH로 root 로그인을 막습니다 (PermitRootLogin no). 관리 계정으로 들어와 sudo를 쓰세요.' },
  ssh_match: { title: '계정별 SSH 예외', ok: '비밀번호를 다시 허용하는 예외 없음', warn: '일부 계정은 비밀번호 로그인이 다시 허용됩니다' },
  auto_updates: { title: '자동 보안 업데이트', ok: '켜짐', fail: '꺼짐 — 알려진 취약점이 그대로 남습니다',
    fix: '자동 보안 업데이트를 설치하고 켭니다 (Ubuntu: unattended-upgrades / Rocky·RHEL: dnf-automatic, 보안 업데이트만). 몇 분 걸릴 수 있습니다.' },
  time_sync: { title: '시간 동기화', ok: '맞음', warn: '켜져 있지만 아직 맞추지 못했습니다', fail: '꺼짐 — 터미널을 열 때 서명 시각 확인이 실패할 수 있습니다',
    fix: '시간 동기화(NTP)를 켭니다 (timedatectl set-ntp true).' },
  reboot: { title: '재부팅', ok: '필요 없음', warn: '업데이트를 적용하려면 재부팅이 필요합니다 (터미널에서 직접)' },
  public_ports: { title: '인터넷 쪽에서 열린 포트', ok: '없음', info: '필요 없는 포트는 닫거나 127.0.0.1에만 여세요' },
  ssh_scope: { title: 'SSH 접속 범위', ok: '내부망에서만', info: '어디서나 (인터넷 쪽은 클라우드 방화벽에 맡김)',
    warn: '내부망만으로 정했지만 지금 적용되어 있지 않습니다' },
};
// 항목 하나에 여러 방향으로 바꾸기 (SSH 접속 범위)
const CHECK_FIX = {
  ssh_scope_internal: { label: '내부망만으로',
    text: 'SSH를 내부망(WireGuard·Tailscale)에서만 받게 합니다. 서버 안 방화벽(nftables)에 Douve 규칙을 넣고 부팅 때마다 다시 적용합니다. sshd 설정은 바꾸지 않습니다. 인터넷에서 SSH로 들어오던 연결은 끊깁니다. Douve 웹 터미널은 그대로입니다.' },
  ssh_scope_any: { label: '어디서나로',
    text: 'Douve의 SSH 규칙을 지워 다시 어디서나 받게 합니다. 인터넷 쪽은 클라우드 방화벽(보안 목록)이 막아야 합니다.' },
};
const CHECK_STATUS = { ok: ['정상', ''], warn: ['주의', 'sev-warn'], fail: ['위험', 'sev-crit'], info: ['참고', 'sev-info'], unknown: ['확인 불가', 'sev-info'], na: ['해당 없음', ''] };

async function signedFix(nodeId, check) {
  const { rid } = await passkeySign('/api/checkup/fix/options', { node_id: nodeId, check }, '/api/checkup/fix');
  return waitDone('/api/checkup/fix/status', rid, '서버에서 답이 없습니다. 잠시 후 점검표를 다시 확인하세요.');
}

function checkRow(node, r) {
  const t = CHECK_TEXT[r.id] || { title: r.id };
  const [label, cls] = CHECK_STATUS[r.status] || [r.status, ''];
  const f = r.facts || {};
  let text = t[r.status] || (r.status === 'unknown' ? '확인할 수 없음' : r.status === 'na' ? '해당 없음' : '');
  const extra = [];
  if (r.id === 'ssh_match' && f.where) extra.push(f.where);
  if (r.id === 'auto_updates' && f.tool) extra.push(f.tool);
  if (r.id === 'reboot' && f.packages) extra.push(f.packages);
  if (r.id === 'public_ports' && f.ports) extra.push(f.ports);
  if (r.id === 'ssh_scope') extra.push(`${window.t('포트')} ${f.port || '22'}${f.allow ? ` · ${window.t('허용')} ${f.allow}` : ''}`);
  if (f.no_include) extra.push('sshd_config가 sshd_config.d/*.conf를 먼저 읽지 않아 자동으로 고칠 수 없습니다');
  if (r.error) extra.push(r.error);
  const info = el('div', {}, [el('div', {}, [el('span', { class: `tag ${cls}`, text: label }), ' ', el('strong', { text: t.title })]),
    el('div', { class: 'meta', text }),
    ...extra.map((x) => el('div', { class: 'meta', 'data-no-i18n': '', text: x }))]);
  const row = el('div', { class: 'li-row' }, [info]);
  const fixes = [];
  if (r.id === 'ssh_scope' && r.fixable) {
    if (r.status !== 'ok') fixes.push(['ssh_scope_internal', CHECK_FIX.ssh_scope_internal.label, CHECK_FIX.ssh_scope_internal.text, true]);
    if (f.mode === 'internal') fixes.push(['ssh_scope_any', CHECK_FIX.ssh_scope_any.label, CHECK_FIX.ssh_scope_any.text, false]);
  } else if (r.fixable && r.status !== 'ok') {
    fixes.push([r.id, '고치기', t.fix || t.title, true]);
  }
  for (const [fixId, label, fixText, primary] of fixes) {
    const btn = el('button', { class: primary ? 'small primary' : 'small', text: label });
    btn.addEventListener('click', async () => {
      if (!confirm(`${node.name}: ${window.t(fixText)}\n\n${window.t('패스키로 승인하면 서버가 서명을 확인한 뒤 실행합니다.')}`)) return;
      btn.disabled = true;
      show('서버에서 고치는 중…', 'ok');
      try {
        const st = await signedFix(node.id, fixId);
        if (st.ok) show(fixId.startsWith('ssh_scope') ? st.message : `고쳤습니다: ${st.message}`, 'ok'); else show(`고치지 못했습니다: ${st.error}`);
      } catch (e) {
        show(signErrorText(e));
      }
      btn.disabled = false;
      setTimeout(() => refreshCheckup(), 1500);
    });
    row.append(el('div', { class: 'row' }, [btn]));
  }
  return el('li', {}, [row]);
}

const checkupOpen = new Set(); // 펼쳐 둔 서버 (다시 그려도 유지)

// 서버 하나의 점검표 카드 (보안 화면·서버 페이지 공용). 손볼 것만 바로 보이고, 정상·참고 항목은 접어 둔다.
function checkupCard(n, withName = true) {
  const order = { fail: 0, warn: 1, unknown: 2, info: 3, ok: 4, na: 5 };
  const again = el('button', { class: 'small', text: '다시 점검' });
  again.disabled = !n.connected;
  again.addEventListener('click', async () => {
    try { await api('/api/checkup/run', { node_id: n.id }); show('점검을 요청했습니다.', 'ok'); setTimeout(() => refreshCheckup(), 3000); } catch (e) { show(e.message); }
  });
  const results = (n.results || []).filter((r) => r.status !== 'na').sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));
  const need = results.filter((r) => r.status === 'fail' || r.status === 'warn' || r.status === 'unknown');
  const rest = results.filter((r) => !need.includes(r));
  const bad = results.filter((r) => r.status === 'fail').length;
  const warn = need.length - bad;
  const parts = [];
  if (bad) parts.push(`위험 ${bad}개`);
  if (warn) parts.push(`주의 ${warn}개`);
  if (!need.length && results.length) parts.push('모두 정상 ✓');
  if (n.checked_at) parts.push(`점검 ${fmtTime(n.checked_at)}`);
  const summary = el('div', { class: 'meta', text: n.checked_at ? parts.join(' · ') : '아직 점검 결과가 없습니다' });
  const head = el('div', { class: 'row' }, [el('div', {}, withName ? [el('strong', { 'data-no-i18n': '', text: n.name }), summary] : [summary]), again]);
  const card = el('div', { class: 'card stack' }, [head]);
  if (need.length) card.append(el('ul', { class: 'list' }, need.map((r) => checkRow(n, r))));
  if (rest.length) {
    const box = el('details', { class: 'more' }, [el('summary', { text: `정상·참고 ${rest.length}개` }),
      el('ul', { class: 'list' }, rest.map((r) => checkRow(n, r)))]);
    box.open = checkupOpen.has(n.id);
    box.addEventListener('toggle', () => { if (box.open) checkupOpen.add(n.id); else checkupOpen.delete(n.id); });
    card.append(box);
  }
  return card;
}

async function loadCheckup() {
  const { nodes } = await api('/api/checkup');
  $('checkup').replaceChildren(...nodes.map((n) => checkupCard(n)));
}

// 서버 페이지(/node?id=)의 "보안": 그 서버의 점검표와 열린 보안 이슈 (이슈는 관리자만)
async function loadNodeSecurity() {
  const id = Number(new URLSearchParams(location.search).get('id'));
  const { nodes } = await api('/api/checkup');
  const n = nodes.find((x) => x.id === id);
  $('node-security-box').hidden = !n;
  if (!n) return;
  const kids = [checkupCard(n, false)];
  try {
    const d = await api('/api/security?kind=none');
    const open = d.issues.filter((i) => i.status === 'open' && i.node_id === id);
    if (open.length) kids.unshift(el('ul', { class: 'list' }, open.map(issueRow)));
  } catch (_) { /* 운영자는 보안 이슈를 보지 않는다 */ }
  $('node-security').replaceChildren(...kids);
}

const refreshCheckup = () => (document.body.dataset.page === 'node' ? loadNodeSecurity() : loadCheckup()).catch(() => {});

async function initSecurity() {
  loadCheckup().catch((e) => show(e.message));
  const refresh = () => loadSecurity().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
  await refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 30000);
}

document.addEventListener('DOMContentLoaded', () => {
  if (document.body.dataset.page === 'security') initSecurity();
  if (document.body.dataset.page === 'node') {
    loadNodeSecurity().catch(() => {});
    setInterval(() => { if (!document.hidden) loadNodeSecurity().catch(() => {}); }, 60000);
  }
});
