'use strict';
// 서버 목록 화면 (/dashboard): 서버 카드, 서버 추가(join), 최근 터미널.

function nodeCard(n, now) {
  const s = n.latest;
  const children = [
    el('h3', {}, [el('span', { class: `dot ${n.connected ? 'on' : 'off'}` }), el('span', { text: n.name })]),
    el('div', { class: 'meta', text: [n.hostname, statusText(n, now)].filter(Boolean).join(' · ') }),
  ];
  if (s && n.connected) {
    const root = s.disks[0];
    children.push(
      bar('CPU', s.cpu, `${s.cpu.toFixed(0)}%`),
      bar('메모리', pct(s.mem.used, s.mem.total), `${fmtBytes(s.mem.used)} / ${fmtBytes(s.mem.total)}`),
    );
    if (root) children.push(bar(`디스크 ${root.mount}`, pct(root.used, root.total), `${fmtBytes(root.used)} / ${fmtBytes(root.total)}`));
    children.push(el('div', { class: 'stats' }, [
      el('span', { text: `↓ ${fmtRate(s.net.rx)}` }),
      el('span', { text: `↑ ${fmtRate(s.net.tx)}` }),
      el('span', { text: `load ${s.load[0].toFixed(2)}` }),
      el('span', { text: `가동 ${fmtUptime(s.uptime)}` }),
    ]));
  }
  for (const a of n.alerts) children.push(el('span', { class: 'badge', text: a.message }));
  return el('a', { class: `card node${n.connected ? '' : ' offline'}`, href: `/node?id=${n.id}` }, children);
}

async function loadNodes() {
  const { nodes, now, security_open: secOpen, mutes } = await api('/api/nodes');
  $('nodes').replaceChildren(...nodes.map((n) => nodeCard(n, now)));
  $('empty').hidden = nodes.length > 0;
  const online = nodes.filter((n) => n.connected).length;
  const alerts = nodes.reduce((k, n) => k + n.alerts.length, 0);
  $('summary').textContent = nodes.length
    ? `서버 ${nodes.length}대 · 접속 ${online}대${alerts ? ` · 알림 ${alerts}건` : ''}`
    : '등록된 서버 없음';
  renderAlerts(nodes, mutes);
  if (secOpen) {
    const box = $('alerts');
    const a = el('a', { href: '/security', class: 'alert-line' }, [icon('shield-check', 16), ` 확인이 필요한 보안 이슈 ${secOpen}건 →`]);
    box.append(el('div', {}, [a]));
    box.hidden = false;
  }
  return nodes;
}

// 새 Agent 판: 공식 키로 서명되지 않은 판은 관리자가 패스키로 한 번 승인해야 서버들에 한 대씩 올린다.
// 승인 서명에는 판·체크섬 목록·대상 서버가 들어가고, 서버(Agent)가 그 서명을 직접 확인한다.
async function loadRelease() {
  const box = $('release-banner');
  if (!trustAdmin) return;
  let st;
  try {
    st = await api('/api/agent-release');
  } catch (_) { box.hidden = true; return; }
  const left = st.release ? st.nodes.filter((n) => n.target && !n.current) : [];
  if (!left.length) { box.hidden = true; return; }
  const version = el('code', { 'data-no-i18n': '', text: st.release.version });
  const targets = el('span', { 'data-no-i18n': '', text: left.map((n) => n.name).join(', ') });
  const items = [];
  if (st.rollout && st.rollout.halted) {
    items.push(el('div', {}, [el('span', { text: 'Agent 업데이트가 멈췄습니다.' }), ' ', version]),
      el('div', { class: 'meta', text: '서버가 6분 안에 새 판으로 올라오지 않았습니다. 그 서버가 정상인지 확인한 뒤 다시 시작하세요.' }));
    const again = el('button', { class: 'small', text: '다시 시작' });
    again.addEventListener('click', async () => {
      again.disabled = true;
      try {
        await withReauth(() => api('/api/agent-release/resume', {}));
        show('업데이트를 다시 시작했습니다. 서버를 한 대씩 올립니다.', 'ok');
        setTimeout(loadRelease, 1500);
      } catch (e) { show(e.message); again.disabled = false; }
    });
    items.push(again);
  } else if (st.needs_approval && left.some((n) => n.connected && !n.approved)) {
    const sum = el('code', { 'data-no-i18n': '', text: st.release.sums_sha256.slice(0, 16) });
    items.push(el('div', {}, [el('span', { text: '새 Agent 판을 올리려면 관리자 승인이 필요합니다.' }), ' ', version]),
      el('div', { class: 'meta' }, [el('span', { text: '대상 서버' }), ': ', targets, ' · SHA256SUMS ', sum]));
    const btn = el('button', { class: 'primary small', text: '패스키로 승인' });
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await passkeySign('/api/agent-release/options', {}, '/api/agent-release/approve');
        show('승인했습니다. 서버를 한 대씩 업데이트합니다.', 'ok');
        setTimeout(loadRelease, 1500);
      } catch (e) {
        show(signErrorText(e));
      }
      btn.disabled = false;
    });
    items.push(el('div', { class: 'row' }, [btn]));
  } else {
    items.push(el('div', {}, [el('span', { text: '한 대씩 업데이트 중' }), ' ', version]),
      el('div', { class: 'meta' }, [el('span', { text: '남은 서버' }), ': ', targets]));
  }
  box.replaceChildren(...items);
  box.hidden = false;
}

function initJoinDialog() {
  const dlg = $('join-dialog');
  let waitTimer = null;
  let expireTimer = null;
  const reset = () => {
    clearInterval(waitTimer);
    clearInterval(expireTimer);
    $('join-form').hidden = false;
    $('join-result').hidden = true;
    $('join-name').value = '';
  };
  $('add-node').addEventListener('click', () => { reset(); dlg.showModal(); });
  $('join-close').addEventListener('click', () => dlg.close());
  dlg.addEventListener('close', reset);

  $('join-create').addEventListener('click', async (ev) => {
    ev.preventDefault();
    try {
      const before = new Set((await api('/api/nodes')).nodes.map((n) => n.id));
      const r = await withReauth(() => api('/api/nodes/join-token', { name: $('join-name').value.trim() }));
      show('', 'ok');
      $('join-cmd').textContent = r.command;
      $('join-form').hidden = true;
      $('join-result').hidden = false;
      $('join-wait').textContent = '서버가 접속하기를 기다리는 중…';
      const tick = () => {
        const left = r.expires_at - Math.floor(Date.now() / 1000);
        $('join-expire').textContent = left > 0 ? `${Math.floor(left / 60)}분 ${left % 60}초 뒤 만료` : '만료됨 — 다시 만드세요';
      };
      tick();
      expireTimer = setInterval(tick, 1000);
      waitTimer = setInterval(async () => {
        const nodes = await loadNodes().catch(() => []);
        const fresh = nodes.find((n) => !before.has(n.id));
        if (fresh) {
          $('join-wait').textContent = fresh.connected ? `${fresh.name} 접속 완료 ✓` : `${fresh.name} 등록됨, 접속 대기 중…`;
          if (fresh.connected) clearInterval(waitTimer);
        }
      }, 2000);
    } catch (e) {
      dlg.close();
      show(e.message);
    }
  });

  $('join-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('join-cmd').textContent);
      $('join-copy').textContent = '복사됨';
      setTimeout(() => { $('join-copy').textContent = '복사'; }, 1500);
    } catch (_) {
      getSelection().selectAllChildren($('join-cmd'));
    }
  });
}

// 최근 터미널 (이 브라우저, terminal.js가 저장): 바로 열기
function renderRecentTerms() {
  const box = $('recent-terms');
  if (!box) return;
  let list = [];
  try { list = JSON.parse(localStorage.getItem('douve.term.recent') || '[]') || []; } catch (_) { list = []; }
  list = list.filter((x) => Number.isInteger(x.node) && typeof x.user === 'string').slice(0, 6);
  box.hidden = !list.length;
  box.replaceChildren(el('span', { class: 'meta', text: '최근 터미널' }), ...list.map((x) => el('a', {
    class: 'chip', href: `/terminal?node=${x.node}&user=${encodeURIComponent(x.user)}`, 'data-no-i18n': '',
  }, [icon('terminal', 14), ` ${x.name || `#${x.node}`} · ${x.user}`])), el('a', { class: 'meta', href: '/terminals', text: '여러 터미널 →' }),
  el('a', { class: 'meta', href: '/recordings', text: '터미널 기록 →' }));
}

async function initDashboard() {
  initJoinDialog();
  onAlertsChanged = () => loadNodes().catch(() => {});
  renderRecentTerms();
  const refresh = () => loadNodes().then(loadTrust).then(loadRelease).catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
  await refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, POLL_MS);
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'dashboard') initDashboard(); });
