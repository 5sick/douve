'use strict';
// 서비스 화면 (/services): 서비스 목록·추가·수정, 실행 중인 앱 공개 제안.

const svcState = { data: null, editing: null, nodes: [] };

function healthView(h) {
  if (!h) return el('span', { class: 'meta', text: '확인 전' });
  return el('span', { class: 'health' }, [
    el('span', { class: `dot ${h.ok ? 'on' : 'off'}` }),
    el('span', { text: h.ok ? ` 정상 · ${Math.round(h.latency_ms)}ms` : ` 응답 없음 · ${h.error}` }),
  ]);
}

// ---------- 점검 (인터넷·내 기기에서 앱까지 단계마다) ----------
const DIAG_MARK = { ok: '✓', warn: '!', fail: '✗', skip: '–', info: '·' };
const DIAG_LABEL = { ok: '문제 없음', warn: '확인할 것 있음', fail: '안 되는 곳 있음' };

function diagView(r, open) {
  const box = el('details', { class: `diag diag-${r.state}` }, [
    el('summary', {}, [el('span', { class: `diag-mark ${r.state}`, text: DIAG_MARK[r.state] }),
      ` 점검: ${DIAG_LABEL[r.state] || r.state} · ${fmtAgo(Date.now() / 1000 - r.at)}`]),
    el('ul', { class: 'diag-steps' }, r.steps.map((st) => el('li', {}, [
      el('span', { class: `diag-mark ${st.state}`, text: DIAG_MARK[st.state] || '·' }),
      el('div', {}, [el('span', { text: st.text }),
        ...(st.fix ? [el('div', { class: 'meta' }, ['할 일: ', el('span', { text: st.fix })])] : [])]),
    ]))),
  ]);
  box.open = !!open;
  return box;
}

async function runDiag(s, btn, slot) {
  btn.disabled = true;
  btn.textContent = '점검 중…';
  try {
    const r = await api('/api/services/diagnose', { id: s.id });
    s.diag = r;
    slot.replaceChildren(diagView(r, true));
    renderSummary();
  } catch (e) { show(e.message); }
  btn.disabled = false;
  btn.textContent = '점검';
}

function serviceRow(s) {
  const auth = s.auth === 'public' ? '공개' : 'Douve 로그인';
  const edit = el('button', { class: 'small', text: '수정' });
  const del = el('button', { class: 'small danger', text: '삭제' });
  const check = el('button', { class: 'small', text: '점검', title: 'DNS·포트·인증서·앱 응답을 차례로 확인합니다' });
  const diagSlot = el('div', {}, s.diag ? [diagView(s.diag, false)] : []);
  check.addEventListener('click', () => runDiag(s, check, diagSlot));
  edit.addEventListener('click', () => openServiceDialog(s));
  del.addEventListener('click', async () => {
    if (!confirm(`'${s.name}' (${s.host})를 삭제할까요?\n입구에서 이 도메인으로 들어오는 접속이 끊깁니다.`)) return;
    try {
      await withReauth(() => api('/api/services/delete', { id: s.id }));
      await loadServices();
      show('삭제했습니다.', 'ok');
    } catch (e) { show(e.message); }
  });
  return el('li', { class: 'svc' }, [
    el('div', { class: 'li-row' }, [
      el('div', { class: 'svc-head' }, [tileIcon({ name: s.name, icon_url: s.icon_url }), el('div', {}, [
        el('strong', { text: s.name }), el('div', {}, [el('a', { href: `https://${s.host}${s.path_prefix !== '/' ? s.path_prefix : ''}`, target: '_blank', rel: 'noopener', text: `${s.host}${s.path_prefix !== '/' ? s.path_prefix : ''}` })]),
      ])]),
      el('div', { class: 'row' }, [check, edit, del]),
    ]),
    el('div', { class: 'meta' }, [
      s.kind === 'redirect' ? `리다이렉트 → ${s.redirect_to} · `
        : `${s.node_name || '외부'} · ${['', 'https://', 'https(검증 안 함)://'][s.upstream_tls] || ''}${s.upstream}${s.path_prefix !== '/' ? ` · 경로 ${s.path_prefix}${s.strip_prefix ? ' (접두사 제거)' : ''}` : ''} · `,
      ...(s.internal ? [el('span', { class: 'tag', text: '내부 길' }), ' '] : []),
      ...(s.external ? [el('span', { class: 'tag', text: s.kind === 'redirect' ? '외부 · 리다이렉트' : `외부 · ${auth}` })] : []),
      s.public_paths.length ? ` 예외: ${s.public_paths.join(', ')}` : '',
    ]),
    el('div', { class: 'meta' }, [healthView(s.health)]),
    diagSlot,
  ]);
}

// 맨 위 요약: 누가 들어오나(누구나 / Douve 로그인 / 내 기기만)와 문제 수
function renderSummary() {
  const d = svcState.data;
  const sv = d.services;
  const open = sv.filter((s) => s.external && s.auth === 'public').length;
  const login = sv.filter((s) => s.external && s.auth !== 'public').length;
  const mine = sv.filter((s) => !s.external).length;
  const down = sv.filter((s) => s.health && !s.health.ok).length;
  const bad = sv.filter((s) => s.diag && s.diag.state !== 'ok').length;
  const parts = [`서비스 ${sv.length}개`];
  if (sv.length) {
    parts.push(`인터넷에서 누구나 ${open}개`, `Douve 로그인 ${login}개`, `내 기기에서만 ${mine}개`);
  }
  if (down) parts.push(`응답 없음 ${down}개`);
  if (bad) parts.push(`점검에서 문제 ${bad}개`);
  $('summary').textContent = parts.join(' · ');
}

function renderServices() {
  const d = svcState.data;
  const f = svcState.filter || 'all';
  const list = d.services.filter((s) => f === 'all' || s[f]);
  $('services').replaceChildren(...(list.length ? list.map(serviceRow)
    : [el('li', { class: 'none', text: d.services.length ? '이 길로 연 서비스가 없습니다.' : '아직 서비스가 없습니다. "서비스 추가"로 서버의 포트를 도메인에 연결하세요.' })]));
}

async function loadServices() {
  const d = await api('/api/services');
  svcState.data = d;
  renderServices();
  renderSummary();
  const banner = $('edge-banner');
  if (!d.edges.length) {
    banner.replaceChildren(el('strong', { text: '입구(edge) 서버가 없습니다.' }),
      el('div', { class: 'meta', text: '공인 IP가 있는 서버의 상세 화면에서 "입구로 지정"을 누르면, 그 서버가 여기 등록한 서비스를 HTTPS(자동 인증서)로 공개합니다.' }));
    banner.hidden = false;
  } else {
    const off = d.edges.filter((e) => !e.connected);
    banner.hidden = off.length === 0;
    if (off.length) banner.replaceChildren(el('strong', { text: `입구 서버 응답 없음: ${off.map((e) => e.name).join(', ')}` }));
  }
}

// ---------- 실행 중인 앱 (공개 제안) ----------
const HIDDEN_APPS_KEY = 'douve.hiddenApps';
function hiddenApps() {
  try { return new Set(JSON.parse(localStorage.getItem(HIDDEN_APPS_KEY) || '[]')); } catch (_) { return new Set(); }
}
function setHiddenApps(set) {
  try { localStorage.setItem(HIDDEN_APPS_KEY, JSON.stringify([...set])); } catch (_) { /* 저장 안 돼도 동작 */ }
}
const appKey = (a) => `${a.node_id}:${a.kind}:${a.name}:${a.port}`;

function appRow(a, hidden) {
  const iconItem = { name: a.suggest_name || a.name, icon_url: a.icon ? `/api/icons/name/0?n=${encodeURIComponent(a.icon)}` : '' };
  const buttons = [];
  if (!a.no_port) {
    const pub = el('button', { class: 'small primary', text: '공개' });
    pub.addEventListener('click', () => openServiceDialog(null, a).catch((e) => show(e.message)));
    buttons.push(pub);
    const hide = el('button', { class: 'small', text: hidden ? '다시 보기' : '숨기기' });
    hide.addEventListener('click', () => {
      const set = hiddenApps();
      if (hidden) set.delete(appKey(a)); else set.add(appKey(a));
      setHiddenApps(set);
      renderApps();
    });
    buttons.push(hide);
  }
  const meta = [`${a.node_name}`];
  if (a.port) meta.push(`포트 ${a.port}`);
  if (a.image) meta.push(a.image);
  else if (a.kind === 'process') meta.push('프로그램');
  return el('li', { class: 'svc' }, [
    el('div', { class: 'li-row' }, [
      el('div', { class: 'svc-head' }, [tileIcon(iconItem), el('div', {}, [
        el('strong', { text: a.name }),
        el('div', { class: 'meta' }, [meta.join(' · '),
          a.loopback ? el('span', { class: 'tag tag-gap', text: '이 서버 안에서만 열림', title: '127.0.0.1에만 열려 있습니다. 다른 서버의 입구에서는 Douve 터널로 연결합니다.' }) : '']),
      ])]),
      el('div', { class: 'row' }, buttons),
    ]),
  ]);
}

function renderApps() {
  const d = svcState.apps;
  if (!d) return;
  const hidden = hiddenApps();
  const open = d.apps.filter((a) => !a.published && !a.no_port);
  const shown = open.filter((a) => !hidden.has(appKey(a)));
  const hid = open.filter((a) => hidden.has(appKey(a)));
  const noPort = d.apps.filter((a) => a.no_port && !a.published);
  $('apps-section').hidden = open.length === 0 && noPort.length === 0;
  $('apps').replaceChildren(...(shown.length ? shown.map((a) => appRow(a, false))
    : [el('li', { class: 'none', text: '새로 공개할 앱이 없습니다.' })]));
  $('apps-hidden-box').hidden = hid.length === 0;
  $('apps-hidden-title').textContent = `숨긴 앱 ${hid.length}개`;
  $('apps-hidden').replaceChildren(...hid.map((a) => appRow(a, true)));
  $('apps-noport-box').hidden = noPort.length === 0;
  $('apps-noport-title').textContent = `포트가 없는 컨테이너 ${noPort.length}개`;
  $('apps-noport').replaceChildren(...noPort.map((a) => appRow(a, false)));
}

async function loadApps() {
  svcState.apps = await api('/api/apps');
  renderApps();
}

async function loadCandidates() {
  const box = $('svc-candidates');
  box.replaceChildren();
  const nodeId = $('svc-node').value;
  if (!nodeId) { $('svc-candidates-box').hidden = true; return; }
  try {
    const { candidates } = await api(`/api/services/suggest?node_id=${nodeId}`);
    $('svc-candidates-box').hidden = candidates.length === 0;
    for (const c of candidates) {
      const b = el('button', { type: 'button', class: `chip${c.registered ? ' used' : ''}`, text: `${c.port}${c.label ? ` · ${c.label}` : ''}` });
      b.addEventListener('click', () => {
        $('svc-upstream').value = c.upstream;
        if (!$('svc-name').value && c.label) {
          $('svc-name').value = c.label.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
          $('svc-name').dispatchEvent(new Event('input'));
        }
      });
      box.append(b);
    }
  } catch (_) { $('svc-candidates-box').hidden = true; }
}

function syncAuth() {
  const redirect = $('svc-kind').value === 'redirect';
  const pub = document.querySelector('input[name="svc-auth"]:checked').value === 'public';
  const external = $('svc-external').checked;
  $('svc-paths-box').hidden = pub || redirect || !external;
  for (const id of ['svc-node-box', 'svc-candidates-box', 'svc-upstream-box', 'svc-auth-box', 'svc-proxy-opts']) $(id).hidden = redirect;
  if (!external) $('svc-auth-box').hidden = true; // 내부 길은 기기 신원으로 확인
  if (redirect) $('svc-candidates-box').hidden = true;
  $('svc-redirect-box').hidden = !redirect;
  $('svc-upstream').required = !redirect;
  $('svc-redirect').required = redirect;
  const prefix = $('svc-prefix').value.trim();
  $('svc-strip-box').hidden = redirect || !prefix || prefix === '/';
}

// prefill: 실행 중인 앱 목록에서 "공개"를 눌렀을 때 채울 값 (/api/apps 항목)
async function openServiceDialog(s = null, prefill = null) {
  svcState.editing = s;
  const { nodes } = await api('/api/nodes');
  svcState.nodes = nodes;
  $('svc-title').textContent = s ? `서비스 수정 · ${s.name}` : '서비스 추가';
  $('svc-node').replaceChildren(el('option', { value: '', text: '(외부 · 직접 입력)' }),
    ...nodes.map((n) => el('option', { value: String(n.id), text: `${n.name}${n.mesh_address ? ` (${n.mesh_address})` : ''}` })));
  $('svc-node').value = s ? String(s.node_id ?? '') : String(nodes[0]?.id ?? '');
  $('svc-upstream').value = s?.upstream ?? '';
  $('svc-name').value = s?.name ?? '';
  $('svc-host').value = s?.host ?? '';
  $('svc-host').dataset.touched = s ? '1' : '';
  for (const r of document.querySelectorAll('input[name="svc-auth"]')) r.checked = r.value === (s?.auth ?? 'douve');
  // 새 서비스: 내부 길이 켜져 있으면 내부에서 먼저 시험하고 원할 때 외부로 공개
  const devnet = !!svcState.data?.devnet;
  $('svc-internal').checked = s ? s.internal : devnet;
  $('svc-external').checked = s ? s.external : !devnet;
  $('svc-internal').disabled = !devnet && !(s && s.internal);
  $('svc-ways-help').textContent = devnet ? '' : '내부 길이 꺼져 있습니다 (설정 → 내부 길).';
  $('svc-paths').value = (s?.public_paths ?? []).join('\n');
  $('svc-group').value = s?.group ?? '';
  $('svc-desc').value = s?.description ?? '';
  $('svc-icon').value = s?.icon ?? '';
  $('svc-onhome').checked = s ? s.on_home : true;
  $('svc-kind').value = s?.kind ?? 'proxy';
  $('svc-redirect').value = s?.redirect_to ?? '';
  $('svc-prefix').value = s && s.path_prefix !== '/' ? s.path_prefix : '';
  $('svc-strip').checked = !!s?.strip_prefix;
  $('svc-tls').value = String(s?.upstream_tls ?? 0);
  $('svc-hosthdr').value = s?.host_header ?? '';
  $('svc-timeout').value = s?.timeout ?? 0;
  $('svc-adv').open = !!s && (s.kind === 'redirect' || s.path_prefix !== '/' || s.upstream_tls > 0 || !!s.host_header || s.timeout > 0);
  if (prefill) {
    $('svc-node').value = String(prefill.node_id);
    $('svc-upstream').value = prefill.upstream;
    $('svc-name').value = prefill.suggest_name;
    $('svc-icon').value = prefill.icon || '';
    $('svc-tls').value = String(prefill.upstream_tls || 0);
    $('svc-adv').open = prefill.upstream_tls > 0;
    $('svc-name').dispatchEvent(new Event('input')); // 도메인 = 이름.기본도메인
  }
  syncAuth();
  if ($('svc-kind').value !== 'redirect') await loadCandidates();
  $('svc-dialog').showModal();
}

function initServiceFilter() {
  for (const b of document.querySelectorAll('#svc-filter .chip')) {
    b.addEventListener('click', () => {
      svcState.filter = b.dataset.f;
      for (const x of document.querySelectorAll('#svc-filter .chip')) x.classList.toggle('on', x === b);
      if (svcState.data) renderServices();
    });
  }
}

function initServiceDialog() {
  initServiceFilter();
  $('add-service').addEventListener('click', () => openServiceDialog().catch((e) => show(e.message)));
  $('svc-node').addEventListener('change', loadCandidates);
  for (const r of document.querySelectorAll('input[name="svc-auth"]')) r.addEventListener('change', syncAuth);
  $('svc-kind').addEventListener('change', syncAuth);
  $('svc-external').addEventListener('change', syncAuth);
  $('svc-prefix').addEventListener('input', syncAuth);
  $('svc-host').addEventListener('input', () => { $('svc-host').dataset.touched = '1'; });
  $('svc-name').addEventListener('input', () => {
    const base = svcState.data?.base_domain;
    if (base && !$('svc-host').dataset.touched && $('svc-name').value) $('svc-host').value = `${$('svc-name').value}.${base}`;
  });
  $('svc-save').addEventListener('click', async (ev) => {
    ev.preventDefault();
    if (!$('svc-form').reportValidity()) return;
    const s = svcState.editing;
    const body = {
      name: $('svc-name').value.trim(),
      host: $('svc-host').value.trim(),
      upstream: $('svc-upstream').value.trim(),
      node_id: Number($('svc-node').value || 0),
      auth: document.querySelector('input[name="svc-auth"]:checked').value,
      public_paths: $('svc-paths').value.split('\n').map((x) => x.trim()).filter(Boolean),
      group: $('svc-group').value.trim(),
      description: $('svc-desc').value.trim(),
      icon: $('svc-icon').value.trim(),
      on_home: $('svc-onhome').checked,
      kind: $('svc-kind').value,
      redirect_to: $('svc-redirect').value.trim(),
      path_prefix: $('svc-prefix').value.trim() || '/',
      strip_prefix: $('svc-strip').checked,
      upstream_tls: Number($('svc-tls').value),
      host_header: $('svc-hosthdr').value.trim(),
      timeout: Number($('svc-timeout').value || 0),
      internal: $('svc-internal').checked,
      external: $('svc-external').checked,
    };
    if (!body.internal && !body.external) { show('내부 길이나 외부 공개 중 하나는 켜야 합니다.'); return; }
    if (s) body.id = s.id;
    try {
      await withReauth(() => api(s ? '/api/services/update' : '/api/services/create', body));
      $('svc-dialog').close();
      await loadServices();
      loadApps().catch(() => {});
      show(s ? '저장했습니다. 입구에 바로 반영됩니다.'
        : body.external ? `추가했습니다. https://${body.host} 로 접속할 수 있습니다 (첫 접속 때 인증서 발급에 몇 초 걸릴 수 있음).`
          : `추가했습니다. 내부 길에 연결된 기기에서 https://${body.host} 로 열립니다.`, 'ok');
    } catch (e) { show(e.message); }
  });
}

async function initServices() {
  initServiceDialog();
  const refresh = () => Promise.all([loadServices(), loadApps()]).catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
  await refresh();
  // 홈 화면의 편집 버튼: /services#edit=<id>
  const m = location.hash.match(/^#edit=(\d+)$/);
  if (m) {
    const target = svcState.data?.services.find((x) => x.id === Number(m[1]));
    history.replaceState(null, '', '/services');
    if (target) openServiceDialog(target).catch((e) => show(e.message));
  }
  // 앱 페이지의 "서비스 추가": /services#new=<서버 id>:<포트> → 그 앱으로 채운 추가 창
  const nw = location.hash.match(/^#new=(\d+):(\d+)$/);
  if (nw) {
    history.replaceState(null, '', '/services');
    const a = svcState.apps?.apps.find((x) => x.node_id === Number(nw[1]) && x.port === Number(nw[2]));
    openServiceDialog(null, a || null).catch((e) => show(e.message));
  }
  setInterval(() => { if (!document.hidden && !$('svc-dialog').open) refresh(); }, 15000);
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'services') initServices(); });
