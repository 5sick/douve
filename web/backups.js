'use strict';
// 앱·서버 데이터 백업 화면. app.js·ui.js의 공용 함수($, api, show, el, fmtTime, fmtAgo, fmtBytes,
// withReauth, loadTrust)를 쓴다. 무엇을·얼마마다·어디에 맡길지는 여기서 정하고, Hub가 일정대로 실행한다.

let bk = { jobs: [], nodes: [], recovery_key: {} };
let editing = null; // 수정 중인 작업 (새로 만들면 null)

// 화면 글자는 i18n.js가 통째로(또는 " · " 단위로) 번역한다 — 문장을 쪼개 붙이지 않는다
const EVERY = [900, 1800, 3600, 10800, 21600, 43200, 86400, 604800];
const everyText = (sec) => (sec % 86400 === 0 ? (sec === 86400 ? '하루마다' : sec === 604800 ? '일주일마다' : `${sec / 86400}일마다`)
  : sec % 3600 === 0 ? (sec === 3600 ? '1시간마다' : `${sec / 3600}시간마다`) : `${Math.round(sec / 60)}분마다`);
const nodeName = (id) => (bk.nodes.find((n) => n.id === id) || { name: `#${id}` }).name;
const reportOf = (id) => (bk.nodes.find((n) => n.id === id) || {}).report;
const appsOf = (id) => (reportOf(id) || {}).apps || [];
// 이 백업의 맡은 사본 (맡은 노드의 보고에서)
const copiesOf = (j) => (((reportOf(j.target_id) || {}).stored || []).find((s) => s.src_node === j.node_id && s.name === j.name) || {}).copies || [];

// 고른 서비스에서 처음 체크할 볼륨: 설정·소켓 같은 바인드는 빼고
const defaultMount = (m) => !/docker\.sock|\/etc\/(localtime|timezone)$/.test(`${m.source} ${m.destination}`);

// 앱 고르기 값: root 앱은 프로젝트 이름, 계정(rootless Podman) 앱은 "계정/프로젝트"
const appKey = (project, owner) => (owner ? `${owner}/${project}` : project || '');
const parseAppKey = (v) => {
  const i = v.indexOf('/');
  return i < 0 ? { project: v, owner: '' } : { owner: v.slice(0, i), project: v.slice(i + 1) };
};
const specKey = (spec) => appKey(spec?.project, spec?.owner);

function whatText(spec) {
  const out = [];
  for (const s of spec.services || []) {
    const parts = [];
    if (s.label) parts.push('라벨대로');
    if (s.paths?.length) parts.push(s.paths.join(', '));
    out.push(`${specKey(spec)}/${s.service} (${parts.join(' + ')})`);
  }
  if (spec.paths?.length) out.push(`서버 경로 ${spec.paths.join(', ')}`);
  return out.join(' · ');
}

function runLine(r) {
  if (r.ok === null) return el('span', { class: 'tag', text: '진행 중' });
  const when = fmtAgo(Math.floor(Date.now() / 1000) - (r.finished_at || r.started_at));
  if (r.ok) return el('span', { class: 'meta', text: `성공 · ${when} · ${fmtBytes(r.size)}${r.recovery_key ? '' : ' · 복구 키 없이'}` });
  return el('span', {}, [el('span', { class: 'tag sev-crit', text: '실패' }), ' ', el('span', { class: 'meta', 'data-no-i18n': '', text: `${when} · ${r.error}` })]);
}

function jobCard(x) {
  const j = x.job;
  const last = x.runs[0];
  const tags = [];
  if (!j.enabled) tags.push(el('span', { class: 'tag', text: '꺼짐' }));
  if (x.running) tags.push(el('span', { class: 'tag', text: '진행 중' }));
  if (x.restoring) tags.push(el('span', { class: 'tag sev-warn', text: '되돌리는 중' }));
  const head = el('div', { class: 'li-row' }, [
    el('div', {}, [el('strong', { 'data-no-i18n': '', text: j.name }), ' ', ...tags]),
    el('span', { class: 'meta' }, [el('span', { 'data-no-i18n': '', text: `${nodeName(j.node_id)} → ${nodeName(j.target_id)}` }), ' · ',
      el('span', { text: everyText(j.every) })]),
  ]);
  const what = el('div', { class: 'meta', text: whatText(j.spec) });
  const status = el('div', { class: 'li-row' }, [
    last ? runLine(last) : el('span', { class: 'meta', text: '아직 실행 전' }),
    j.enabled && !x.running && x.next ? el('span', { class: 'meta', text: `다음 실행 ${fmtTime(x.next)}` }) : el('span'),
  ]);
  const run = el('button', { class: 'small primary', text: '지금 백업' });
  run.disabled = x.running;
  run.addEventListener('click', async () => {
    run.disabled = true;
    try { await api('/api/backups/run', { id: j.id }); show('백업을 시작했습니다.', 'ok'); } catch (e) { show(e.message); }
    setTimeout(() => loadBackups().catch(() => {}), 1500);
  });
  const edit = el('button', { class: 'small', text: '수정' });
  edit.addEventListener('click', () => openJob(j));
  const runs = el('button', { class: 'small', text: '기록' });
  runs.addEventListener('click', () => openRuns(j));
  const copies = el('button', { class: 'small', text: '사본·되돌리기' });
  copies.disabled = !copiesOf(j).length;
  copies.addEventListener('click', () => openCopies(j));
  const del = el('button', { class: 'small', text: '삭제' });
  del.addEventListener('click', async () => {
    if (!confirm(`${j.name}\n\n${window.t('이 백업을 지웁니다. 이미 맡아 둔 사본은 맡은 노드에 남습니다.')}`)) return;
    try { await withReauth(() => api('/api/backups/jobs/delete', { id: j.id })); show('지웠습니다.', 'ok'); } catch (e) { show(e.message); }
    loadBackups().catch(() => {});
  });
  return el('div', { class: 'card stack' }, [head, what, status, el('div', { class: 'action-line' }, [run, copies, edit, runs, del])]);
}

function renderRecovery() {
  const rk = bk.recovery_key;
  const box = $('recovery');
  const make = el('button', { class: 'small', text: rk.desired ? '새 복구 키 만들기' : '복구 키 만들기' });
  make.addEventListener('click', openKeyDialog);
  let line;
  if (!rk.desired) {
    line = el('div', { class: 'banner' }, [el('strong', { text: '백업 복구 키가 없습니다.' }),
      el('p', { class: 'meta', text: '지금 사본은 그 서버의 키로만 풀 수 있어, 서버가 통째로 망가지면 사본도 쓸 수 없습니다. 복구 키를 만들어 서버 밖에 보관하세요.' }),
      el('div', {}, [make])]);
  } else if (rk.pending) {
    line = el('div', { class: 'banner' }, [el('strong', { text: '복구 키 변경이 승인 대기 중입니다.' }),
      el('p', { class: 'meta', text: '위 신뢰 목록 변경을 관리자 패스키로 승인해야 서버들이 새 키로 암호화합니다.' })]);
  } else {
    line = el('div', { class: 'card li-row' }, [el('span', { class: 'meta' }, [el('span', { text: '복구 키 등록됨 · 지문' }), ' ',
      el('code', { 'data-no-i18n': '', text: rk.current.slice(0, 12) })]), make]);
  }
  box.replaceChildren(line);
}

function renderStored() {
  const rows = [];
  for (const n of bk.nodes) {
    for (const s of n.report?.stored || []) {
      rows.push(el('li', {}, [el('div', { class: 'li-row' }, [
        el('span', { 'data-no-i18n': '', text: `${nodeName(s.src_node)} / ${s.name}` }),
        el('span', { class: 'meta' }, [el('span', { 'data-no-i18n': '', text: n.name }), ' · ',
          el('span', { text: `사본 ${s.count}개 · ${fmtBytes(s.bytes)} · 최근 ${fmtTime(s.latest)}` })]),
      ])]));
    }
  }
  $('stored').replaceChildren(rows.length ? el('ul', { class: 'list card' }, rows) : el('p', { class: 'meta', text: '아직 없습니다.' }));
}

async function loadBackups() {
  bk = await api('/api/backups');
  const failing = bk.jobs.filter((x) => x.runs[0] && x.runs[0].ok === false).length;
  $('summary').textContent = `백업 ${bk.jobs.length}개${failing ? ` · 실패 ${failing}개` : ''}`;
  $('jobs').replaceChildren(...(bk.jobs.length ? bk.jobs.map(jobCard)
    : [el('p', { class: 'meta', text: '아직 백업이 없습니다. "백업 추가"로 서버·앱·경로와 주기를 고르세요.' })]));
  renderRecovery();
  renderStored();
  loadTrust([]).catch(() => {});
}

// ---------- 작업 만들기·수정 ----------

function option(value, text, selected) {
  const o = el('option', { value: String(value), text });
  o.selected = !!selected;
  return o;
}

function fillProjects(spec) {
  const apps = appsOf(Number($('job-node').value));
  const sel = $('job-project');
  const want = specKey(spec);
  sel.replaceChildren(option('', '(앱 없이 서버 경로만)', !want),
    ...apps.map((a) => Object.assign(option(appKey(a.project, a.owner), appKey(a.project, a.owner), appKey(a.project, a.owner) === want), { 'data-no-i18n': '' })));
  if (want && !apps.some((a) => appKey(a.project, a.owner) === want)) sel.append(Object.assign(option(want, `${want} (보고 없음)`, true), { 'data-no-i18n': '' }));
  fillServices(spec);
}

// 서비스마다: 고르기 → 라벨대로 / 볼륨 / 다른 경로
function fillServices(spec) {
  const project = $('job-project').value;
  const app = appsOf(Number($('job-node').value)).find((a) => appKey(a.project, a.owner) === project);
  const chosen = new Map(((spec && specKey(spec) === project && spec.services) || []).map((s) => [s.service, s]));
  syncHostPaths();
  const box = $('job-services');
  box.replaceChildren();
  if (!project) return;
  const services = app ? app.services : [...chosen.keys()].map((s) => ({ service: s, mounts: [] }));
  for (const sv of services) {
    const cur = chosen.get(sv.service);
    const pick = el('input', { type: 'checkbox' });
    pick.checked = !!cur;
    const detail = el('div', { class: 'stack sub' });
    const label = el('input', { type: 'checkbox', 'data-k': 'label' });
    const mountBoxes = [];
    const curPaths = new Set(cur?.paths || []);
    for (const m of sv.mounts || []) {
      const c = el('input', { type: 'checkbox', 'data-k': 'path', value: m.destination });
      c.checked = cur ? curPaths.delete(m.destination) : false;
      c.dataset.def = defaultMount(m) && !sv.label ? '1' : '';
      mountBoxes.push(el('label', { class: 'check' }, [c, ' ', el('code', { 'data-no-i18n': '', text: m.destination }),
        el('span', { class: 'meta', 'data-no-i18n': '', text: ` ${m.type === 'volume' ? `volume ${m.name || ''}` : m.source}` })]));
    }
    const extra = el('input', { 'data-k': 'extra', placeholder: '다른 경로 (쉼표로 여러 개)', autocomplete: 'off' });
    extra.value = [...curPaths].join(', ');
    if (sv.label) {
      label.checked = cur ? !!cur.label : true;
      const how = [...(sv.label.pre?.length ? [`pre: ${sv.label.pre.join(' ')}`] : []), ...(sv.label.exec?.length ? [`exec: ${sv.label.exec.join(' ')}`] : []),
        `paths: ${(sv.label.paths || []).join(', ')}`];
      detail.append(el('label', { class: 'check' }, [label, ' ', el('span', { text: '라벨대로 (앱이 알려 준 사본 만드는 법)' })]),
        el('div', { class: 'meta', 'data-no-i18n': '', text: how.join(' · ') }));
      if (sv.label.error) detail.append(el('div', { class: 'meta warn-line', 'data-no-i18n': '', text: sv.label.error }));
    }
    if (mountBoxes.length) detail.append(el('div', { class: 'meta', text: '볼륨·바인드 (그대로 복사)' }), el('div', { class: 'checks' }, mountBoxes));
    detail.append(extra);
    detail.hidden = !pick.checked;
    pick.addEventListener('change', () => {
      detail.hidden = !pick.checked;
      if (pick.checked && !cur) for (const c of detail.querySelectorAll('[data-k=path]')) c.checked = c.dataset.def === '1';
    });
    const state = sv.state && sv.state !== 'running' ? ` (${sv.state})` : '';
    const row = el('div', { class: 'card stack', 'data-service': sv.service }, [
      el('label', { class: 'check' }, [pick, ' ', el('strong', { 'data-no-i18n': '', text: sv.service }), el('span', { class: 'meta', text: state })]),
      detail]);
    row.pick = pick;
    box.append(row);
  }
  if (!services.length) box.append(el('p', { class: 'meta', text: '이 앱의 서비스 보고가 아직 없습니다.' }));
}

function fillTargets(selected) {
  const sel = $('job-target');
  const src = Number($('job-node').value);
  // 기본: 백업할 서버가 아닌 첫 노드
  const def = selected || (bk.nodes.find((n) => n.id !== src) || {}).id;
  sel.replaceChildren(...bk.nodes.map((n) => option(n.id, n.name + (n.connected ? '' : ' (응답 없음)'), n.id === def)));
  syncTargetWarn();
}

function syncTargetWarn() { $('job-target-warn').hidden = $('job-target').value !== $('job-node').value; }

function openJob(j) {
  editing = j || null;
  $('job-title').textContent = j ? '백업 수정' : '백업 추가';
  $('job-node').replaceChildren(...bk.nodes.map((n) => Object.assign(option(n.id, n.name, j && n.id === j.node_id), { 'data-no-i18n': '' })));
  $('job-node').disabled = !!j; // 서버를 바꾸면 다른 백업이다 (암호화 용도가 서버별)
  $('job-name').value = j ? j.name : '';
  $('job-name').disabled = !!j;
  $('job-every').value = String(j ? j.every : 3600);
  $('job-enabled').checked = j ? j.enabled : true;
  $('job-paths').value = j ? (j.spec.paths || []).join('\n') : '';
  fillProjects(j?.spec);
  fillTargets(j?.target_id);
  $('job-dialog').showModal();
}

// 계정 앱 백업에는 서버 경로를 넣을 수 없다 (계정 폴더에 root로 되돌려 쓰지 않게 — Hub·Agent도 거부)
function syncHostPaths() {
  const owner = parseAppKey($('job-project').value).owner;
  $('job-paths').disabled = !!owner;
  $('job-paths-owner').hidden = !owner;
}

function readJob() {
  const { project, owner } = parseAppKey($('job-project').value);
  const services = [];
  for (const row of $('job-services').querySelectorAll('[data-service]')) {
    if (!row.pick.checked) continue;
    const paths = [...row.querySelectorAll('[data-k=path]')].filter((c) => c.checked).map((c) => c.value);
    for (const p of (row.querySelector('[data-k=extra]').value || '').split(',')) if (p.trim()) paths.push(p.trim());
    const label = row.querySelector('[data-k=label]');
    services.push({ service: row.dataset.service, label: !!(label && label.checked && row.contains(label)), paths });
  }
  const paths = owner ? [] : $('job-paths').value.split('\n').map((s) => s.trim()).filter(Boolean);
  return {
    id: editing ? editing.id : 0, node_id: Number($('job-node').value), target_id: Number($('job-target').value),
    name: $('job-name').value.trim(), every: Number($('job-every').value), enabled: $('job-enabled').checked,
    spec: { project: services.length ? project : '', ...(owner && services.length ? { owner } : {}), services, paths },
  };
}

async function saveJob(ev) {
  ev.preventDefault();
  const body = readJob();
  try {
    await withReauth(() => api('/api/backups/jobs', body));
    $('job-dialog').close();
    show(editing ? '저장했습니다.' : '백업을 추가했습니다. 곧 첫 백업을 시작합니다.', 'ok');
  } catch (e) { show(e.message); return; }
  loadBackups().catch(() => {});
}

// 앱을 고르면 이름·주기 기본값 (새로 만들 때만)
function projectChanged() {
  fillServices(editing?.spec);
  if (editing) return;
  const key = $('job-project').value;
  const { project, owner } = parseAppKey(key);
  if (project && !$('job-name').value) $('job-name').value = (owner ? `${owner}-${project}` : project).toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 63);
  const app = appsOf(Number($('job-node').value)).find((a) => appKey(a.project, a.owner) === key);
  const every = Math.min(...(app?.services || []).map((s) => s.label?.every || Infinity));
  if (Number.isFinite(every)) {
    const pick = EVERY.find((s) => s >= every) || 3600;
    $('job-every').value = String(pick);
  }
}

// ---------- 기록 ----------

async function openRuns(j) {
  $('runs-title').textContent = `${j.name} · 기록`;
  $('runs-list').replaceChildren(el('li', { class: 'meta', text: '불러오는 중…' }));
  $('runs-dialog').showModal();
  try {
    const { runs } = await api(`/api/backups/runs?job=${j.id}`);
    $('runs-list').replaceChildren(...(runs.length ? runs.map((r) => el('li', {}, [el('div', { class: 'li-row' }, [
      el('span', { text: `${fmtTime(r.started_at)} · ${TRIGGER[r.trigger] || '주기 실행'}` }),
      r.ok === null ? el('span', { class: 'tag', text: '진행 중' }) : r.ok
        ? el('span', { class: 'meta', text: `${fmtBytes(r.size)} · 파일 ${r.files}개 · ${nodeName(r.target_id)}` })
        : el('span', { class: 'tag sev-crit', text: '실패' }),
    ]), ...(r.ok === false ? [el('div', { class: 'meta', 'data-no-i18n': '', text: r.error })] : [])]))
      : [el('li', { class: 'meta', text: '아직 없습니다.' })]));
  } catch (e) { show(e.message); }
}

const TRIGGER = { manual: '직접 실행', schedule: '주기 실행', 'pre-restore': '되돌리기 전 백업' };

// ---------- 사본·되돌리기 ----------

// 사본 파일 이름(<UTC 시각>.dbk)의 시각
const copyTime = (c) => c.created || Math.floor(Date.UTC(+c.file.slice(0, 4), +c.file.slice(4, 6) - 1, +c.file.slice(6, 8),
  +c.file.slice(9, 11), +c.file.slice(11, 13), +c.file.slice(13, 15)) / 1000);

function openCopies(j) {
  $('copies-title').textContent = `${j.name} · ${window.t('사본')}`;
  const list = copiesOf(j);
  $('copies-list').replaceChildren(...(list.length ? list.map((c) => {
    const tags = [];
    if (c.reason === 'pre-restore') tags.push(el('span', { class: 'tag', text: '되돌리기 전 백업' }));
    if (!c.marked) tags.push(el('span', { class: 'tag', title: '이 기능 전에 만든 사본은 docs/backup.md의 방법으로 손으로 되돌립니다.', text: '표시 없음 · 손으로만' }));
    const go = el('button', { class: 'small', text: '되돌리기' });
    go.disabled = !c.marked;
    go.addEventListener('click', () => { $('copies-dialog').close(); openRestore(j, c); });
    return el('li', {}, [el('div', { class: 'li-row' }, [
      el('span', {}, [el('span', { text: fmtTime(copyTime(c)) }), ' ', ...tags]),
      el('span', { class: 'action-line' }, [el('span', { class: 'meta', text: fmtBytes(c.size) }), go]),
    ])]);
  }) : [el('li', { class: 'meta', text: '아직 없습니다.' })]));
  $('copies-dialog').showModal();
}

let restoring = null; // { job, copy, rid }

function openRestore(j, c) {
  restoring = { job: j, copy: c, rid: '' };
  $('restore-what').textContent = `${nodeName(j.node_id)} · ${j.name} · ${fmtTime(copyTime(c))}`;
  const items = [];
  for (const s of j.spec.services || []) {
    const box = el('input', { type: 'checkbox', 'data-service': s.service });
    box.checked = true;
    items.push(el('label', { class: 'check' }, [box, ' ', el('code', { 'data-no-i18n': '', text: `${specKey(j.spec)}/${s.service}` }),
      el('span', { class: 'meta', text: s.label && !(s.paths || []).length ? ' 라벨 사본 (멈추지 않음)' : ' 컨테이너를 잠시 멈춤' })]));
  }
  if ((j.spec.paths || []).length) {
    const box = el('input', { type: 'checkbox', 'data-host': '1' });
    box.checked = true;
    items.push(el('label', { class: 'check' }, [box, ' ', el('span', { text: '서버 경로' }), ' ',
      el('code', { 'data-no-i18n': '', text: j.spec.paths.join(', ') })]));
  }
  $('restore-items').replaceChildren(...items);
  for (const i of $('restore-items').querySelectorAll('input')) i.disabled = false;
  $('restore-safety').checked = true;
  $('restore-safety').disabled = false;
  $('restore-progress').hidden = true;
  $('restore-progress').replaceChildren();
  $('restore-go').hidden = false;
  $('restore-go').disabled = false;
  $('restore-cancel').textContent = window.t('취소');
  $('restore-dialog').showModal();
}

const PHASE = { safety: '지금 상태를 백업하는 중', prepare: '서버가 서명을 확인하는 중', transfer: '사본을 옮기는 중', restore: '넣는 중 (앱이 잠시 멈춥니다)' };

function restoreLine(text, cls) { return el('div', { class: cls || 'meta', text }); }

async function startRestore(ev) {
  ev.preventDefault();
  if (!restoring || restoring.rid) return;
  const services = [...$('restore-items').querySelectorAll('input[data-service]')].filter((i) => i.checked).map((i) => i.dataset.service);
  const host = !!$('restore-items').querySelector('input[data-host]:checked');
  if (!services.length && !host) return show('되돌릴 것을 고르세요');
  const { job, copy } = restoring;
  $('restore-go').disabled = true;
  try {
    const { rid } = await passkeySign('/api/backups/restore/options',
      { job_id: job.id, file: copy.file, services, host, safety: $('restore-safety').checked }, '/api/backups/restore');
    restoring.rid = rid;
  } catch (e) {
    $('restore-go').disabled = false;
    return show(signErrorText(e));
  }
  for (const i of $('restore-dialog').querySelectorAll('#restore-items input, #restore-safety')) i.disabled = true;
  $('restore-go').hidden = true;
  $('restore-cancel').textContent = window.t('닫기');
  const box = $('restore-progress');
  box.hidden = false;
  const rid = restoring.rid;
  const phase = restoreLine(PHASE.prepare);
  box.replaceChildren(phase);
  loadBackups().catch(() => {});
  for (let i = 0; i < 25000; i++) {
    await new Promise((r) => setTimeout(r, i < 10 ? 400 : 1500));
    let st;
    try { st = (await api(`/api/backups/restore/status?rid=${encodeURIComponent(rid)}`)).status; } catch (_) { continue; }
    if (!st.done) { phase.textContent = window.t(PHASE[st.phase] || PHASE.prepare); continue; }
    if (st.ok) {
      const r = st.result || {};
      box.replaceChildren(el('strong', { text: '되돌렸습니다.' }),
        el('div', { class: 'meta' }, [el('span', { text: '파일' }), ' ', el('span', { 'data-no-i18n': '', text: String(r.files || 0) }),
          ...(r.services?.length ? [' · ', el('code', { 'data-no-i18n': '', text: r.services.join(', ') })] : [])]),
        ...(r.notes || []).map((n) => el('div', { class: 'meta warn-line', 'data-no-i18n': '', text: n })));
      show('되돌렸습니다.', 'ok');
    } else {
      box.replaceChildren(el('strong', { text: '되돌리지 못했습니다.' }), el('div', { class: 'meta warn-line', 'data-no-i18n': '', text: st.error || '' }));
    }
    loadBackups().catch(() => {});
    return;
  }
}

// ---------- 복구 키 ----------

let keyPair = null;

async function openKeyDialog() {
  if (!(window.crypto && crypto.subtle && window.isSecureContext)) return show('이 브라우저는 X25519 키 만들기를 지원하지 않습니다.');
  const rk = bk.recovery_key;
  if (rk.desired && !confirm(window.t('새 복구 키를 만들면 이후 사본은 새 키로 암호화됩니다. 이전 사본은 이전 키로만 풀 수 있으니 이전 키도 버리지 마세요.'))) return;
  try {
    keyPair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  } catch (_) { return show('이 브라우저는 X25519 키 만들기를 지원하지 않습니다.'); }
  const priv = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
  // PKCS#8 X25519의 마지막 32바이트가 개인키
  const raw = new Uint8Array(priv).slice(-32);
  $('key-private').value = `DOUVE-BACKUP-KEY-1:${bufToB64u(raw)}`;
  $('key-kept').checked = false;
  $('key-save').disabled = true;
  $('key-dialog').showModal();
}

function closeKeyDialog() {
  $('key-private').value = '';
  keyPair = null;
  if ($('key-dialog').open) $('key-dialog').close();
}

async function saveKey() {
  if (!keyPair) return;
  const pub = bufToB64u(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  try {
    await withReauth(() => api('/api/backups/recovery-key', { pubkey: pub }));
    closeKeyDialog();
    show('공개키를 등록했습니다. 신뢰 목록 변경을 패스키로 승인하세요.', 'ok');
  } catch (e) { show(e.message); }
  loadBackups().catch(() => {});
}

// 앱 화면의 "백업 없음"에서 왔을 때: #new=<서버 id>:<앱 또는 계정/앱> → 그 앱으로 채운 "백업 추가"
function openFromHash() {
  const m = location.hash.match(/^#new=(\d+):(.+)$/);
  if (!m) return;
  history.replaceState(null, '', location.pathname);
  const nodeId = Number(m[1]);
  if (!bk.nodes.some((n) => n.id === nodeId)) return;
  openJob(null);
  $('job-node').value = String(nodeId);
  fillProjects(parseAppKey(decodeURIComponent(m[2])));
  fillTargets();
  projectChanged(); // 이름·주기를 앱에 맞춰 채운다
}

function initBackups() {
  $('add-job').addEventListener('click', () => openJob(null));
  $('open-help').addEventListener('click', () => $('help-dialog').showModal());
  $('help-close').addEventListener('click', () => $('help-dialog').close());
  $('job-form').addEventListener('submit', saveJob);
  $('job-cancel').addEventListener('click', () => $('job-dialog').close());
  $('job-node').addEventListener('change', () => { fillProjects(null); fillTargets(); });
  $('job-project').addEventListener('change', projectChanged);
  $('job-target').addEventListener('change', syncTargetWarn);
  $('runs-close').addEventListener('click', () => $('runs-dialog').close());
  $('copies-close').addEventListener('click', () => $('copies-dialog').close());
  $('restore-form').addEventListener('submit', startRestore);
  $('restore-cancel').addEventListener('click', () => $('restore-dialog').close());
  $('key-cancel').addEventListener('click', closeKeyDialog);
  $('key-dialog').addEventListener('close', () => { $('key-private').value = ''; });
  $('key-kept').addEventListener('change', () => { $('key-save').disabled = !$('key-kept').checked; });
  $('key-save').addEventListener('click', saveKey);
  $('key-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('key-private').value); show('복사했습니다.', 'ok'); } catch (_) { $('key-private').select(); }
  });
  $('key-download').addEventListener('click', () => {
    const blob = new Blob([`${$('key-private').value}\n`], { type: 'text/plain' });
    const a = el('a', { href: URL.createObjectURL(blob), download: 'douve-backup-recovery-key.txt' });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  loadBackups().then(openFromHash).catch((e) => show(e.message));
  const busy = () => ['job-dialog', 'key-dialog', 'runs-dialog', 'help-dialog', 'copies-dialog', 'restore-dialog'].some((id) => $(id).open);
  setInterval(() => { if (!document.hidden && !busy()) loadBackups().catch(() => {}); }, 15000);
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'backups') initBackups(); });
