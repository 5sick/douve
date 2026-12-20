'use strict';
// 앱(docker compose)·비밀값 보관함 화면. app.js·ui.js의 공용 함수($, api, show, el, fmtTime,
// withReauth, toRequestOptions, assertionJson, friendlyWebAuthnError)를 쓴다.
//
// 보관함 암호화 (Agent internal/agent/vault와 같은 형식):
//   0x01 ‖ 임시 공개키(32) ‖ nonce(12) ‖ AES-256-GCM(값)
//   키 = HKDF-SHA256(X25519 공유값, salt = 임시 공개키 ‖ 받는 쪽 공개키, info = "douve-vault:v1")
//   AAD = "douve-secret:v1\n<서버 id>\n<이름>" (값 보기 결과는 "douve-reveal:v1\n…")

const VAULT_INFO = 'douve-vault:v1';
const te = new TextEncoder();
const concatBytes = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
};
const secretAad = (nodeId, name) => te.encode(`douve-secret:v1\n${nodeId}\n${name}`);
const revealAad = (nodeId, name) => te.encode(`douve-reveal:v1\n${nodeId}\n${name}`);

function vaultSupported() {
  return !!(window.crypto && crypto.subtle && window.isSecureContext);
}

async function vaultKey(shared, salt) {
  const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(VAULT_INFO) },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// 받는 쪽(서버 보관함) 공개키로 암호화 → base64url
async function vaultSeal(pubB64u, plaintext, aad) {
  const rpub = new Uint8Array(b64uToBuf(pubB64u));
  const to = await crypto.subtle.importKey('raw', rpub, { name: 'X25519' }, false, []);
  const eph = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const epk = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: to }, eph.privateKey, 256);
  const key = await vaultKey(shared, concatBytes(epk, rpub));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, plaintext));
  return bufToB64u(concatBytes(new Uint8Array([1]), epk, nonce, ct));
}

// 내 임시 키쌍으로 받은 암호문 풀기 (값 보기)
async function vaultOpen(pair, myPub, boxB64u, aad) {
  const box = new Uint8Array(b64uToBuf(boxB64u));
  if (box.length < 61 || box[0] !== 1) throw new Error('암호문 형식 오류');
  const epk = box.slice(1, 33);
  const nonce = box.slice(33, 45);
  const from = await crypto.subtle.importKey('raw', epk, { name: 'X25519' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: from }, pair.privateKey, 256);
  const key = await vaultKey(shared, concatBytes(epk, myPub));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, box.slice(45));
  return new TextDecoder().decode(pt);
}

let appsState = { nodes: [] };
// 관리자만 비밀값·보관함을 다룬다. 운영자(그 서버 권한)는 상태·서비스·백업 상태와 최근 로그·다시 시작만 (Hub가 비밀값을 보내지 않음)
const canManage = () => appsState.manage !== false;

const actionError = signErrorText;

// 변수 한 줄: 이름 · 상태 표시 · 무엇인지 한 줄 설명 (+ 할 일)
const refsOf = (f) => (f.refs && f.refs.length ? f.refs : [f.name]);
const missingRefs = (node, f) => (f.managed ? refsOf(f).filter((r) => !node.secrets.some((s) => s.name === r)) : []);

function findingRow(node, app, f) {
  const missingNames = missingRefs(node, f);
  const missing = missingNames.length > 0;
  let tag, cls, why;
  if (missing) [tag, cls, why] = ['보관함에 없음', 'sev-crit', '앱이 이 이름을 쓰는데 값이 없습니다'];
  else if (f.managed) [tag, cls, why] = ['보관함 값', '', '배포 때 채워집니다'];
  else if (f.conflict) [tag, cls, why] = ['서비스마다 값이 다름', 'sev-warn', '값을 같게 맞춘 뒤 옮길 수 있습니다'];
  else [tag, cls, why] = ['평문', 'sev-crit', '파일에 그대로 적혀 있습니다'];
  const right = el('span', { class: `tag ${cls}`, text: tag });
  // 표시가 이미 말해 주는 것은 반복하지 않는다 — 할 일이 있을 때만 설명
  const detail = missing || f.conflict ? [window.t(why)] : [];
  if (f.managed) detail.push(f.template || `douve:${f.name}`);
  else if (f.preview) detail.push(f.preview);
  detail.push(f.services.join(', '));
  const kids = [
    el('div', { class: 'li-row' }, [el('code', { 'data-no-i18n': '', text: f.key }), right]),
    el('div', { class: 'meta', 'data-no-i18n': '', text: detail.join(' · ') }),
  ];
  for (const c of f.copies || [])
    kids.push(el('div', { class: 'meta warn-line' }, [el('span', { class: 'tag sev-warn', text: '평문 사본' }), ' ',
      el('span', { 'data-no-i18n': '', text: c }), el('span', { text: ' — 직접 지우세요' })]));
  if (missing) {
    const add = el('button', { class: 'small', text: '값 추가' });
    add.addEventListener('click', () => openSecretDialog(node.id, null, missingNames[0], f.template ? '' : f.key));
    kids.push(el('div', { class: 'row end' }, [add]));
  }
  return el('li', {}, kids);
}

// 백업 상태: 이 앱을 담는 백업 작업 중 가장 나쁜 것 (실패 > 오래됨 > 꺼짐 > 정상). 없으면 "백업 추가"로 바로 간다.
function backupTag(node, app) {
  const jobs = app.backups || [];
  const now = Date.now() / 1000;
  if (!jobs.length) {
    if (!canManage()) return el('span', { class: 'tag sev-warn', text: '백업 없음' });
    const a = el('a', { class: 'tag sev-warn', href: `/backups#new=${node.id}:${encodeURIComponent(app.owner ? `${app.owner}/${app.name}` : app.name)}`, text: '백업 없음' });
    a.title = '이 앱의 백업 작업이 없습니다. 눌러서 추가합니다';
    return a;
  }
  const rank = (j) => (j.last_ok === false ? 0 : j.enabled && j.last_success && now - j.last_success > 2 * j.every + 3600 ? 1 : !j.enabled ? 2 : 3);
  const worst = [...jobs].sort((x, y) => rank(x) - rank(y))[0];
  const ago = worst.last_success ? fmtAgo(now - worst.last_success) : '';
  let text, cls;
  if (worst.running) [text, cls] = ['백업 중', ''];
  else if (worst.last_ok === false) [text, cls] = [ago ? `백업 실패 · 마지막 성공 ${ago}` : '백업 실패', 'sev-crit'];
  else if (!worst.last_success) [text, cls] = [worst.enabled ? '백업 아직 안 됨' : '백업 꺼짐', 'sev-warn'];
  else if (rank(worst) === 1) [text, cls] = [`백업 밀림 · ${ago}`, 'sev-warn'];
  else if (!worst.enabled) [text, cls] = [`백업 꺼짐 · ${ago}`, 'sev-warn'];
  else [text, cls] = [`백업 ${ago} ✓`, ''];
  const a = canManage() ? el('a', { class: `tag ${cls}`, href: '/backups', text }) : el('span', { class: `tag ${cls}`, text });
  a.title = jobs.map((j) => j.name).join(', ');
  return a;
}

// 계정(rootless Podman) 앱은 "계정/앱"으로 보이고, 작업 요청에 계정을 함께 보낸다 (서명에 들어간다)
const appLabel = (app) => (app.owner ? `${app.owner}/${app.name}` : app.name);
const appTarget = (app) => (app.owner ? { project: app.name, owner: app.owner } : { project: app.name });

// 비밀값 상태 표시 한 개 (목록·앱 페이지 공용)
function secretStatus(node, app) {
  const plain = app.findings.filter((f) => !f.managed && !f.conflict);
  const managed = app.findings.filter((f) => f.managed);
  const missing = managed.filter((f) => missingRefs(node, f).length);
  return plain.length ? el('span', { class: 'tag sev-crit', text: `평문 ${plain.length}개` })
    : missing.length ? el('span', { class: 'tag sev-crit', text: `값 없음 ${missing.length}개` })
      : managed.length ? el('span', { class: 'tag', text: '모두 보관됨 ✓' })
        : el('span', { class: 'tag', text: '비밀값 없음' });
}

// 실행 상태: Quadlet 앱이 멈추면 컨테이너가 없어진다(--rm) — 그래도 "멈춤"으로 보인다
function runState(app) {
  if (!app.total) return el('span', { class: 'tag sev-warn', text: '멈춰 있음' });
  if (app.running < app.total) return el('span', { class: 'tag sev-warn', text: `실행 중 ${app.running}/${app.total}` });
  return el('span', { class: 'tag', text: app.total > 1 ? `실행 중 ${app.running}/${app.total}` : '실행 중' });
}

const addrURL = (a) => `https://${a.host}${a.path_prefix && a.path_prefix !== '/' ? a.path_prefix : ''}`;
const appHref = (node, app) => `/apps?app=${node.id}:${encodeURIComponent(appLabel(app))}`;

// 목록의 앱 한 장: 이름 · 상태 · 서비스 · 비밀값 · 백업. 누르면 앱 페이지
function appCard(node, app) {
  const title = el('a', { class: 'app-title', href: appHref(node, app) }, [el('strong', { 'data-no-i18n': '', text: app.name }), icon('chevron-right', 16)]);
  const meta = [];
  if (app.owner) meta.push(el('span', { text: `계정 ${app.owner}` }));
  for (const ad of app.addresses || []) meta.push(el('a', { href: addrURL(ad), target: '_blank', rel: 'noopener', 'data-no-i18n': '', text: ad.host }));
  const head = el('div', { class: 'li-row' }, [title,
    el('div', { class: 'row tags' }, [runState(app), ...(canManage() ? [secretStatus(node, app)] : []), backupTag(node, app)])]);
  const kids = [head];
  if (meta.length) kids.push(el('div', { class: 'meta' }, meta.flatMap((m, i) => (i ? [' · ', m] : [m]))));
  if ((app.unfilled || []).length) kids.push(el('div', { class: 'meta warn-line', text: '보관함 값 없이 실행 중 — 다시 배포하세요' }));
  return el('div', { class: 'card stack app-card' }, kids);
}

// 앱 페이지의 비밀값 칸: 변수 목록 + 할 일 버튼
function secretsBody(node, app) {
  const plain = app.findings.filter((f) => !f.managed && !f.conflict);
  const managed = app.findings.filter((f) => f.managed);
  const missing = managed.filter((f) => missingRefs(node, f).length);
  const unfilled = (app.unfilled || []).map((u) => el('div', { class: 'banner' }, [
    el('strong', { text: '보관함 값 없이 실행 중' }), ' ',
    el('span', { 'data-no-i18n': '', text: `${u.container}: ${u.keys.join(', ')}` }),
    el('div', { class: 'meta', text: 'Douve 없이 compose up을 해서 값 대신 douve:이름이 들어갔습니다. 다시 배포하세요.' }),
  ]));
  const body = app.error ? [el('div', { class: 'meta', 'data-no-i18n': '', text: app.error })]
    : app.findings.length ? [el('ul', { class: 'list' }, app.findings.map((f) => findingRow(node, app, f)))]
      : [el('div', { class: 'meta', text: '비밀번호·API 키처럼 보이는 값이 없습니다.' })];
  const actions = [];
  if (plain.length) {
    const b = el('button', { class: 'small primary', text: `보관함으로 옮기기 (${plain.length})` });
    b.disabled = !node.connected;
    b.addEventListener('click', () => importApp(node, app, b));
    actions.push([b, '파일의 값을 douve:이름으로 바꾸고, 값은 암호화해 보관합니다']);
  }
  if (managed.length || (app.kind === 'quadlet' && !app.total)) {
    const b = el('button', { class: plain.length ? 'small' : 'small primary', text: app.total ? '다시 배포' : '배포해서 시작' });
    b.disabled = !node.connected || missing.length > 0;
    b.addEventListener('click', () => deployApp(node, app, b));
    actions.push([b, missing.length ? '비어 있는 값을 먼저 추가하세요' : app.kind === 'quadlet'
      ? `보관함 값으로 Podman secret을 갱신하고 ${app.unit || app.name} 다시 시작`
      : `보관함 값을 채워 ${app.engine === 'podman' ? 'podman' : 'docker'} compose up -d`]);
  }
  // root 앱을 계정(rootless) 앱으로 옮길 때: 이 앱이 쓰는 보관함 값을 "<계정>.<옛 이름>"으로 한 번에 복사 (패스키 1번)
  const refs = [...new Set(managed.flatMap((f) => f.refs || [f.name]))];
  if (!app.owner && refs.length) {
    const b = el('button', { class: 'small', text: '계정 앱용 이름으로 복사' });
    b.disabled = !node.connected;
    b.addEventListener('click', () => copyForAccount(node, app, refs, b));
    actions.push([b, '계정(rootless) 앱으로 옮기기 전에: 이 앱의 보관함 값을 "<계정>." 이름으로 복사합니다']);
  }
  const foot = actions.map(([b, help]) => el('div', { class: 'action-line' }, [b, el('span', { class: 'meta', text: help })]));
  return [...unfilled, ...body, ...foot];
}

function commandRow([label, cmd]) {
  const copy = el('button', { class: 'icon-btn', title: '복사', 'aria-label': '복사' }, [icon('copy', 15)]);
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(cmd); show('복사했습니다.', 'ok'); } catch (_) { /* 직접 선택 */ }
  });
  return el('li', {}, [el('div', { class: 'li-row nowrap' }, [
    el('div', { class: 'cmd' }, [el('div', { class: 'meta', text: label }), el('code', { 'data-no-i18n': '', text: cmd })]), copy])]);
}

function containerRow(c) {
  const st = c.state === 'running' ? (c.health === 'unhealthy' ? ['비정상', 'sev-crit'] : ['실행 중', ''])
    : c.state === 'restarting' ? ['다시 시작 중', 'sev-warn'] : [c.state === 'exited' ? '멈춰 있음' : c.state, 'sev-warn'];
  const sub = [c.image, (c.ports || []).length ? `포트 ${c.ports.join(', ')}` : ''].filter(Boolean).join(' · ');
  return el('li', {}, [el('div', { class: 'li-row' }, [
    el('div', {}, [el('code', { 'data-no-i18n': '', text: c.name }), el('div', { class: 'meta', 'data-no-i18n': '', text: sub })]),
    el('span', { class: `tag ${st[1]}`, text: st[0], title: c.status || '' })])]);
}

function addressRow(ad) {
  const ways = [ad.internal ? '내부 길' : '', ad.external ? (ad.auth === 'public' ? '공개' : 'Douve 로그인') : ''].filter(Boolean);
  return el('li', {}, [el('div', { class: 'li-row' }, [
    el('div', {}, [el('a', { href: addrURL(ad), target: '_blank', rel: 'noopener', 'data-no-i18n': '', text: addrURL(ad).replace('https://', '') }),
      el('div', { class: 'meta', text: ways.join(' · ') })]),
    el('a', { class: 'icon-btn', href: `/services#edit=${ad.id}`, title: '서비스 고치기', 'aria-label': '서비스 고치기' }, [icon('pencil', 15)])])]);
}

function backupRow(node, app, j) {
  const now = Date.now() / 1000;
  const when = j.last_success ? `마지막 성공 ${fmtAgo(now - j.last_success)}` : '아직 안 됨';
  const st = j.running ? ['백업 중', ''] : j.last_ok === false ? ['실패', 'sev-crit'] : !j.enabled ? ['꺼짐', 'sev-warn'] : ['켜짐', ''];
  return el('li', {}, [el('div', { class: 'li-row' }, [
    el('div', {}, [canManage() ? el('a', { href: '/backups', 'data-no-i18n': '', text: j.name }) : el('span', { 'data-no-i18n': '', text: j.name }),
      el('div', { class: 'meta', text: when })]),
    el('span', { class: `tag ${st[1]}`, text: st[0] })])]);
}

// 앱 페이지: /apps?app=<서버 id>:<앱 또는 계정/앱>
function selectedApp() {
  const v = new URLSearchParams(location.search).get('app');
  if (!v) return null;
  const i = v.indexOf(':');
  return { nodeId: Number(v.slice(0, i)), label: v.slice(i + 1) };
}

function renderAppView(sel) {
  const node = appsState.nodes.find((n) => n.id === sel.nodeId);
  const app = node?.apps.find((a) => appLabel(a) === sel.label);
  if (!app) {
    $('app-name').textContent = sel.label;
    $('app-meta').textContent = window.t('이 앱을 찾지 못했습니다. 지웠거나 아직 찾기 전입니다.');
    for (const id of ['app-state', 'app-addresses', 'app-secrets', 'app-backups', 'app-commands']) $(id).replaceChildren();
    $('app-logs').hidden = $('app-restart').hidden = true;
    return;
  }
  document.title = `Douve ${app.name}`;
  $('app-name').textContent = app.name;
  const kind = app.kind === 'quadlet' ? 'Podman Quadlet' : app.engine === 'podman' ? 'podman compose' : 'docker compose';
  $('app-meta').replaceChildren(...[node.name, app.owner ? `${window.t('계정')} ${app.owner}` : '', kind, node.connected ? '' : window.t('접속 끊김')]
    .filter(Boolean).flatMap((x, i) => (i ? [' · ', el('span', { 'data-no-i18n': '', text: x })] : [el('span', { 'data-no-i18n': '', text: x })])));
  // 상태 (최근 로그·다시 시작: 패스키 승인)
  for (const [id, fn] of [['app-logs', showAppLogs], ['app-restart', restartApp]]) {
    const b = $(id);
    b.hidden = false;
    b.disabled = !node.connected;
    b.onclick = () => fn(node, app, b);
  }
  const cs = app.containers || [];
  $('app-state').replaceChildren(el('div', { class: 'row tags start' }, [runState(app), backupTag(node, app)]),
    cs.length ? el('ul', { class: 'list' }, cs.map(containerRow))
      : el('div', { class: 'meta', text: !app.total ? (app.kind === 'quadlet' ? '멈춰 있습니다. 위의 다시 시작 버튼이나 아래 "배포해서 시작"으로 띄웁니다.' : '컨테이너가 없습니다.')
        : '컨테이너 정보를 아직 받지 못했습니다 (서버 접속을 기다리는 중).' }));
  // 서비스 (그 앱의 포트로 연결된 것)
  const ads = app.addresses || [];
  $('app-addresses').replaceChildren(ads.length ? el('ul', { class: 'list' }, ads.map(addressRow))
    : el('div', { class: 'meta', text: cs.some((c) => (c.ports || []).length) ? '아직 연결된 서비스가 없습니다. + 로 도메인을 연결합니다.'
      : cs.length ? '서버에 연 포트가 없어 서비스로 연결할 수 없습니다. compose의 ports나 Quadlet의 PublishPort로 포트를 여세요.'
        : '아직 연결된 서비스가 없습니다. 앱이 실행 중일 때 연 포트로 연결할 수 있습니다.' }));
  const port = cs.flatMap((c) => c.ports || [])[0];
  const add = $('app-add-address');
  add.hidden = !port;
  add.href = port ? `/services#new=${node.id}:${port}` : '#';
  // 비밀값 (관리자만)
  $('app-secrets-section').hidden = !canManage();
  $('app-secrets').replaceChildren(...(canManage() ? secretsBody(node, app) : []));
  // 백업
  const jobs = app.backups || [];
  $('app-backups').replaceChildren(jobs.length ? el('ul', { class: 'list' }, jobs.map((j) => backupRow(node, app, j)))
    : el('div', { class: 'meta', text: canManage() ? '백업 작업이 없습니다. + 로 이 앱의 볼륨·폴더를 백업합니다.' : '백업 작업이 없습니다.' }));
  $('app-add-backup').href = `/backups#new=${node.id}:${encodeURIComponent(appLabel(app))}`;
  $('app-add-backup').hidden = !canManage();
  // 서버에서 직접
  $('app-terminal').href = `/terminal?node=${node.id}`;
  $('app-commands').replaceChildren(el('ul', { class: 'list' }, appCommands(app).filter(([, c]) => c).map(commandRow)));
}

async function importApp(node, app, btn) {
  const plain = app.findings.filter((f) => !f.managed && !f.conflict);
  const copies = [...new Set(plain.flatMap((f) => f.copies || []))];
  const msg = [`${node.name} / ${appLabel(app)}: ${plain.map((f) => f.key).join(', ')}`,
    app.kind === 'quadlet' ? window.t('값을 이 서버의 보관함과 Podman secret으로 옮기고, .container 파일의 평문은 Secret= 줄로 바꿉니다. 유닛은 다음 배포 때 다시 시작합니다.')
      : window.t('값을 이 서버의 보관함으로 옮기고, 파일의 값은 douve:이름으로 바꿉니다. 바꾼 뒤 compose가 다시 읽어 확인하고, 틀리면 되돌립니다.'),
    window.t('이후 이 앱을 다시 띄울 때는 "다시 배포"를 쓰세요 (그냥 compose up을 하면 값 대신 douve:이름이 들어갑니다).'),
    copies.length ? `${window.t('평문 사본이 남은 파일은 직접 지우세요:')}\n${copies.join('\n')}` : '',
    window.t('패스키로 승인하면 서버가 서명을 확인한 뒤 실행합니다.')].filter(Boolean).join('\n\n');
  if (!confirm(msg)) return;
  btn.disabled = true;
  show('서버에서 옮기는 중…', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'import', ...appTarget(app), keys: plain.map((f) => f.key) });
    if (st.ok) {
      const r = st.result || {};
      show(`옮겼습니다: ${(r.secrets || []).length}개 · 바꾼 파일 ${(r.files || []).join(', ')}${(r.copies || []).length ? ` · 평문 사본을 지우세요: ${r.copies.join(', ')}` : ''}`, 'ok');
    } else show(`옮기지 못했습니다: ${st.error}`);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
  loadApps().catch(() => {});
}

async function deployApp(node, app, btn) {
  const what = app.kind === 'quadlet' ? window.t('보관함 값으로 Podman secret을 갱신하고 유닛을 다시 시작합니다.')
    : window.t('보관함 값을 채워 compose up -d를 실행합니다. 바뀐 컨테이너는 다시 만들어집니다.');
  if (!confirm(`${node.name} / ${appLabel(app)}\n\n${what}\n\n${window.t('패스키로 승인하면 서버가 서명을 확인한 뒤 실행합니다.')}`)) return;
  btn.disabled = true;
  show('배포 중…', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'deploy', ...appTarget(app) });
    if (st.ok) show(`배포했습니다 (보관함 값 ${(st.result?.secrets || []).length}개)`, 'ok');
    else show(`배포하지 못했습니다: ${st.error}`);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
  loadApps().catch(() => {});
}

async function restartApp(node, app, btn) {
  const what = app.kind === 'quadlet' ? window.t('systemd 유닛을 다시 시작합니다 (systemctl restart).')
    : window.t('compose restart로 컨테이너를 다시 시작합니다. 설정·보관함 값은 지난 배포 그대로입니다.');
  if (!confirm(`${node.name} / ${appLabel(app)}\n\n${what}\n\n${window.t('패스키로 승인하면 서버가 서명을 확인한 뒤 실행합니다.')}`)) return;
  btn.disabled = true;
  show('다시 시작하는 중…', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'restart', ...appTarget(app) });
    if (st.ok) show('다시 시작했습니다.', 'ok');
    else show(`다시 시작하지 못했습니다: ${st.error}`);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
  loadApps().catch(() => {});
}

// 최근 로그: 승인할 때마다 한 번 가져온다 (실시간 따라가기 없음). Hub는 결과를 한 번만 내주고 지운다.
async function showAppLogs(node, app, btn) {
  btn.disabled = true;
  show('로그를 가져오는 중… 패스키로 승인하세요.', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'logs', ...appTarget(app) });
    if (!st.ok) throw new Error(st.error || '로그를 받지 못했습니다');
    const r = st.result || {};
    $('logs-title').textContent = `${node.name} · ${appLabel(app)}`;
    $('logs-meta').textContent = [window.t(app.kind === 'quadlet' ? '최근 200줄 (journal)' : '서비스마다 최근 200줄'),
      r.truncated ? window.t('길어서 앞부분은 잘랐습니다') : '', window.t('다시 보려면 다시 승인합니다')].filter(Boolean).join(' · ');
    $('logs-output').textContent = r.output || window.t('(로그가 없습니다)');
    $('logs-dialog').showModal();
    $('logs-output').scrollTop = $('logs-output').scrollHeight;
    show('', 'ok');
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
}

function closeLogs() {
  $('logs-output').textContent = '';
  if ($('logs-dialog').open) $('logs-dialog').close();
}

let revealTimer = 0;
function closeReveal() {
  clearTimeout(revealTimer);
  $('reveal-value').value = '';
  if ($('reveal-dialog').open) $('reveal-dialog').close();
}

async function revealSecret(node, s, btn) {
  if (!vaultSupported()) return show('이 브라우저는 보관함 암호화(X25519)를 지원하지 않습니다.');
  btn.disabled = true;
  try {
    const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const myPub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const st = await appAction({ node_id: node.id, op: 'reveal', name: s.name, epk: bufToB64u(myPub) });
    if (!st.ok || !st.result?.box) throw new Error(st.error || '값을 받지 못했습니다');
    const value = await vaultOpen(pair, myPub, st.result.box, revealAad(node.id, s.name));
    $('reveal-title').textContent = `${node.name} · ${s.name}`;
    $('reveal-value').value = value;
    $('reveal-dialog').showModal();
    revealTimer = setTimeout(closeReveal, 30000);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
}

// 이름 추천: 앱이 쓰는데 비어 있는 이름 먼저, 그다음 이 서버의 기존 이름 (바꾸기)
function nameSuggestions(node) {
  const out = [];
  for (const m of node.missing || []) out.push({ name: m, why: '앱이 쓰는데 비어 있음' });
  return out;
}

function usageKey(name, key) {
  if (key) return key;
  const base = (name.split('.').pop() || 'VALUE').replace(/[^a-z0-9_]/gi, '_').toUpperCase();
  return base || 'VALUE';
}

let usageForKey = '';
function syncUsage() {
  const name = $('secret-name').value.trim() || '이름';
  $('secret-usage').textContent = `${usageKey(name, usageForKey)}: douve:${name}`;
  $('secret-usage-embed').textContent = `DB_URL: "postgres://user:{{douve:${name}}}@db"`;
}

function syncSuggestions() {
  const node = appsState.nodes.find((n) => String(n.id) === $('secret-node').value);
  const sug = node ? nameSuggestions(node) : [];
  $('secret-suggest').replaceChildren(...sug.map((x) => el('option', { value: x.name, label: window.t(x.why) })));
  const chips = $('secret-suggest-chips');
  chips.replaceChildren(...(($('secret-name').readOnly ? [] : sug).map((x) => {
    const c = el('button', { type: 'button', class: 'chip', 'data-no-i18n': '', text: x.name, title: window.t(x.why) });
    c.addEventListener('click', () => { $('secret-name').value = x.name; syncUsage(); secretWhere(); $('secret-value').focus(); });
    return c;
  })));
  chips.hidden = !chips.children.length;
  secretWhere();
}

// 값 넣는 창 아래 한 줄: 고른 서버에서 이 이름이 어떤 상태인지 (다른 서버에 넣는 실수를 막는다)
function secretWhere() {
  const box = $('secret-where');
  const name = $('secret-name').value.trim();
  const node = appsState.nodes.find((n) => String(n.id) === $('secret-node').value);
  const editing = $('secret-node').dataset.editing === '1';
  const apps = (list) => el('span', { 'data-no-i18n': '', text: list.join(', ') });
  let parts = [];
  if (!node) parts = [el('span', { text: '서버를 고르세요.' })];
  else if (name && !editing) {
    const have = (node.secrets || []).find((x) => x.name === name);
    const waiting = (node.missing_by || {})[name];
    if (have) {
      parts = [el('span', { class: 'tag sev-warn', text: '이미 있는 값' }), ' ', el('span', { text: '저장하면 지금 값을 바꿉니다.' })];
      if (have.used_by.length) parts.push(' ', el('span', { text: '쓰는 앱:' }), ' ', apps(have.used_by));
    } else if (waiting) {
      parts = [el('span', { text: '이 서버에서 이 값을 기다리는 앱:' }), ' ', apps(waiting)];
    } else {
      // 이 서버의 앱은 안 쓰는데 다른 서버의 앱이 쓰는 이름
      const elsewhere = appsState.nodes.filter((n) => n.id !== node.id && n.vault_pubkey &&
        (((n.missing_by || {})[name]) || (n.secrets || []).some((x) => x.name === name && x.used_by.length)));
      if (elsewhere.length) {
        parts = [el('span', { class: 'tag sev-warn', text: '다른 서버' }), ' ',
          el('span', { text: '이 서버의 앱은 이 이름을 쓰지 않습니다. 쓰는 서버:' }), ' ', apps(elsewhere.map((n) => n.name))];
        if (!$('secret-node').disabled) {
          for (const n of elsewhere.slice(0, 3)) {
            const b = el('button', { type: 'button', class: 'small', text: '이 서버로 바꾸기' });
            b.prepend(el('span', { 'data-no-i18n': '', text: `${n.name} · ` }));
            b.addEventListener('click', () => { $('secret-node').value = String(n.id); syncSuggestions(); });
            parts.push(' ', b);
          }
        }
      } else parts = [el('span', { text: '아직 이 이름을 쓰는 앱이 없습니다.' })];
    }
  }
  box.replaceChildren(...parts);
  box.hidden = !parts.length;
}

function openSecretDialog(nodeId, s, presetName, presetKey) {
  const nodes = appsState.nodes.filter((n) => n.vault_pubkey);
  if (!nodes.length) return show('보관함을 쓸 수 있는 서버가 없습니다 (Agent가 root로 돌고 docker나 podman이 있어야 합니다).');
  if (!vaultSupported()) return show('이 브라우저는 보관함 암호화(X25519)를 지원하지 않습니다.');
  const opts = nodes.map((n) => el('option', { value: String(n.id), 'data-no-i18n': '', text: n.name }));
  // 서버가 여럿인데 어디서 열었는지 모르면(위쪽 "값 추가") 미리 고르지 않는다 — 첫 서버에 넣는 실수
  if (!nodeId && nodes.length > 1) opts.unshift(el('option', { value: '', text: '서버를 고르세요' }));
  $('secret-node').replaceChildren(...opts);
  $('secret-node').value = nodeId ? String(nodeId) : nodes.length > 1 ? '' : String(nodes[0].id);
  // 앱 카드·서버 줄·값 바꾸기에서 열면 그 서버로 고정
  $('secret-node').disabled = !!nodeId;
  $('secret-node').dataset.editing = s ? '1' : '';
  $('secret-name').value = s ? s.name : presetName || '';
  $('secret-name').readOnly = !!s || !!presetName;
  $('secret-value').value = '';
  $('secret-note').value = s ? s.note : '';
  $('secret-title').textContent = s ? '값 바꾸기' : '값 추가';
  usageForKey = presetKey || '';
  syncSuggestions();
  syncUsage();
  secretWhere();
  $('secret-dialog').showModal();
  (s || presetName ? $('secret-value') : $('secret-name')).focus();
}

async function saveSecret(ev) {
  ev.preventDefault();
  const node = appsState.nodes.find((n) => String(n.id) === $('secret-node').value);
  const name = $('secret-name').value.trim();
  const value = $('secret-value').value;
  if (!node) { secretWhere(); $('secret-node').focus(); return; }
  if (!name || !value) return;
  $('secret-save').disabled = true;
  try {
    const box = await vaultSeal(node.vault_pubkey, te.encode(value), secretAad(node.id, name));
    await withReauth(() => api('/api/vault/put', { node_id: node.id, name, box, pubkey: node.vault_pubkey, note: $('secret-note').value.trim() }));
    $('secret-value').value = '';
    $('secret-dialog').close();
    show(`저장했습니다: ${node.name} · ${name} — 이 값을 쓰는 앱은 "다시 배포"해야 바뀝니다.`, 'ok');
    loadApps().catch(() => {});
  } catch (e) { show(e.name ? friendlyWebAuthnError(e) : e.message); }
  $('secret-save').disabled = false;
}

async function deleteSecretRow(node, s) {
  const used = s.used_by.length ? `\n\n${window.t('이 값을 쓰는 앱:')} ${s.used_by.join(', ')} — ${window.t('다시 배포하면 실패합니다.')}` : '';
  if (!confirm(`${node.name} · ${s.name}\n\n${window.t('보관함에서 지웁니다. 되돌릴 수 없습니다.')}${used}`)) return;
  try {
    await withReauth(() => api('/api/vault/delete', { id: s.id }));
    show('지웠습니다.', 'ok');
    loadApps().catch(() => {});
  } catch (e) { show(e.name ? friendlyWebAuthnError(e) : e.message); }
}

function secretRow(node, s) {
  const tags = [];
  if (s.stale) tags.push(el('span', { class: 'tag sev-crit', text: '풀 수 없음', title: window.t('서버 보관함 키가 바뀌었습니다. 값을 다시 넣으세요') }));
  else if (!s.used_by.length) tags.push(el('span', { class: 'tag', text: '쓰는 앱 없음' }));
  const used = s.used_by.length ? `${s.used_by.join(', ')}에서 사용` : '';
  const info = el('div', {}, [
    el('div', {}, [el('code', { 'data-no-i18n': '', text: s.name }), ...tags.flatMap((t) => [' ', t])]),
    el('div', { class: 'meta', text: [used, s.note, `바꾼 때 ${fmtTime(s.updated_at)}`].filter(Boolean).join(' · ') }),
  ]);
  const view = el('button', { class: 'small', text: '보기' });
  view.disabled = !node.connected || s.stale;
  view.addEventListener('click', () => revealSecret(node, s, view));
  const edit = el('button', { class: 'small', text: '바꾸기' });
  edit.addEventListener('click', () => openSecretDialog(node.id, s));
  const del = el('button', { class: 'small danger', text: '지우기' });
  del.addEventListener('click', () => deleteSecretRow(node, s));
  const copy = el('button', { class: 'small', text: '새 이름으로 복사' });
  copy.title = window.t('계정 앱으로 옮길 때 "<계정>."으로 시작하는 이름이 필요합니다. 옛 이름의 값은 그대로 남습니다.');
  copy.disabled = !node.connected || s.stale;
  copy.addEventListener('click', () => copySecret(node, s, copy));
  return el('li', {}, [el('div', { class: 'li-row' }, [info, el('div', { class: 'btns' }, [view, copy, edit, del])])]);
}

async function copyForAccount(node, app, refs, btn) {
  const account = (prompt(`${node.name} / ${app.name}\n${window.t('옮겨 갈 계정 이름')}`, app.name) || '').trim();
  if (!account) return;
  const pairs = refs.filter((r) => !r.startsWith(`${account}.`)).map((r) => ({ from: r, to: `${account}.${r}` }));
  if (!pairs.length) { show('이미 모두 그 계정 이름입니다.', 'ok'); return; }
  if (!confirm(`${pairs.map((p) => `${p.from} → ${p.to}`).join('\n')}\n\n${window.t('패스키로 승인하면 서버가 서명을 확인한 뒤 복사합니다. 옛 이름의 값은 그대로 남습니다.')}`)) return;
  btn.disabled = true;
  show('서버에서 복사하는 중…', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'copy', pairs });
    if (st.ok) show(`복사했습니다: ${(st.result?.names || []).length}개`, 'ok');
    else show(`복사하지 못했습니다: ${st.error}`);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
  loadApps().catch(() => {});
}

// 보관함 값 복사: 서버(Agent)가 풀어 새 이름으로 다시 봉인한다 (이름이 암호문에 묶여 있어 Hub는 이름만 바꿀 수 없다)
async function copySecret(node, s, btn) {
  const to = (prompt(`${s.name} → ${window.t('새 이름 (예: 계정.앱.값)')}`, '') || '').trim();
  if (!to) return;
  btn.disabled = true;
  show('서버에서 복사하는 중…', 'ok');
  try {
    const st = await appAction({ node_id: node.id, op: 'copy', name: s.name, to });
    if (st.ok) show(`복사했습니다: ${to} (옛 이름 ${s.name}은 그대로 있습니다. 다 옮긴 뒤 지우세요)`, 'ok');
    else show(`복사하지 못했습니다: ${st.error}`);
  } catch (e) { show(actionError(e)); }
  btn.disabled = false;
  loadApps().catch(() => {});
}

async function loadApps() {
  appsState = await api('/api/compose');
  const sel = selectedApp();
  $('add-secret').hidden = $('vault-section').hidden = !canManage();
  $('list-view').hidden = !!sel;
  $('app-view').hidden = !sel;
  if (sel) { renderAppView(sel); return; }
  const nodes = appsState.nodes;
  let plain = 0, apps = 0, missing = 0;
  for (const n of nodes) {
    missing += (n.missing || []).length;
    for (const a of n.apps) { apps++; plain += a.findings.filter((f) => !f.managed && !f.conflict).length; }
  }
  const parts = [apps ? `앱 ${apps}개` : 'compose 앱을 찾지 못했습니다 (docker·podman)'];
  if (plain) parts.push(`평문 비밀값 ${plain}개`);
  if (missing) parts.push(`비어 있는 값 ${missing}개`);
  if (apps && !plain && !missing && canManage()) parts.push('모두 보관함에 있음 ✓');
  $('summary').textContent = parts.join(' · ');
  $('apps').replaceChildren(...nodes.filter((n) => n.apps.length).map((n) => {
    const again = el('button', { class: 'small', text: '다시 찾기' });
    again.disabled = !n.connected;
    again.hidden = !canManage();
    again.addEventListener('click', async () => {
      try { await api('/api/compose/scan', { node_id: n.id }); show('찾기를 요청했습니다.', 'ok'); setTimeout(() => loadApps().catch(() => {}), 4000); } catch (e) { show(e.message); }
    });
    const head = el('div', { class: 'row app-section-head' }, [
      el('div', {}, [el('h2', { 'data-no-i18n': '', text: n.name }),
        el('div', { class: 'meta', text: n.at ? `찾음 ${fmtTime(n.at)}${n.connected ? '' : ' · 접속 끊김'}` : '아직 찾은 결과가 없습니다' })]),
      again]);
    return el('section', { class: 'stack' }, [head, ...(n.error ? [el('div', { class: 'meta', 'data-no-i18n': '', text: n.error })] : []),
      ...n.apps.map((a) => appCard(n, a))]);
  }));
  const withVault = nodes.filter((n) => n.secrets.length);
  $('vault').replaceChildren(...(withVault.length ? withVault.map((n) => {
    const add = el('button', { class: 'small', text: '값 추가' });
    add.disabled = !n.vault_pubkey;
    add.addEventListener('click', () => openSecretDialog(n.id));
    return el('div', { class: 'stack' }, [el('div', { class: 'row' }, [el('strong', { 'data-no-i18n': '', text: n.name }), add]),
      el('ul', { class: 'list' }, n.secrets.map((s) => secretRow(n, s)))]);
  }) : [el('div', { class: 'meta', text: '보관한 값이 없습니다. 앱의 평문 값을 옮기거나 "값 추가"로 넣으세요.' })]));
}

function randomValue() {
  return bufToB64u(crypto.getRandomValues(new Uint8Array(24)));
}

function initApps() {
  $('add-secret').addEventListener('click', () => openSecretDialog());
  $('app-add-address').append(icon('plus', 16));
  $('app-add-backup').append(icon('plus', 16));
  $('app-terminal').append(icon('terminal', 16));
  $('app-logs').append(icon('file-text', 16));
  $('app-restart').append(icon('rotate-cw', 16));
  $('logs-close').addEventListener('click', closeLogs);
  $('logs-dialog').addEventListener('close', () => { $('logs-output').textContent = ''; });
  $('logs-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('logs-output').textContent); show('복사했습니다.', 'ok'); } catch (_) { /* 직접 선택 */ }
  });
  $('open-help').addEventListener('click', () => $('help-dialog').showModal());
  $('help-close').addEventListener('click', () => $('help-dialog').close());
  $('secret-form').addEventListener('submit', saveSecret);
  $('secret-cancel').addEventListener('click', () => { $('secret-value').value = ''; $('secret-dialog').close(); });
  $('secret-name').addEventListener('input', () => { syncUsage(); secretWhere(); });
  $('secret-node').addEventListener('change', syncSuggestions);
  $('secret-generate').addEventListener('click', () => { $('secret-value').value = randomValue(); });
  for (const id of ['secret-usage', 'secret-usage-embed'])
    $(`${id}-copy`).addEventListener('click', async () => {
      try { await navigator.clipboard.writeText($(id).textContent); show('복사했습니다.', 'ok'); } catch (_) { /* 직접 선택 */ }
    });
  $('reveal-close').addEventListener('click', closeReveal);
  $('reveal-dialog').addEventListener('close', () => { clearTimeout(revealTimer); $('reveal-value').value = ''; });
  $('reveal-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('reveal-value').value); show('복사했습니다.', 'ok'); } catch (_) { $('reveal-value').select(); }
  });
  loadApps().catch((e) => show(e.message));
  const busy = () => ['secret-dialog', 'reveal-dialog', 'help-dialog'].some((id) => $(id).open);
  setInterval(() => { if (!document.hidden && !busy()) loadApps().catch(() => {}); }, 15000);
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'apps') initApps(); });
