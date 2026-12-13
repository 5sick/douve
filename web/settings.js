'use strict';
// 설정 화면 (/settings): 일반 설정, 알림 채널, 내부 길, 사용자·역할.

async function loadSettings() {
  const s = await api('/api/settings');
  $('about').textContent = `${s.public_url} · 버전 ${s.version}`;
  $('tg-token-hint').textContent = s.telegram.token_hint ? `(저장됨 ${s.telegram.token_hint})` : '(없음)';
  $('tg-chat').value = s.telegram.chat_id;
  $('gg-redirect').value = s.google.redirect_uri;
  $('gg-id').value = s.google.client_id;
  $('gg-secret-hint').textContent = s.google.secret_hint ? `(저장됨 ${s.google.secret_hint})` : '(없음)';
  $('tg-token').value = '';
  $('gg-secret').value = '';
  $('expose-on').checked = s.agent_expose;
  $('notify-lang').value = s.language || 'ko';
  settingsFeatures = s.features;
  for (const box of document.querySelectorAll('#features input[data-f], #features-extra input[data-f]')) {
    const [a, b] = box.dataset.f.split('.');
    box.checked = b ? s.features[a][b] : s.features[a];
  }
}

let settingsFeatures = null;

async function saveSettings(body, okMsg) {
  try {
    await withReauth(() => api('/api/settings/save', body));
    await loadSettings();
    show(okMsg, 'ok');
  } catch (e) { show(e.message); }
}

// ---------- 알림 채널 ----------
const CH_HELP = {
  ntfy: '휴대폰에 ntfy 앱을 설치하고 이 토픽을 구독하세요. 공개 서버(ntfy.sh)에서는 토픽 이름이 곧 비밀번호이니 추측하기 어렵게 두세요.',
  discord: 'Discord 채널 설정 → 연동 → 웹후크 → 새 웹후크 → 웹후크 URL 복사.',
  slack: 'Slack 앱 디렉터리 → Incoming Webhooks → 채널 선택 → Webhook URL 복사.',
  webhook: 'Douve가 {"source":"douve","type":"alert","text":…,"time":…}를 POST합니다. 서명 비밀값을 넣으면 X-Douve-Signature: sha256=HMAC(비밀값, "시각.본문")와 X-Douve-Timestamp 헤더를 붙입니다. 감사 기록을 함께 받으면 {"type":"audit","prev_hash":…,"records":[…]} 묶음이 순서대로 옵니다 (각 기록의 hash로 이어 계산해 확인).',
};
const CH_KIND = { ntfy: 'ntfy', discord: 'Discord', slack: 'Slack', webhook: '웹훅' };

function randomTopic() {
  const a = new Uint8Array(12);
  crypto.getRandomValues(a);
  return `douve-${[...a].map((x) => 'abcdefghijkmnpqrstuvwxyz23456789'[x % 32]).join('')}`;
}

function syncChannelForm() {
  const k = $('ch-kind').value;
  $('ch-ntfy-box').hidden = k !== 'ntfy';
  $('ch-url-box').hidden = k === 'ntfy';
  $('ch-secret-box').hidden = k !== 'webhook';
  $('ch-audit-box').hidden = k !== 'webhook';
  $('ch-help').textContent = CH_HELP[k];
  if (k === 'ntfy' && !$('ch-topic').value) $('ch-topic').value = randomTopic();
}

function channelRow(c) {
  const on = el('input', { type: 'checkbox' });
  on.checked = c.enabled;
  on.addEventListener('change', async () => {
    try { await withReauth(() => api('/api/channels/toggle', { id: c.id, enabled: on.checked })); } catch (e) { on.checked = !on.checked; show(e.message); }
  });
  const test = el('button', { class: 'small', type: 'button', text: '테스트 발송' });
  test.addEventListener('click', async () => {
    try { await api('/api/channels/test', { id: c.id }); show('테스트 알림을 보냈습니다.', 'ok'); } catch (e) { show(e.message); }
  });
  const del = el('button', { class: 'small danger', type: 'button', text: '삭제' });
  del.addEventListener('click', async () => {
    if (!confirm(`'${c.name}' 알림 채널을 삭제할까요?`)) return;
    try { await withReauth(() => api('/api/channels/delete', { id: c.id })); await loadChannels(); show('삭제했습니다.', 'ok'); } catch (e) { show(e.message); }
  });
  return el('li', {}, [el('div', { class: 'li-row' }, [
    el('div', {}, [el('strong', { text: c.name }), ' ', el('span', { class: 'tag', text: CH_KIND[c.kind] || c.kind }),
      ...(c.audit ? [' ', el('span', { class: 'tag', text: '감사 기록' })] : []),
      el('div', { class: 'meta', text: c.target })]),
    el('div', { class: 'row' }, [el('label', { class: 'check' }, [on, '켬']), test, del]),
  ])]);
}

async function loadChannels() {
  const { channels } = await api('/api/channels');
  $('channels').replaceChildren(...(channels.length ? channels.map(channelRow)
    : [el('li', { class: 'none', text: '추가한 채널이 없습니다.' })]));
}

function initChannels() {
  $('ch-kind').addEventListener('change', syncChannelForm);
  $('ch-add').addEventListener('toggle', syncChannelForm);
  $('ch-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const kind = $('ch-kind').value;
    const config = kind === 'ntfy'
      ? { server: $('ch-server').value.trim(), topic: $('ch-topic').value.trim(), token: $('ch-token').value.trim() }
      : { url: $('ch-url').value.trim(), secret: $('ch-secret').value.trim(), audit: kind === 'webhook' && $('ch-audit').checked };
    try {
      await withReauth(() => api('/api/channels/create', { kind, name: $('ch-name').value.trim(), config }));
      for (const id of ['ch-name', 'ch-server', 'ch-topic', 'ch-token', 'ch-url', 'ch-secret']) $(id).value = '';
      $('ch-audit').checked = false;
      $('ch-add').open = false;
      await loadChannels();
      show('알림 채널을 추가했습니다. "테스트 발송"으로 확인하세요.', 'ok');
    } catch (e) { show(e.message); }
  });
  loadChannels().catch(() => {});
}

async function loadDevnet() {
  const d = await api('/api/devnet');
  $('devnet-on').checked = d.enabled;
  $('devnet-port').value = d.port;
  $('devnet-endpoint').value = d.endpoint;
  $('devnet-endpoint').placeholder = d.endpoint_default;
  $('devnet-help').textContent = `클라우드 방화벽(보안 목록)에서 입구 서버의 UDP ${d.port}번을 열어야 합니다. 포트나 주소를 바꾸면 이미 등록한 기기는 다시 등록해야 합니다.`;
  let state;
  if (!d.gateway) state = '입구(edge) 서버가 없습니다. 서버 화면에서 입구를 정하세요.';
  else if (!d.enabled) state = `꺼짐 · 맡을 입구: ${d.gateway}`;
  else if (d.ready && d.running) state = `동작 중 · 입구 ${d.gateway} · 내부 주소 ${d.address} · 등록 기기 ${d.devices}대`;
  else state = `준비 중 · 입구 ${d.gateway}${d.gateway_connected ? '' : ' (접속 안 됨)'}`;
  $('devnet-state').textContent = state;
}

function initDevnet() {
  $('devnet-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await withReauth(() => api('/api/devnet/update', { enabled: $('devnet-on').checked, port: Number($('devnet-port').value), endpoint: $('devnet-endpoint').value.trim() }));
      show('저장했습니다.', 'ok');
      setTimeout(() => loadDevnet().catch(() => {}), 1500);
      await loadDevnet();
    } catch (e) { show(e.message); }
  });
  loadDevnet().catch(() => {});
}

async function initSettings() {
  initChannels();
  initDevnet();
  await loadSettings().catch((e) => {
    if (e.status === 401) location.href = `/login?rd=${encodeURIComponent(location.pathname)}`;
    else show(e.message);
  });
  for (const box of document.querySelectorAll('#features input[data-f], #features-extra input[data-f]')) {
    box.addEventListener('change', () => {
      const f = structuredClone(settingsFeatures);
      const [a, b] = box.dataset.f.split('.');
      if (b) f[a][b] = box.checked; else f[a] = box.checked;
      saveSettings({ features: f }, '기능 설정을 저장했습니다. 모든 서버에 적용됩니다.');
    });
  }
  $('expose-on').addEventListener('change', () => saveSettings({ agent_expose: $('expose-on').checked },
    $('expose-on').checked ? '서버에서 바로 공개를 허용했습니다.' : '서버에서 바로 공개를 껐습니다.'));
  $('notify-lang').addEventListener('change', () => saveSettings({ language: $('notify-lang').value }, '알림 언어를 바꿨습니다.'));
  $('tg-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    saveSettings({ telegram: { bot_token: $('tg-token').value, chat_id: $('tg-chat').value } }, '텔레그램 설정을 저장했습니다. "테스트 발송"으로 확인하세요.');
  });
  $('tg-clear').addEventListener('click', () => {
    if (confirm('텔레그램 알림을 끌까요?')) saveSettings({ telegram: { clear: true } }, '텔레그램 알림을 껐습니다.');
  });
  $('tg-test').addEventListener('click', async () => {
    try {
      await api('/api/settings/telegram-test', {});
      show('테스트 알림을 보냈습니다. 텔레그램을 확인하세요.', 'ok');
    } catch (e) { show(e.message); }
  });
  $('gg-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    saveSettings({ google: { client_id: $('gg-id').value, client_secret: $('gg-secret').value } }, 'Google 로그인 설정을 저장했습니다.');
  });
  $('gg-clear').addEventListener('click', () => {
    if (confirm('Google 로그인을 끌까요? (패스키 로그인은 그대로)')) saveSettings({ google: { clear: true } }, 'Google 로그인을 껐습니다.');
  });
}

document.addEventListener('DOMContentLoaded', () => { if (document.body.dataset.page === 'settings') initSettings(); });
