'use strict';
// 터미널의 douve 명령을 브라우저에서 승인한다 (docs/douve-ssh.md).
//   /cli?code=…        douve login: 이 컴퓨터의 douve 명령을 내 계정에 연결 (패스키 재확인)
//   /ssh-approve?id=…  douve ssh: 서버·계정·키 지문을 보고 패스키로 서명 (서버가 그 서명을 직접 확인한다)
// 내가 방금 터미널에서 실행한 것이 아니면 승인하지 않는다.

(function () {
  const q = new URLSearchParams(location.search);
  const rows = (pairs) => {
    const dl = $('ap-info');
    dl.replaceChildren();
    for (const [k, v] of pairs) {
      const dt = document.createElement('dt');
      dt.textContent = window.t(k);
      const dd = document.createElement('dd');
      dd.dataset.noI18n = '';
      dd.textContent = v;
      dl.append(dt, dd);
    }
    dl.hidden = false;
  };
  const say = (id, text) => { $(id).textContent = window.t(text); $(id).hidden = false; };
  const done = (text) => {
    $('ap-go').hidden = true;
    $('ap-warn').hidden = true;
    say('ap-sub', text);
  };
  const ago = (s) => (s < 60 ? `${s}${window.t('초 전')}` : `${Math.floor(s / 60)}${window.t('분 전')}`);
  const fail = (e) => {
    if (e.status === 401) { location.href = `/login?rd=${encodeURIComponent(location.pathname + location.search)}`; return; }
    $('ap-info').hidden = true;
    $('ap-go').hidden = true;
    say('ap-sub', e.message);
  };

  async function login(code) {
    say('ap-title', '명령줄 도구 연결');
    let info;
    try { info = await api(`/api/cli/login/info?code=${encodeURIComponent(code)}`); } catch (e) { fail(e); return; }
    say('ap-sub', '터미널의 douve 명령을 내 계정에 연결합니다. 터미널에 보이는 코드와 같은지 확인하세요.');
    rows([['코드', code.toUpperCase()], ['컴퓨터', info.name || '-'], ['요청한 주소', info.ip], ['요청한 때', ago(info.age)]]);
    say('ap-warn', '내가 방금 실행한 douve login이 아니면 연결하지 마세요. 연결해도 서버 접속은 매번 패스키 승인이 필요합니다.');
    const btn = $('ap-go');
    btn.textContent = window.t('연결');
    btn.hidden = false;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await withReauth(() => api('/api/cli/login/approve', { code }));
        done('연결했습니다. 터미널로 돌아가세요.');
      } catch (e) { show(e.name ? friendlyWebAuthnError(e) : e.message); }
      btn.disabled = false;
    });
  }

  async function ssh(id) {
    say('ap-title', '서버 접속 승인');
    let r;
    try { r = await api(`/api/ssh/request?id=${encodeURIComponent(id)}`); } catch (e) { fail(e); return; }
    if (r.approved) { done('이미 승인했습니다. 터미널로 돌아가세요.'); return; }
    say('ap-sub', '터미널에서 요청한 서버 접속입니다. 터미널에 보이는 키 지문과 같은지 확인하세요.');
    rows([['서버', r.node], ['계정', r.user], ['키 지문', r.fingerprint], ['요청한 주소', r.ip], ['요청한 때', ago(r.age)]]);
    say('ap-warn', '내가 방금 실행한 douve ssh가 아니면 승인하지 마세요. 승인하면 이 키로 이 서버의 이 계정에 한 번 접속할 수 있습니다.');
    const btn = $('ap-go');
    btn.textContent = window.t('패스키로 승인');
    btn.hidden = false;
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await passkeySign('/api/ssh/options', { id }, '/api/ssh/approve');
        done('승인했습니다. 터미널로 돌아가세요.');
      } catch (e) { show(signErrorText(e)); }
      btn.disabled = false;
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (q.get('code')) login(q.get('code'));
    else if (q.get('id')) ssh(q.get('id'));
    else say('ap-sub', '승인할 요청이 없습니다.');
  });
})();
