// 웹 터미널 브라우저 시험 (terminal_flow.sh가 Hub·Agent를 띄운 뒤 실행)
// 가상 인증기(CDP WebAuthn)로 패스키를 등록하고, 터미널을 열 때마다 패스키 서명 → Agent가 직접 확인.
import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright';

const { BASE, SESSION, NODE, ME, DB, TMPD } = process.env; // SHOT=<png>: 나란히 화면 저장
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };
const sql = (q) => execFileSync('sqlite3', [DB, q]).toString().trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ locale: 'ko-KR', viewport: { width: 1100, height: 700 } });
  await ctx.addCookies([{ name: 'douve_session', value: SESSION, domain: 'localhost', path: '/' }]);
  const page = await ctx.newPage();
  page.on('dialog', (d) => (d.type() === 'prompt' ? d.accept(`키${sql('SELECT count(*) FROM passkeys') + 1}`) : d.accept()));
  const errs = [];
  page.on('pageerror', (e) => errs.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
               isUserVerified: true, automaticPresenceSimulation: true },
  });
  const trust = async () => (await ctx.request.get(`${BASE}/api/terminal/trust`)).json();

  // 패스키가 없으면 터미널을 열 수 없다 (서버가 믿는 패스키 없음)
  await page.goto(`${BASE}/account`);
  const noKey = await page.evaluate(async (node) => {
    const r = await fetch('/api/terminal/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node_id: Number(node), user: 'x' }) });
    return r.status;
  }, NODE);
  noKey === 403 || noKey === 409 ? ok(`패스키 없으면 터미널 거부 (${noKey})`) : bad(`패스키 없음 ${noKey}`);
  errs.length = 0; // 위 거부(403)는 일부러 낸 것

  // 첫 패스키 등록 (관리자 키가 아직 없으니 신뢰 목록은 승인 없이 바로 반영)
  await page.goto(`${BASE}/account`);
  await page.click('#add-passkey');
  await page.waitForFunction(() => document.querySelectorAll('#passkeys li .row').length === 1, null, { timeout: 10000 })
    .then(() => ok('패스키 등록'), async () => bad(`패스키 등록 (${await page.textContent('#msg')})`));
  let st = await trust();
  !st.pending && st.keys.length === 1 && st.keys[0].admin ? ok(`첫 관리자 키는 바로 신뢰 목록에 (v${st.version})`) : bad(`첫 키 ${JSON.stringify(st)}`);
  const firstKeyId = st.keys[0]?.id;

  // 계정 화면 "화면": 테마·강조 색 (그리기 전에 적용, 이 브라우저에 저장)
  await page.selectOption('#view-theme', 'dark');
  await page.locator('#view-accent [data-accent=green]').click();
  await page.reload();
  const ui = await page.evaluate(() => ({ theme: document.documentElement.dataset.theme, accent: getComputedStyle(document.documentElement).getPropertyValue('--accent').trim(),
    bg: getComputedStyle(document.body).backgroundColor, sel: document.getElementById('view-theme').value }));
  ui.theme === 'dark' && ui.accent === '#34d399' && ui.bg === 'rgb(13, 16, 22)' /* 어두운 테마의 기본 배경(안개) */ && ui.sel === 'dark'
    ? ok('화면 테마·강조 색 바꾸기 (저장됨)') : bad(`화면 테마 ${JSON.stringify(ui)}`);
  await page.click('#view-reset');
  (await page.evaluate(() => document.documentElement.dataset.theme)) === undefined ? ok('화면 설정 기본값으로') : bad('기본값');

  await page.goto(`${BASE}/terminal?node=${NODE}`);
  await page.waitForFunction(() => document.getElementById('term-status').textContent.includes('연결됨'), null, { timeout: 10000 })
    .then(() => ok('패스키 서명으로 터미널 연결 (Agent가 서명 확인)'), async () => bad(`연결 (${await page.textContent('#msg')} | ${errs.join(' | ')})`));
  await page.locator('.xterm').click();
  await page.keyboard.type('echo douve-$((40+2)); whoami\n');
  const rows = () => page.locator('.xterm-rows').innerText();
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('douve-42'), null, { timeout: 5000 })
    .then(() => ok('명령 실행·출력'), async () => bad(`출력 (${await rows()})`));
  (await rows()).includes(ME) ? ok(`계정 ${ME}`) : bad('whoami');
  await page.keyboard.type('stty size\n');
  await page.waitForTimeout(500);
  /\d+ \d+/.test(await rows()) ? ok('터미널 크기 전달') : bad('stty size');
  await page.keyboard.type('read -s s; echo got-${#s}\n');
  await page.waitForTimeout(200);
  await page.keyboard.type('secret-input-xyz\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('got-16'), null, { timeout: 5000 })
    .then(() => ok('숨김 입력(read -s)'), () => bad('read -s'));

  // 끊겨도 이어서: 연결만 끊긴다 (절전·와이파이) → 같은 셸에 저절로 다시 붙고, 끊긴 동안의 출력도 받는다
  await page.keyboard.type('export DOUVE_MARK=same-shell; (sleep 1; echo late-$((1+1))) &\n');
  await sleep(200);
  await page.evaluate('ws.close()');
  await page.waitForFunction(() => document.getElementById('term-status').textContent.includes('다시 연결됨'), null, { timeout: 15000 })
    .then(() => ok('연결이 끊기면 저절로 다시 붙음 (패스키 없이)'), async () => bad(`다시 붙기 (${await page.textContent('#term-status')})`));
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('late-2'), null, { timeout: 5000 })
    .then(() => ok('끊긴 동안의 출력도 받음'), async () => bad(`끊긴 동안 출력 (${await rows()})`));
  await page.locator('.xterm').click();
  await page.keyboard.type('echo mark=$DOUVE_MARK\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('mark=same-shell'), null, { timeout: 5000 })
    .then(() => ok('같은 셸 그대로'), async () => bad(`같은 셸 (${await rows()})`));
  // 새로 고침해도 다시 붙는다 (최근 화면도 다시 그림)
  const resumedBefore = Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_resumed'"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById('term-status').textContent.includes('다시 연결됨'), null, { timeout: 15000 })
    .then(() => ok('새로 고침 → 다시 붙음'), async () => bad(`새로 고침 (${await page.textContent('#term-status')} | ${await page.textContent('#msg')})`));
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('mark=same-shell'), null, { timeout: 5000 })
    .then(() => ok('새로 고침 뒤 최근 화면 다시 그림'), async () => bad(`화면 (${await rows()})`));
  Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_resumed'")) === resumedBefore + 1 ? ok('다시 붙기 감사 로그') : bad('다시 붙기 감사');
  // 터미널 보기: 색 테마·글자 크기 (이 브라우저에 저장, 새로 고침해도 그대로)
  await page.click('#term-view');
  await page.selectOption('#tv-theme', 'dracula');
  await page.locator('#tv-size').fill('18');
  await page.click('#tv-close');
  const look = () => page.evaluate(() => ({ bg: term.options.theme.background, size: term.options.fontSize }));
  let lk = await look();
  lk.bg === '#282a36' && lk.size === 18 ? ok('터미널 색 테마·글자 크기 바꾸기') : bad(`보기 ${JSON.stringify(lk)}`);
  await page.reload();
  await page.waitForFunction(() => document.getElementById('term-status').textContent.includes('다시 연결됨'), null, { timeout: 15000 }).catch(() => {});
  lk = await look();
  lk.bg === '#282a36' && lk.size === 18 ? ok('보기 설정 저장됨') : bad(`저장 ${JSON.stringify(lk)}`);
  await page.click('#term-view');
  await page.click('#tv-reset');
  await page.click('#tv-close');
  // 한글 입력 중 조합 창은 터미널 색 (검은 상자가 아님)
  const comp = await page.evaluate(() => {
    const e = document.querySelector('.xterm .composition-view');
    e.classList.add('active');
    e.textContent = '한';
    const cs = getComputedStyle(e);
    const rgb = (h) => `rgb(${parseInt(h.slice(1, 3), 16)}, ${parseInt(h.slice(3, 5), 16)}, ${parseInt(h.slice(5, 7), 16)})`;
    const out = { bg: cs.backgroundColor, fg: cs.color, want: [rgb(term.options.theme.background), rgb(term.options.theme.foreground)] };
    e.classList.remove('active');
    e.textContent = '';
    return out;
  });
  comp.bg === comp.want[0] && comp.fg === comp.want[1] && comp.bg !== 'rgb(0, 0, 0)' ? ok('한글 입력 조합 창도 터미널 색') : bad(`조합 창 ${JSON.stringify(comp)}`);
  // 화면 테마를 검정으로 → 터미널(자동)도 검정
  await page.evaluate(() => window.douveView.save({ theme: 'black' }));
  lk = await look();
  lk.bg === '#000000' && lk.size === 14 && (await page.evaluate(() => document.documentElement.dataset.theme)) === 'black'
    && (await page.evaluate(() => term.options.cursorStyle)) === 'bar'
    ? ok('화면 테마를 따라가는 터미널 (자동)') : bad(`자동 ${JSON.stringify(lk)}`);
  await page.evaluate(() => window.douveView.save({ theme: 'auto' }));

  // 출력에서 찾기 (Ctrl+Shift+F, 다음·이전)
  await page.locator('.xterm').click();
  await page.keyboard.type('echo find-AAA; echo find-BBB; echo find-AAA\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.split('find-AAA').length >= 4, null, { timeout: 5000 }).catch(() => {});
  await page.keyboard.press('Control+Shift+F');
  await page.locator('#term-search:not([hidden])').waitFor({ timeout: 3000 }).then(() => ok('Ctrl+Shift+F → 찾기'), () => bad('찾기 열기'));
  await page.fill('#search-q', 'FIND-bbb');
  const sel1 = await page.evaluate(() => term.getSelection());
  sel1 === 'find-BBB' ? ok('찾기: 대소문자 없이 찾아 고름') : bad(`찾기 (${sel1}) ${await page.textContent('#search-count')}`);
  await page.fill('#search-q', 'find-AAA');
  const c1 = await page.textContent('#search-count');
  await page.press('#search-q', 'Enter');
  const c2 = await page.textContent('#search-count');
  /^\d+\/\d+$/.test(c1) && c1 !== c2 && c1.split('/')[1] === c2.split('/')[1] ? ok(`찾기: 다음 (${c1} → ${c2})`) : bad(`다음 ${c1} ${c2}`);
  await page.press('#search-q', 'Escape');
  (await page.locator('#term-search').isHidden()) ? ok('Esc → 찾기 닫기') : bad('찾기 닫기');

  // 여러 줄 붙여넣기: 먼저 묻는다 → 그대로 / 한 줄로 / 취소
  const paste = (text) => page.evaluate((t) => {
    const dt = new DataTransfer();
    dt.setData('text/plain', t);
    term.textarea.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
  }, text);
  await page.locator('.xterm').click();
  await paste('echo paste-1\necho paste-2\n');
  await page.locator('#paste-dialog[open]').waitFor({ timeout: 3000 })
    .then(() => ok('여러 줄 붙여넣기 → 먼저 묻기'), () => bad('붙여넣기 확인 창'));
  (await page.textContent('#paste-count')) === '2' && (await page.textContent('#paste-preview')).includes('echo paste-2')
    ? ok('붙여넣을 줄 보여 줌') : bad('붙여넣기 미리보기');
  await page.click('#paste-cancel');
  await sleep(300);
  !(await rows()).includes('paste-1') ? ok('취소하면 아무것도 보내지 않음') : bad('취소했는데 보냄');
  await paste('echo paste-1\necho paste-2\n');
  await page.click('#paste-go');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('paste-2'), null, { timeout: 5000 })
    .then(() => ok('그대로 붙여넣기'), async () => bad(`그대로 (${await rows()})`));
  await paste('echo one\nline');
  await page.click('#paste-one');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('one line'), null, { timeout: 5000 })
    .then(() => ok('한 줄로 붙여넣기'), async () => bad(`한 줄로 (${await rows()})`));
  await paste('echo single-line-paste');
  (await page.locator('#paste-dialog[open]').count()) === 0 ? ok('한 줄은 묻지 않음') : bad('한 줄인데 물음');
  await page.keyboard.press('Enter');

  // 클립보드: 서버 프로그램의 복사(OSC 52)는 쓰기만, 읽기 요청은 무시. 복사 단축키.
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(BASE).origin });
  const clip = () => page.evaluate(() => navigator.clipboard.readText());
  const waitClip = (want) => page.waitForFunction((w) => navigator.clipboard.readText().then((t) => t === w), want, { timeout: 5000 });
  await page.keyboard.type("printf '\\033]52;c;%s\\a' \"$(printf 'osc-한글 52' | base64)\"\n");
  await waitClip('osc-한글 52').then(() => ok('OSC 52: 서버에서 복사 → 내 클립보드 (한글 포함)'), async () => bad(`OSC 52 (${await clip()})`));
  await page.keyboard.type("printf '\\033]52;c;?\\a'; echo osc-read-done\n");
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('osc-read-done'), null, { timeout: 5000 });
  await page.waitForTimeout(300);
  (await clip()) === 'osc-한글 52' && !/\]52;c;[A-Za-z0-9+/=]{4,}/.test(await rows())
    ? ok('OSC 52 읽기 요청은 무시 (서버가 내 클립보드를 읽지 못함)') : bad(`OSC 52 읽기 (${await clip()})`);
  await page.click('#term-view');
  await page.uncheck('#tv-osc52');
  await page.click('#tv-close');
  await page.keyboard.type("printf '\\033]52;c;%s\\a' \"$(printf 'osc-off' | base64)\"; echo osc-off-done\n");
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('osc-off-done'), null, { timeout: 5000 });
  await page.waitForTimeout(300);
  (await clip()) === 'osc-한글 52' ? ok('보기 설정에서 끄면 받지 않음') : bad(`OSC 52 끔 (${await clip()})`);
  await page.click('#term-view');
  await page.check('#tv-osc52');
  await page.click('#tv-close');
  await page.locator('.xterm').click();
  await page.keyboard.type('clear; echo copy-me-77\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('copy-me-77\n'), null, { timeout: 5000 }).catch(() => {});
  await page.evaluate(() => term.selectAll());
  await page.keyboard.press('Control+Shift+C');
  await page.waitForFunction(() => navigator.clipboard.readText().then((t) => t.includes('copy-me-77')), null, { timeout: 5000 })
    .then(() => ok('Ctrl+Shift+C → 선택한 내용 복사'), async () => bad(`Ctrl+Shift+C (${await clip()})`));
  await page.evaluate(() => navigator.clipboard.writeText('x'));
  await page.keyboard.press('Control+C'); // 선택이 있으면 복사하고 선택을 푼다 (셸에는 보내지 않음)
  await page.waitForFunction(() => navigator.clipboard.readText().then((t) => t.includes('copy-me-77')), null, { timeout: 5000 })
    .then(async () => ((await page.evaluate(() => term.hasSelection())) ? bad('Ctrl+C 뒤 선택이 남음') : ok('선택한 채 Ctrl+C → 복사 (선택 풀림)')),
      async () => bad(`Ctrl+C 복사 (${await clip()})`));
  await page.keyboard.type('sleep 30\n');
  await page.waitForTimeout(300);
  await page.keyboard.press('Control+C'); // 선택이 없으면 평소처럼 인터럽트
  await page.keyboard.type('echo int-$((5+5))\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('int-10'), null, { timeout: 5000 })
    .then(() => ok('선택 없는 Ctrl+C는 인터럽트'), async () => bad(`인터럽트 (${await rows()})`));
  await page.click('#term-view');
  await page.check('#tv-copysel');
  await page.click('#tv-close');
  await page.evaluate(() => navigator.clipboard.writeText('x'));
  await page.evaluate(() => term.selectAll());
  await page.waitForFunction(() => navigator.clipboard.readText().then((t) => t.includes('int-10')), null, { timeout: 5000 })
    .then(() => ok('선택하면 바로 복사 (설정)'), async () => bad(`선택 복사 (${await clip()})`));
  await page.evaluate(() => term.clearSelection());
  await page.click('#term-view');
  await page.uncheck('#tv-copysel');
  await page.click('#tv-close');
  await page.locator('.xterm').click();

  // 특수 키 줄: Ctrl(다음 글자 한 번)+C로 멈추기, ↑로 이전 명령
  await page.click('#term-view');
  await page.check('#tv-keys');
  await page.click('#tv-close');
  (await page.locator('#term-keys').isVisible()) ? ok('특수 키 줄 보이기') : bad('키 줄');
  await page.locator('.xterm').click();
  await page.keyboard.type('sleep 30; echo not-interrupted\n');
  await sleep(300);
  await page.click('#key-ctrl');
  (await page.getAttribute('#key-ctrl', 'aria-pressed')) === 'true' ? ok('Ctrl 켜짐 (다음 글자 한 번)') : bad('Ctrl 표시');
  await page.keyboard.type('c');
  await sleep(300);
  (await page.getAttribute('#key-ctrl', 'aria-pressed')) === 'false' ? ok('Ctrl은 한 번 쓰면 꺼짐') : bad('Ctrl 꺼짐');
  await page.keyboard.type('echo after-ctrl-c\n');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('after-ctrl-c'), null, { timeout: 5000 })
    .then(() => ok('Ctrl + c → 실행 중인 명령 멈춤'), async () => bad(`Ctrl+C (${await rows()})`));
  await page.click('#term-keys [data-key=up]');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.split('after-ctrl-c').length >= 5, null, { timeout: 5000 })
    .then(() => ok('↑ 키로 이전 명령'), async () => bad(`↑ (${await rows()})`));
  await page.click('#term-view');
  await page.click('#tv-reset');
  await page.click('#tv-close');

  // 끌어다 놓아 올리기(T5): 지금 셸 폴더가 기본, 파일마다 패스키 → 서버가 내용 확인
  const dropDir = `${TMPD}/drop dir`;
  (await import('node:fs')).mkdirSync(dropDir, { recursive: true });
  await page.locator('.xterm').click();
  await page.keyboard.type(`cd "${dropDir}" && echo in-drop-dir\n`);
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('in-drop-dir'), null, { timeout: 5000 }).catch(() => {});
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(['첫째 파일\n'], 'drop-a.txt', { type: 'text/plain' }));
    dt.items.add(new File(['second\n'.repeat(1000)], 'drop-b.log', { type: 'text/plain' }));
    const box = document.getElementById('term');
    for (const t of ['dragenter', 'dragover', 'drop']) box.dispatchEvent(new DragEvent(t, { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  await page.locator('#drop-dialog[open]').waitFor({ timeout: 5000 })
    .then(() => ok('끌어다 놓기 → 올리기 창'), () => bad('올리기 창'));
  (await page.inputValue('#drop-dir')) === dropDir ? ok('올릴 폴더 기본값 = 지금 셸 폴더') : bad(`폴더 ${await page.inputValue('#drop-dir')}`);
  (await page.locator('#drop-list li').count()) === 2 ? ok('올릴 파일 목록') : bad('파일 목록');
  await page.click('#drop-go');
  await page.waitForFunction(() => [...document.querySelectorAll('#drop-list .drop-st')].every((e) => e.textContent === '올렸습니다'), null, { timeout: 20000 })
    .then(() => ok('파일마다 패스키로 올림'), async () => bad(`올리기 (${await page.locator('#drop-list').innerText()})`));
  const fsm = await import('node:fs');
  fsm.readFileSync(`${dropDir}/drop-a.txt`, 'utf8') === '첫째 파일\n' && fsm.statSync(`${dropDir}/drop-b.log`).size === 7000
    ? ok('서버에 그대로 저장') : bad('저장된 내용');
  await page.click('#drop-cancel');
  // 파일 창도 지금 폴더가 기본
  await page.click('#term-files');
  await page.locator('#files-dialog[open]').waitFor({ timeout: 5000 });
  (await page.inputValue('#down-path')) === `${dropDir}/` ? ok('파일 창: 지금 폴더 기준') : bad(`파일 창 ${await page.inputValue('#down-path')}`);
  await page.fill('#down-path', '');
  await page.fill('#up-path', '');
  await page.click('#files-close');

  // 최근 터미널: 서버 화면에 바로 열기 (마지막 계정 기억)
  const recent = await page.evaluate(() => JSON.parse(localStorage.getItem('douve.term.recent') || '[]'));
  recent[0] && String(recent[0].node) === NODE && recent[0].user === ME ? ok('최근 터미널 기억') : bad(`최근 ${JSON.stringify(recent)}`);
  const dash = await ctx.newPage();
  await dash.goto(`${BASE}/dashboard`);
  const chip = dash.locator('#recent-terms a.chip').first();
  (await chip.getAttribute('href')) === `/terminal?node=${NODE}&user=${encodeURIComponent(ME)}` ? ok('서버 화면에 최근 터미널') : bad(`최근 칩 ${await dash.locator('#recent-terms').innerHTML()}`);
  await dash.close();

  // 터미널 여러 개(T2): "탭으로" → 이 세션을 첫 탭이 이어받음 (패스키 없이, 같은 셸)
  const resumedBeforeTabs = Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_resumed'"));
  const openedBeforeTabs = Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_opened'"));
  await page.click('#term-tabs');
  await page.waitForURL(/\/terminals$/, { timeout: 10000 });
  const frameN = (i) => page.frameLocator('#panes iframe').nth(i);
  const fStatus = (i) => frameN(i).locator('#term-status');
  await fStatus(0).filter({ hasText: '다시 연결됨' }).waitFor({ timeout: 15000 })
    .then(() => ok('탭으로 → 첫 탭이 세션을 이어받음'), async () => bad(`탭 이어받기 (${await fStatus(0).textContent().catch(() => '')})`));
  Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_opened'")) === openedBeforeTabs
    && Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_resumed'")) === resumedBeforeTabs + 1
    ? ok('새 세션이 아니라 이어받기') : bad('탭으로 감사');
  await frameN(0).locator('.xterm').click();
  await page.keyboard.type('echo tab1=$DOUVE_MARK\n');
  await frameN(0).locator('.xterm-rows', { hasText: 'tab1=same-shell' }).waitFor({ timeout: 5000 })
    .then(() => ok('첫 탭은 같은 셸'), () => bad('첫 탭 셸'));
  (await page.locator('#tabs .term-tab').first().getAttribute('class')).includes('state-live') ? ok('탭에 연결 상태 표시') : bad('탭 상태');
  // 둘째 탭: + → 서버·계정 → 패스키
  await page.click('#tab-add');
  await page.locator('#add-dialog[open]').waitFor({ timeout: 5000 });
  await page.click('#add-go');
  await fStatus(1).filter({ hasText: '연결됨 (화면' }).waitFor({ timeout: 15000 })
    .then(() => ok('둘째 탭: 새 세션 (패스키)'), async () => bad(`둘째 탭 (${await fStatus(1).textContent().catch(() => '')})`));
  (await page.locator('#panes iframe').nth(0).isHidden()) && (await page.locator('#panes iframe').nth(1).isVisible()) ? ok('한 번에 한 탭') : bad('탭 보이기');
  await page.click('#layout');
  (await page.locator('#panes iframe').nth(0).isVisible()) && (await page.locator('#panes iframe').nth(1).isVisible()) ? ok('나란히') : bad('나란히');
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT });
  // 새로 고침: 탭들이 저마다 다시 붙는다
  await page.reload();
  await fStatus(0).filter({ hasText: '다시 연결됨' }).waitFor({ timeout: 15000 }).then(() => {}, () => {});
  await fStatus(1).filter({ hasText: '다시 연결됨' }).waitFor({ timeout: 15000 })
    .then(() => ok('탭 화면 새로 고침 → 탭마다 다시 붙음'), async () => bad(`새로 고침 (${await fStatus(0).textContent().catch(() => '')} | ${await fStatus(1).textContent().catch(() => '')})`));
  // 둘째 탭 닫기 → 그 셸도 끝남
  const closedBefore = Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_closed'"));
  await page.locator('#tabs .term-tab').nth(1).locator('.tab-close').click();
  await sleep(1500);
  (await page.locator('#tabs .term-tab').count()) === 1 && Number(sql("SELECT count(*) FROM audit_log WHERE event='terminal_closed'")) === closedBefore + 1
    ? ok('탭 닫기 → 그 서버 셸도 끝냄') : bad(`탭 닫기 (${await page.locator('#tabs').innerText()})`);

  await frameN(0).locator('.xterm').click();
  await page.keyboard.type('exit\n');
  await frameN(0).locator('.xterm-rows', { hasText: '연결 종료' }).waitFor({ timeout: 5000 })
    .then(() => ok('exit → 연결 종료 표시'), async () => bad(`종료 (${await frameN(0).locator('.xterm-rows').innerText()})`));

  // 녹화 재생
  const list = await (await ctx.request.get(`${BASE}/api/terminal/recordings`)).json();
  const name = list.recordings[list.recordings.length - 1]?.name; // 가장 오래된 것 = 처음 연 세션 (douve-42)
  name ? ok('녹화 목록') : bad('녹화 목록');
  const replay = await ctx.newPage();
  await replay.goto(`${BASE}/terminal?replay=${encodeURIComponent(name)}`);
  await replay.waitForFunction(() => document.querySelector('.xterm-rows')?.innerText.includes('douve-42'), null, { timeout: 15000 })
    .then(() => ok('녹화 재생'), () => bad('녹화 재생'));
  // 재생기: 멈춤·처음부터, 끝으로 이동, 녹화 전체에서 찾기, 속도
  const total = await replay.evaluate(() => window.douvePlayer.total);
  await replay.evaluate(() => window.douvePlayer.seek(window.douvePlayer.total));
  (await replay.textContent('#rp-play')).includes('처음부터') ? ok(`재생기: 끝으로 이동 (${total.toFixed(1)}초)`) : bad(`끝 (${await replay.textContent('#rp-play')})`);
  await replay.click('#rp-play');
  (await replay.textContent('#rp-play')).includes('멈춤') ? ok('재생기: 처음부터 다시') : bad('처음부터');
  await replay.click('#rp-play');
  await replay.fill('#rp-q', 'GOT-16');
  await replay.click('#rp-find');
  const found = await replay.textContent('#rp-found');
  const pos = await replay.evaluate(() => window.douvePlayer.clock);
  const picked = await replay.waitForFunction(() => term.getSelection().toLowerCase() === 'got-16', null, { timeout: 3000 }).then(() => true, () => false);
  /^1\/\d+$/.test(found) && pos > 0 && picked
    ? ok(`재생기: 녹화에서 찾아 그 시각으로 (${found}, ${pos.toFixed(1)}초)`) : bad(`녹화 찾기 ${found} ${pos}`);
  await replay.selectOption('#rp-speed', '4');
  (await replay.evaluate(() => window.douvePlayer.speed)) === 4 ? ok('재생기: 속도') : bad('속도');
  await replay.close();

  // 터미널 기록 화면: 누가·어디서·얼마나, 관련 기록(열기·닫기)
  const recPage = await ctx.newPage();
  await recPage.goto(`${BASE}/recordings`);
  const firstRec = recPage.locator('#recs li[data-rec]').last();
  await firstRec.waitFor({ timeout: 10000 }).catch(() => {});
  const recText = await firstRec.innerText().catch(() => '');
  recText.includes(ME) && recText.includes('@') ? ok('터미널 기록 화면 (서버·계정·연 사람)') : bad(`기록 화면 ${recText}`);
  await firstRec.getByRole('button', { name: '관련 기록' }).click();
  await firstRec.locator('.rec-events', { hasText: 'terminal_opened' }).waitFor({ timeout: 5000 })
    .then(() => ok('관련 기록: 그 세션의 감사 기록'), async () => bad(`관련 기록 ${await firstRec.innerText()}`));
  await recPage.close();

  // Hub가 장악된 경우 흉내: 서명 없는 티켓을 DB에 직접 넣어 터미널을 열려고 한다 → Agent가 거부
  const forged = `forged-ticket-${Date.now()}`;
  sql(`INSERT INTO pending VALUES ('${forged}', 'term', '{"node_id":${NODE},"node_name":"term1","user":"${ME}","user_id":1,"cols":80,"rows":24}', strftime('%s','now') + 60)`);
  const forgedOut = await page.evaluate((t) => new Promise((resolve) => {
    const ws = new WebSocket(`ws://${location.host}/api/terminal/ws?ticket=${t}`);
    const got = [];
    ws.onmessage = (ev) => got.push(JSON.parse(ev.data));
    ws.onclose = () => resolve(got);
    setTimeout(() => resolve(got), 5000);
  }), forged);
  const exit = forgedOut.find((m) => m.t === 'exit');
  !forgedOut.some((m) => m.t === 'opened' || m.t === 'out') && exit && exit.error.includes('패스키 서명')
    ? ok(`서명 없는 터미널 열기는 Agent가 거부 ("${exit.error}")`) : bad(`위조 티켓 ${JSON.stringify(forgedOut)}`);
  // 진짜 서명을 다른 계정(root)에 쓰려고 바꿔치기 → 서명한 내용과 달라 거부
  // (티켓 발급 API를 거쳐 서명을 받은 뒤 DB의 티켓에서 계정만 바꾼다)
  const swapped = await page.evaluate(async ({ node, me }) => {
    const opts = await api('/api/terminal/options', { node_id: Number(node), user: me });
    const cred = await navigator.credentials.get({ publicKey: toRequestOptions(opts.publicKey) });
    return (await api('/api/terminal/ticket', { pending: opts.pending, credential: assertionJson(cred) })).ticket;
  }, { node: NODE, me: ME });
  sql(`UPDATE pending SET payload = replace(payload, '"user":"${ME}"', '"user":"root"') WHERE id = '${swapped}'`);
  const swappedOut = await page.evaluate((t) => new Promise((resolve) => {
    const ws = new WebSocket(`ws://${location.host}/api/terminal/ws?ticket=${t}`);
    const got = [];
    ws.onmessage = (ev) => got.push(JSON.parse(ev.data));
    ws.onclose = () => resolve(got);
    setTimeout(() => resolve(got), 5000);
  }), swapped);
  const exit2 = swappedOut.find((m) => m.t === 'exit');
  !swappedOut.some((m) => m.t === 'opened') && exit2 && /요청과 다릅니다|허용되지 않은/.test(exit2.error)
    ? ok(`서명을 다른 계정에 쓰면 거부 ("${exit2.error}")`) : bad(`계정 바꿔치기 ${JSON.stringify(swappedOut)}`);

  // 두 번째 패스키: 관리자가 승인하기 전에는 서버가 모른다
  // (같은 인증기에 같은 계정 키를 두 개 만들 수 없어서, 첫 키를 잠시 빼 두었다가 다시 넣는다)
  const toUrl = (c) => Buffer.from(c.credentialId, 'base64').toString('base64url');
  const first = (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.find((c) => toUrl(c) === firstKeyId);
  await cdp.send('WebAuthn.removeCredential', { authenticatorId, credentialId: first.credentialId });
  await page.goto(`${BASE}/account`);
  await page.click('#add-passkey');
  await page.waitForFunction(() => document.querySelectorAll('#passkeys li .row').length === 2, null, { timeout: 10000 })
    .then(() => ok('두 번째 패스키 등록'), async () => bad(`두 번째 패스키 (${await page.textContent('#msg')})`));
  // 첫 키는 다른 인증기(다른 기기)로 옮긴다
  const { authenticatorId: other } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
               isUserVerified: true, automaticPresenceSimulation: true },
  });
  await cdp.send('WebAuthn.addCredential', { authenticatorId: other, credential: first });
  st = await trust();
  st.pending && st.desired.length === 2 && st.keys.length === 1 ? ok('두 번째 키는 승인 대기') : bad(`승인 대기 ${JSON.stringify(st)}`);
  const before = st.version;

  await page.goto(`${BASE}/dashboard`);
  await page.waitForSelector('#trust-banner:not([hidden])', { timeout: 10000 })
    .then(() => ok('서버 화면에 승인 배너'), () => bad('승인 배너'));
  (await page.textContent('#trust-banner')).includes('추가됨') ? ok('배너에 추가될 키 표시') : bad(`배너 내용 ${await page.textContent('#trust-banner')}`);
  await page.click('#trust-banner button');
  await page.waitForSelector('#trust-banner', { state: 'hidden', timeout: 15000 })
    .then(() => ok('패스키로 승인 → 배너 사라짐'), async () => bad(`승인 (${await page.textContent('#msg')} | ${await page.textContent('#trust-banner')})`));
  await sleep(500);
  st = await trust();
  const node = st.nodes.find((n) => String(n.id) === NODE);
  !st.pending && st.version === before + 1 && node?.version === st.version && !node.error
    ? ok(`서명된 새 판 v${st.version}을 Agent가 받음`) : bad(`승인 후 ${JSON.stringify(st)}`);
  sql("SELECT count(*) FROM audit_log WHERE event='terminal_trust_signed'") === '1' ? ok('승인 감사 로그') : bad('승인 감사 로그');

  // 첫 패스키를 인증기에서 지우면 두 번째(승인된) 키로 터미널이 열린다
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: other });
  await page.goto(`${BASE}/terminal?node=${NODE}`);
  await page.waitForFunction(() => document.getElementById('term-status').textContent.includes('연결됨'), null, { timeout: 10000 })
    .then(() => ok('승인된 두 번째 키로 터미널 연결'), async () => bad(`두 번째 키 연결 (${await page.textContent('#msg')})`));
  // 닫기 버튼: 다시 붙기를 기다리지 않고 서버의 셸까지 끝낸다
  await page.click('#term-close');
  await page.waitForFunction(() => document.querySelector('.xterm-rows').innerText.includes('연결 종료'), null, { timeout: 5000 })
    .then(() => ok('닫기 → 서버 셸까지 끝냄'), async () => bad(`닫기 (${await rows()})`));
  (await page.evaluate(() => Object.keys(sessionStorage).filter((k) => /^douve\.term\.\d/.test(k)).length)) === 0
    ? ok('닫으면 재접속 토큰 지움') : bad(`재접속 토큰 남음 ${await page.evaluate(() => JSON.stringify(Object.keys(sessionStorage)))}`);
  await sleep(500);

  // 파일 올리기·내려받기 (파일마다 패스키 서명, Agent가 서명·내용 확인)
  const fs = await import('node:fs');
  const upPath = `${TMPD}/올린 파일.txt`;
  const content = `douve-파일-${Date.now()}\n`.repeat(300000); // 약 8MB (확인 창 여러 번 — Agent의 쓰기 줄이 넘치지 않는지)
  await page.click('#term-files');
  await page.setInputFiles('#up-file', { name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from(content) });
  await page.fill('#up-path', upPath);
  await page.click('#up-go');
  await page.waitForFunction(() => /올렸습니다|uploaded/i.test(document.getElementById('files-status').textContent) || /실패|다릅니다|없습니다/.test(document.getElementById('files-status').textContent), null, { timeout: 20000 })
    .catch(() => {});
  fs.existsSync(upPath) && fs.readFileSync(upPath, 'utf8') === content ? ok('파일 올리기 (패스키 서명 → 서버가 내용 확인)') : bad(`올리기 (${await page.textContent('#files-status')})`);
  fs.readdirSync(TMPD).some((f) => f.includes('.douve-')) ? bad('임시 파일 남음') : ok('임시 파일 정리');
  await page.fill('#down-path', upPath);
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 20000 }).catch(() => null), page.click('#down-go')]);
  const dlPath = dl && await dl.path();
  dlPath && fs.readFileSync(dlPath, 'utf8') === content ? ok('파일 내려받기 (SHA-256 확인)') : bad(`내려받기 (${await page.textContent('#files-status')})`);
  await page.click('#files-close');
  // 다른 계정은 안 된다
  const otherUser = await page.evaluate(async (node) => (await fetch('/api/files/options', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node_id: Number(node), user: 'root', op: 'get', path: '/etc/shadow' }) })).status, NODE);
  otherUser === 403 ? ok('허용되지 않은 계정(root) 파일 거부') : bad(`root 파일 ${otherUser}`);

  // Hub 장악 흉내 1: 서명 없는 파일 티켓 → Agent가 거부
  const wsRun = (t, send = []) => page.evaluate(({ t, send }) => new Promise((resolve) => {
    const ws = new WebSocket(`ws://${location.host}/api/files/ws?ticket=${t}`);
    const got = [];
    ws.onmessage = (ev) => { const m = JSON.parse(ev.data); got.push(m); if (m.t === 'ready') { for (const x of send) ws.send(JSON.stringify(x)); } };
    ws.onclose = () => resolve(got);
    setTimeout(() => resolve(got), 5000);
  }), { t, send });
  const forgedFile = `forged-file-${Date.now()}`;
  sql(`INSERT INTO pending VALUES ('${forgedFile}', 'file', '{"node_id":${NODE},"node_name":"term1","op":"get","user":"${ME}","path":"${upPath}","user_id":1}', strftime('%s','now') + 60)`);
  let got = await wsRun(forgedFile);
  got.some((m) => m.t === 'data') || !got.some((m) => m.t === 'error' && m.error.includes('패스키 서명'))
    ? bad(`서명 없는 파일 티켓 ${JSON.stringify(got).slice(0, 300)}`) : ok('서명 없는 파일 내려받기는 Agent가 거부');
  // Hub 장악 흉내 2: 진짜 서명을 받은 뒤 경로를 바꿔치기 → 서명한 내용과 달라 거부
  const realTicket = async (body) => page.evaluate(async (body) => {
    const opts = await api('/api/files/options', body);
    const cred = await navigator.credentials.get({ publicKey: toRequestOptions(opts.publicKey) });
    return (await api('/api/files/ticket', { pending: opts.pending, credential: assertionJson(cred) })).ticket;
  }, body);
  let tk = await realTicket({ node_id: Number(NODE), user: ME, op: 'get', path: upPath });
  sql(`UPDATE pending SET payload = replace(payload, '${TMPD}', '/etc') WHERE id = '${tk}'`); // 경로의 ASCII 부분 (한글은 \u로 저장됨)
  got = await wsRun(tk);
  got.some((m) => m.t === 'data') || !got.some((m) => m.t === 'error') ? bad(`경로 바꿔치기 ${JSON.stringify(got).slice(0, 300)}`) : ok('서명 뒤 경로 바꿔치기는 거부');
  // Hub 장악 흉내 3: 서명한 SHA-256과 다른 내용을 보냄 → 원래 파일 그대로
  const shaHex = (await import('node:crypto')).createHash('sha256').update('서명한 내용').digest('hex');
  tk = await realTicket({ node_id: Number(NODE), user: ME, op: 'put', path: upPath, size: Buffer.byteLength('서명한 내용'), sha256: shaHex });
  const evil = Buffer.from('공격자 내용!!!').subarray(0, Buffer.byteLength('서명한 내용')).toString('base64');
  got = await wsRun(tk, [{ t: 'chunk', d: evil }, { t: 'end' }]);
  got.some((m) => m.t === 'error' && m.error.includes('다릅니다')) && fs.readFileSync(upPath, 'utf8') === content
    ? ok('서명과 다른 내용은 거부, 원래 파일 그대로') : bad(`내용 바꿔치기 ${JSON.stringify(got).slice(0, 300)}`);
  const fev = sql("SELECT group_concat(event, ',') FROM (SELECT event FROM audit_log WHERE event LIKE 'file%' ORDER BY id)");
  /file_uploaded,file_downloaded/.test(fev) ? ok(`파일 감사 로그 (${fev})`) : bad(`파일 감사 로그 (${fev})`);

  errs.filter((e) => !e.includes('favicon') && !e.includes('WebSocket') && !e.includes('403')).length === 0 ? ok('콘솔·CSP 오류 없음') : bad(`콘솔 오류: ${errs.join(' | ')}`);
} catch (e) {
  bad(`예외: ${e.message.split('\n')[0]}`);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
