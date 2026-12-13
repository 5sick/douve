// 원격 화면 브라우저 시험 (desktop_flow.sh가 Hub·Agent·가짜 Xvnc를 띄운 뒤 실행)
// 가상 인증기로 패스키를 등록하고, 화면을 열 때마다 패스키 서명 → Agent가 직접 확인 → noVNC가 그린 화면을 확인한다.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { chromium } from 'playwright';

const { BASE, SESSION, NODE, ME, DB, RUN, SHOT } = process.env;
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };
const sql = (q) => execFileSync('sqlite3', [DB, q]).toString().trim();
const read = (name) => { try { return fs.readFileSync(`${RUN}/${name}`, 'utf8'); } catch (_) { return ''; } };
const until = async (fn, ms = 5000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await new Promise((r) => setTimeout(r, 100)); }
  return false;
};

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ locale: 'ko-KR', viewport: { width: 1100, height: 700 } });
  await ctx.addCookies([{ name: 'douve_session', value: SESSION, domain: 'localhost', path: '/' }]);
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(BASE).origin });
  const page = await ctx.newPage();
  page.on('dialog', (d) => (d.type() === 'prompt' ? d.accept('키1') : d.accept()));
  const errs = [];
  page.on('pageerror', (e) => errs.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
               isUserVerified: true, automaticPresenceSimulation: true },
  });

  await page.goto(`${BASE}/account`);
  await page.click('#add-passkey');
  await page.waitForFunction(() => document.querySelectorAll('#passkeys li .row').length === 1, null, { timeout: 10000 })
    .then(() => ok('패스키 등록'), async () => bad(`패스키 등록 (${await page.textContent('#msg')})`));
  // Agent가 신뢰 목록(첫 관리자 키)을 받을 때까지
  await until(() => fs.existsSync(`${RUN}/../../state/terminal-trust.json`), 3000);
  await page.waitForTimeout(500);

  // 서버 화면에 들어가는 길
  await page.goto(`${BASE}/servers/${NODE}`).catch(() => {});
  if (!(await page.locator('#open-desk').count())) await page.goto(`${BASE}/node?id=${NODE}`).catch(() => {});
  await page.locator('#open-desk:not([hidden])').waitFor({ timeout: 8000 })
    .then(async () => ((await page.getAttribute('#open-desk', 'href')) === `/desktop?node=${NODE}` ? ok('서버 화면에 "원격 화면" 버튼') : bad('버튼 주소')),
      () => bad(`서버 화면 버튼 (${page.url()})`));

  await page.goto(`${BASE}/desktop?node=${NODE}`);
  await page.locator('#desk-connect:not([hidden])').waitFor({ timeout: 8000 })
    .then(() => ok('원격 화면 페이지 (연결 버튼)'), async () => bad(`페이지 (${await page.textContent('#msg')} | ${await page.textContent('#desk-help')})`));
  const status = () => page.textContent('#desk-status');
  const connect = async (label) => {
    await page.click('#desk-connect');
    await page.waitForFunction(() => document.getElementById('desk-status').textContent.includes('연결됨'), null, { timeout: 20000 })
      .then(() => ok(label), async () => bad(`${label} (${await status()} | ${await page.textContent('#msg')} | ${errs.join(' | ')})`));
  };
  await connect('패스키 서명으로 화면 연결 (Agent가 서명 확인)');
  const pid1 = read('pid');

  // noVNC가 그린 화면: 가짜 서버의 단색(#2288cc)
  const pixel = () => page.evaluate(() => {
    const c = document.querySelector('#desk canvas');
    if (!c || !c.width) return null;
    const d = c.getContext('2d').getImageData(Math.floor(c.width / 2), Math.floor(c.height / 2), 1, 1).data;
    return [d[0], d[1], d[2], c.width, c.height];
  });
  (await until(async () => { const p = await pixel(); return p && p[0] === 0x22 && p[1] === 0x88 && p[2] === 0xcc; }))
    ? ok(`서버 화면이 브라우저에 그려짐 (${(await pixel()).slice(3).join('x')})`) : bad(`화면 (${JSON.stringify(await pixel())})`);
  if (SHOT) await page.screenshot({ path: SHOT });

  // 키 입력이 서버까지
  await page.locator('#desk canvas').click();
  await page.keyboard.type('ab');
  (await until(() => /0x61\n0x62/.test(read('keys')))) ? ok('키 입력이 서버 화면까지') : bad(`키 (${read('keys')})`);

  // 클립보드: 서버 → 나, 나 → 서버(버튼)
  (await until(async () => (await page.evaluate(() => navigator.clipboard.readText())) === 'from-server-clip'))
    ? ok('서버 화면에서 복사한 글 → 내 클립보드') : bad(`서버→나 (${await page.evaluate(() => navigator.clipboard.readText())})`);
  await page.evaluate(() => navigator.clipboard.writeText('to-server-77'));
  await page.click('#desk-paste');
  (await until(() => read('cut').includes('to-server-77') || read('cut').includes('extended:')))
    ? ok('"클립보드 보내기" → 서버 화면의 클립보드') : bad(`나→서버 (${read('cut')})`);

  // 닫아도 세션은 남고, 다시 열 때는 다시 패스키
  await page.click('#desk-close');
  await page.waitForFunction(() => document.getElementById('desk-status').textContent.includes('닫았습니다'), null, { timeout: 5000 })
    .then(() => ok('닫기 (화면만)'), async () => bad(`닫기 (${await status()})`));
  fs.existsSync(`${RUN}/vnc.sock`) ? ok('닫아도 서버의 세션은 그대로') : bad('세션이 사라짐');
  const before = Number(sql("SELECT count(*) FROM audit_log WHERE event='desktop_opened'"));
  await connect('다시 열기 (다시 패스키 서명)');
  read('pid') === pid1 ? ok('같은 세션에 다시 붙음') : bad(`세션이 새로 뜸 (${pid1} → ${read('pid')})`);
  Number(sql("SELECT count(*) FROM audit_log WHERE event='desktop_opened'")) === before + 1 ? ok('열 때마다 감사 기록') : bad('감사 기록');

  // 보기 설정: 저장됨
  await page.click('#desk-view');
  await page.uncheck('#dv-clip');
  await page.click('#dv-close');
  (await page.evaluate(() => JSON.parse(localStorage.getItem('douve.desk')).clip)) === false ? ok('보기 설정 저장') : bad('보기 설정');

  // 세션 끝내기
  await page.click('#desk-stop');
  (await until(() => !fs.existsSync(`${RUN}/vnc.sock`))) ? ok('세션 끝내기 → 서버의 화면 세션 종료') : bad('세션 끝내기');
  await page.waitForFunction(() => !document.getElementById('desk-connect').hidden, null, { timeout: 8000 })
    .then(() => ok('세션이 끝나면 화면도 끊김'), async () => bad(`끊김 (${await status()})`));

  const real = errs.filter((e) => !/WebSocket|Failed to load resource/.test(e));
  real.length === 0 ? ok('콘솔·CSP 오류 없음') : bad(`콘솔 오류: ${real.join(' | ')}`);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
