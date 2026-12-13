// 일반 사용자 브라우저 시험 (member_flow.sh가 Hub·Agent를 띄운 뒤 실행)
// 관리자와 일반 사용자가 각자 브라우저(가상 인증기)를 쓴다.
import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright';

const { BASE, ADMIN, STUDENT, ME, DB } = process.env;
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };
const sql = (q) => execFileSync('sqlite3', [DB, q]).toString().trim();

async function person(browser, session) {
  const ctx = await browser.newContext({ locale: 'ko-KR', viewport: { width: 1100, height: 700 } });
  await ctx.addCookies([{ name: 'douve_session', value: session, domain: 'localhost', path: '/' }]);
  const page = await ctx.newPage();
  page.on('dialog', (d) => (d.type() === 'prompt' ? d.accept('키') : d.accept()));
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
               isUserVerified: true, automaticPresenceSimulation: true },
  });
  const addKey = async () => {
    await page.goto(`${BASE}/account`);
    await page.click('#add-passkey');
    await page.waitForFunction(() => document.querySelectorAll('#passkeys li .row').length === 1, null, { timeout: 10000 });
  };
  const post = (path, body) => page.evaluate(async ([p, b]) => {
    const r = await fetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  }, [path, body]);
  const get = (path) => page.evaluate(async (p) => (await fetch(p)).status, path);
  return { ctx, page, addKey, post, get };
}

const browser = await chromium.launch();
try {
  const admin = await person(browser, ADMIN);
  const student = await person(browser, STUDENT);
  await admin.addKey().then(() => ok('관리자 패스키'), () => bad('관리자 패스키'));
  await admin.get('/api/terminal/trust'); // 첫 관리자 키가 든 판을 지금 만든다 (이 뒤의 변경은 승인이 필요하다)
  await student.addKey().then(() => ok('일반 사용자 패스키'), async () => bad(`일반 사용자 패스키 (${await student.page.textContent('#msg')})`));

  // 서버 계정이 없으면 들어갈 수 없다
  let r = await student.post('/api/terminal/options', { node_id: 1, user: ME });
  r.status === 403 ? ok('서버 계정이 없으면 터미널 거부') : bad(`계정 없음 (${r.status})`);

  // 관리자: 사람 화면에서 서버 계정을 정해 준다
  await admin.page.goto(`${BASE}/people`);
  const row = admin.page.locator('li', { hasText: 'student@example.com' }).first();
  await row.getByRole('button', { name: '권한' }).click();
  await row.locator('input[placeholder="없음"]').fill(ME);
  await row.getByRole('button', { name: '저장' }).click();
  await admin.page.waitForFunction(() => document.body.innerText.includes('서버 계정:'), null, { timeout: 8000 })
    .then(() => ok('관리자가 서버 계정 지정 (사람 화면)'), async () => bad(`서버 계정 지정 (${await admin.page.textContent('#msg')})`));
  sql('SELECT account FROM user_logins WHERE user_id=2 AND node_id=1') === ME ? ok('서버 계정 저장') : bad('저장');

  // 신뢰 목록 변경을 승인하기 전에는 서버(Agent)가 그 키를 모른다
  r = await student.post('/api/terminal/options', { node_id: 1, user: ME });
  r.status === 409 && r.body.error === 'term_trust_missing' ? ok('관리자 승인 전에는 열 수 없음') : bad(`승인 전 (${r.status} ${JSON.stringify(r.body)})`);
  await admin.page.goto(`${BASE}/dashboard`);
  await admin.page.waitForSelector('#trust-banner:not([hidden])', { timeout: 10000 });
  const banner = await admin.page.textContent('#trust-banner');
  banner.includes('student@example.com') && banner.includes(`${ME}@lab1`) ? ok('승인 배너에 사용자와 서버 계정 표시') : bad(`배너 (${banner})`);
  await admin.page.click('#trust-banner button');
  await admin.page.waitForSelector('#trust-banner', { state: 'hidden', timeout: 15000 }).then(() => ok('관리자가 패스키로 승인'), () => bad('승인'));
  await student.page.waitForTimeout(800); // Agent가 새 목록을 받을 때까지

  // 일반 사용자: 홈의 "내 서버"에서 터미널
  await student.page.goto(`${BASE}/`);
  const tile = student.page.locator('a.tile', { hasText: 'lab1' }).first();
  await tile.waitFor({ timeout: 8000 }).then(() => ok('홈에 "내 서버"'), () => bad('내 서버 타일'));
  await tile.click();
  await student.page.waitForFunction(() => document.getElementById('term-status').textContent.includes('연결됨'), null, { timeout: 12000 })
    .then(() => ok('자기 계정 터미널 연결 (패스키 서명)'), async () => bad(`연결 (${await student.page.textContent('#msg')})`));
  await student.page.locator('.xterm').click();
  await student.page.keyboard.type('echo member-$((40+2)); whoami\n');
  await student.page.waitForFunction((me) => { const t = document.querySelector('.xterm-rows').innerText; return t.includes('member-42') && t.includes(me); }, ME, { timeout: 5000 })
    .then(() => ok(`명령 실행 (계정 ${ME})`), () => bad('출력'));
  (await student.page.locator('#term-files').isHidden()) ? ok('파일 전송 버튼 없음') : bad('파일 버튼이 보임');

  // 그 밖의 것은 막힌다
  r = await student.post('/api/terminal/options', { node_id: 1, user: 'root' });
  r.status === 403 ? ok('다른 계정 거부') : bad(`다른 계정 (${r.status})`);
  r = await student.post('/api/files/options', { node_id: 1, user: ME, op: 'get', path: '/etc/hostname' });
  r.status === 403 ? ok('파일 전송 거부') : bad(`파일 (${r.status})`);
  for (const p of ['/api/nodes', '/api/nodes/1', '/api/security', '/api/users', '/api/terminal/trust']) {
    const s = await student.get(p);
    if (s !== 403 && s !== 404) bad(`GET ${p}: ${s}`);
  }
  ok('서버 정보·보안·사용자 목록은 볼 수 없음');

  // 관리자가 서버 계정을 지우면 다시 못 연다 (Hub가 먼저 막고, 승인하면 Agent에서도 빠진다)
  await admin.post('/api/users/update', { id: 2, role: 'app', nodes: [], services: [], logins: [] });
  r = await student.post('/api/terminal/options', { node_id: 1, user: ME });
  r.status === 403 || r.status === 404 ? ok('서버 계정을 지우면 거부') : bad(`지운 뒤 (${r.status})`);
} catch (e) {
  bad(`예외: ${e.message}`);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
