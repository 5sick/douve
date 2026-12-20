// 앱·보관함 화면 시험 (compose_flow.sh가 Hub·Agent를 띄우고 값을 옮긴 뒤 실행)
//  - 화면에 앱·보관함이 보이고 스크립트 오류가 없다 (한국어·영어)
//  - 브라우저 암호화(web/apps.js)가 Agent 형식과 같다: 브라우저가 봉인 → Agent 키로 풀림,
//    다른 구현(vaultbox.py)이 봉인 → 브라우저가 풂
//  - 앱 페이지의 최근 로그·다시 시작 버튼: 패스키 승인(가상 인증기에 시험 키) → Agent가 서명 확인 뒤 실행
import { chromium } from 'playwright';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

const { BASE, SESSION, PUB, VAULT_KEY, VAULTBOX, SHOT, KEY, CALLS } = process.env;
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };
const py = (...a) => execFileSync('python3', [VAULTBOX, ...a]).toString().trim();

// 셸 시험이 쓰던 소프트웨어 패스키(softkey.py)를 가상 인증기에 넣는다. 셸 시험이 모두 끝난 뒤라 서명 횟수가 앞서도 된다.
async function addTestKey(ctx, page) {
  const st = JSON.parse(readFileSync(KEY, 'utf8'));
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
               isUserVerified: true, automaticPresenceSimulation: true },
  });
  await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: {
    credentialId: Buffer.from(st.cid, 'hex').toString('base64'), isResidentCredential: true, rpId: 'localhost',
    userHandle: Buffer.from('1').toString('base64'), signCount: st.count + 1000,
    privateKey: st.pem.replace(/-----[^-]+-----|\s/g, ''),
  } });
}

const calls = (name) => (existsSync(`${CALLS}/${name}.calls`) ? readFileSync(`${CALLS}/${name}.calls`, 'utf8').split('\n').filter(Boolean).length : 0);

// 앱 페이지 상태 옆 아이콘 두 개: 최근 로그(창에 보임)·다시 시작(확인 창 → 승인 → 실행)
async function logsAndRestart(ctx, page) {
  await addTestKey(ctx, page);
  const logs0 = calls('logs'), restart0 = calls('restart');
  await page.locator('#app-logs').click();
  await page.locator('#logs-dialog[open]').waitFor({ timeout: 15000 })
    .then(() => ok('최근 로그: 승인 뒤 창이 열림'), async () => bad(`최근 로그 창 (${await page.locator('#msg').innerText()})`));
  const text = await page.locator('#logs-output').innerText();
  text.includes('e2e-log-line') && calls('logs') === logs0 + 1 ? ok('최근 로그: 서버의 로그 줄이 보임') : bad(`로그 ${text.slice(0, 200)}`);
  (await page.locator('#logs-meta').innerText()).includes('다시 승인') ? ok('최근 로그: "다시 보려면 다시 승인" 안내') : bad('로그 안내');
  if (SHOT) await page.screenshot({ path: SHOT.replace(/\.png$/, '-logs.png') });
  await page.locator('#logs-close').click();
  (await page.locator('#logs-output').innerText()) === '' && (await page.locator('#logs-dialog').getAttribute('open')) === null
    ? ok('최근 로그: 닫으면 내용을 지움') : bad('로그 창 닫기');
  // 다시 시작: 확인 창에서 취소하면 아무것도 안 함
  page.once('dialog', (d) => d.dismiss());
  await page.locator('#app-restart').click();
  await page.waitForTimeout(500);
  calls('restart') === restart0 ? ok('다시 시작: 확인 창에서 취소하면 실행 안 함') : bad('취소했는데 실행함');
  page.once('dialog', (d) => d.accept());
  await page.locator('#app-restart').click();
  await page.waitForFunction(() => document.getElementById('msg').textContent.includes('다시 시작했습니다'), null, { timeout: 15000 })
    .then(() => ok('다시 시작: 승인 뒤 완료 표시'), async () => bad(`다시 시작 (${await page.locator('#msg').innerText()})`));
  calls('restart') === restart0 + 1 ? ok('다시 시작: 서버에서 한 번 실행') : bad(`다시 시작 호출 ${calls('restart') - restart0}번`);
}

const browser = await chromium.launch();
try {
  for (const locale of ['ko-KR', 'en-US']) {
    const ctx = await browser.newContext({ locale, viewport: { width: 1100, height: 900 } });
    const [name, value] = SESSION.split('=');
    await ctx.addCookies([{ name, value, domain: 'localhost', path: '/' }]);
    const page = await ctx.newPage();
    const errs = [];
    page.on('pageerror', (e) => errs.push(String(e)));
    page.on('console', (m) => { if (m.type() === 'error' && !m.text().includes('404')) errs.push(m.text()); });
    await page.goto(`${BASE}/apps`);
    await page.locator('#apps .card', { hasText: 't1' }).waitFor({ timeout: 10000 })
      .then(() => ok(`${locale}: 앱 카드`), () => bad(`${locale}: 앱 카드`));
    const vault = await page.locator('#vault').innerText();
    vault.includes('t1.openrouter_api_key') ? ok(`${locale}: 보관함 목록`) : bad(`${locale}: 보관함 ${vault}`);
    if (locale === 'ko-KR') {
      const card = await page.locator('#apps .card', { hasText: 't1' }).innerText();
      card.includes('모두 보관됨') && card.includes('실행 중') ? ok('목록: 앱 상태·비밀값 표시') : bad(`카드 ${card}`);
      // 앱 페이지: 상태·주소·비밀값·백업·서버에서 직접 (다시 배포 버튼은 여기)
      await page.locator('#apps .card', { hasText: 't1' }).locator('a.app-title').click();
      await page.locator('#app-view:not([hidden]) #app-secrets button', { hasText: '다시 배포' }).waitFor({ timeout: 8000 })
        .then(() => ok('앱 페이지: 다시 배포 버튼'), () => bad('앱 페이지 다시 배포'));
      const view = await page.locator('#app-view').innerText();
      ['상태', '서비스', '비밀값', '백업', 'compose logs'].every((w) => view.includes(w)) ? ok('앱 페이지: 상태·서비스·비밀값·백업·명령')
        : bad(`앱 페이지 ${view.slice(0, 400)}`);
      (await page.locator('#app-terminal').getAttribute('href')).startsWith('/terminal?node=') ? ok('앱 페이지: 터미널 링크') : bad('터미널 링크');
      if (KEY) await logsAndRestart(ctx, page);
      if (SHOT) await page.screenshot({ path: SHOT.replace(/\.png$/, '-app.png'), fullPage: true });
      await page.goto(`${BASE}/apps`);
      await page.locator('#apps .card', { hasText: 't1' }).waitFor({ timeout: 10000 });
      await page.click('#open-help');
      (await page.locator('#help-dialog').innerText()).includes('표시의 뜻') ? ok('도움말 창') : bad('도움말');
      if (SHOT) await page.screenshot({ path: SHOT.replace(/\.png$/, '-help.png') });
      await page.click('#help-close');
      await page.click('#add-secret');
      await page.fill('#secret-name', 'openrouter.api_key');
      (await page.locator('#secret-usage').innerText()) === 'API_KEY: douve:openrouter.api_key' ? ok('값 추가: 쓰는 법 예시가 이름을 따라감') : bad(`예시 ${await page.locator('#secret-usage').innerText()}`);
      await page.click('#secret-generate');
      (await page.inputValue('#secret-value')).length === 32 ? ok('무작위 값 만들기') : bad('무작위 값');
      if (SHOT) await page.screenshot({ path: SHOT.replace(/\.png$/, '-add.png') });
      await page.click('#secret-cancel');
      if (SHOT) {
        await page.screenshot({ path: SHOT, fullPage: true });
        await page.setViewportSize({ width: 390, height: 844 });
        await page.screenshot({ path: SHOT.replace(/\.png$/, '-phone.png') });
        await page.setViewportSize({ width: 1100, height: 900 });
      }
      // 브라우저 → Agent: apps.js로 봉인한 값을 Agent 보관함 키로 푼다
      const box = await page.evaluate(async (pub) => vaultSeal(pub, new TextEncoder().encode('브라우저 값 $x'), secretAad(1, 'js.test')), PUB);
      const keyHex = readFileSync(VAULT_KEY).toString('hex');
      py('open', keyHex, 'douve-secret:v1\\n1\\njs.test', box) === '브라우저 값 $x' ? ok('브라우저 암호화 → Agent 키로 풀림') : bad('브라우저 봉인');
      // 다른 구현 → 브라우저: 값 보기와 같은 경로
      const epk = await page.evaluate(async () => {
        window.__pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
        window.__pub = new Uint8Array(await crypto.subtle.exportKey('raw', window.__pair.publicKey));
        return bufToB64u(window.__pub);
      });
      const rbox = py('seal', epk, 'douve-reveal:v1\\n1\\nx', '돌려받은 값');
      const got = await page.evaluate(async (b) => vaultOpen(window.__pair, window.__pub, b, revealAad(1, 'x')), rbox);
      got === '돌려받은 값' ? ok('값 보기 형식 → 브라우저가 풂') : bad(`브라우저 풀기 ${got}`);
      const wrong = await page.evaluate(async (b) => vaultOpen(window.__pair, window.__pub, b, revealAad(2, 'x')).then(() => 'opened', () => 'rejected'), rbox);
      wrong === 'rejected' ? ok('다른 서버 AAD로는 브라우저도 못 풂') : bad('AAD 무시');
    } else {
      const koText = () => page.evaluate(() => {
        const out = [];
        const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        while (w.nextNode()) {
          const n = w.currentNode;
          if (/[가-힣]/.test(n.nodeValue) && !n.parentElement.closest('[data-no-i18n],option,.only-ko,code,pre,script')) out.push(n.nodeValue.trim());
        }
        for (const e of document.querySelectorAll('[placeholder],[title],[aria-label]'))
          for (const a of ['placeholder', 'title', 'aria-label']) {
            const v = e.getAttribute(a);
            if (v && /[가-힣]/.test(v)) out.push(`@${a}: ${v}`);
          }
        if (/[가-힣]/.test(document.title)) out.push(`title: ${document.title}`);
        return out;
      });
      const ko = await koText();
      ko.length === 0 ? ok('영어: 앱 화면에 한국어 없음 (데이터 포함)') : bad(`영어: 남은 한국어 ${JSON.stringify(ko)}`);
      if (SHOT) await page.screenshot({ path: SHOT.replace(/\.png$/, '-en.png'), fullPage: true });
      await page.click('#open-help');
      const helpKo = await page.evaluate(() => [...document.querySelectorAll('#help-dialog *')].flatMap((e) => [...e.childNodes])
        .filter((n) => n.nodeType === 3 && /[가-힣]/.test(n.nodeValue) && !n.parentElement.closest('[data-no-i18n],pre')).map((n) => n.nodeValue.trim()));
      helpKo.length === 0 ? ok('영어: 도움말에 한국어 없음') : bad(`영어 도움말: ${JSON.stringify(helpKo)}`);
      await page.click('#help-close');
      await page.locator('#apps .card', { hasText: 't1' }).locator('a.app-title').click();
      await page.locator('#app-view:not([hidden]) #app-secrets button').first().waitFor({ timeout: 8000 }).catch(() => {});
      const koApp = await koText();
      koApp.length === 0 ? ok('영어: 앱 페이지에 한국어 없음') : bad(`영어 앱 페이지: ${JSON.stringify(koApp)}`);
    }
    errs.length === 0 ? ok(`${locale}: 스크립트 오류 없음`) : bad(`${locale}: ${errs.join(' | ')}`);
    await ctx.close();
  }
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
