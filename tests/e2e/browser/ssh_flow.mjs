// douve ssh 브라우저·CLI 시험 (ssh_flow.sh가 Hub·Agent를 띄운 뒤 실행)
// CLI를 실제로 돌리고, CLI가 띄운 주소를 브라우저에서 열어 승인한다 (가상 인증기의 패스키).
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { chromium } from 'playwright';

const { BASE, SESSION, ME, CLI, DB, TMPD } = process.env;
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };
const sql = (q) => execFileSync('sqlite3', [DB, q]).toString().trim();

// CLI를 띄우고, 표준 오류에 주소가 나올 때까지 기다린다. done은 끝났을 때 {code, out, err}.
function runCli(args) {
  const p = spawn(CLI, args, { env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '', err = '';
  p.stdout.on('data', (d) => { out += d; });
  p.stderr.on('data', (d) => { err += d; });
  const done = new Promise((res) => p.on('close', (code) => res({ code, out, err })));
  const url = new Promise((res, rej) => {
    const timer = setInterval(() => {
      const m = err.match(/https?:\/\/\S+/);
      if (m) { clearInterval(timer); res(m[0]); }
    }, 50);
    done.then((r) => { clearInterval(timer); rej(new Error(`주소 없이 끝남: ${r.err}`)); });
    setTimeout(() => { clearInterval(timer); rej(new Error(`주소가 나오지 않음: ${err}`)); }, 10000);
  });
  url.catch(() => {}); // 주소 없이 끝나는 경우(거부)는 done으로 본다
  return { url, done, text: () => err };
}

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ locale: 'ko-KR' });
  await ctx.addCookies([{ name: 'douve_session', value: SESSION, domain: 'localhost', path: '/' }]);
  const page = await ctx.newPage();
  page.on('dialog', (d) => (d.type() === 'prompt' ? d.accept('키1') : d.accept()));
  const errs = [];
  page.on('pageerror', (e) => errs.push(String(e)));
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
  await page.waitForTimeout(800); // Agent가 신뢰 목록을 받을 때까지

  // 1) douve login: 터미널의 코드와 화면의 코드가 같고, 승인하면 CLI가 토큰을 받는다
  const login = runCli(['login', BASE]);
  const loginUrl = await login.url;
  const code = (login.text().match(/[A-Z2-9]{4}-[A-Z2-9]{4}/) || [])[0];
  await page.goto(loginUrl);
  await page.locator('#ap-go:not([hidden])').waitFor({ timeout: 8000 });
  (await page.textContent('#ap-info')).includes(code) ? ok(`douve login: 화면에 같은 코드 (${code})`) : bad(`코드 (${code} / ${await page.textContent('#ap-info')})`);
  await page.click('#ap-go');
  const lr = await login.done;
  lr.code === 0 && fs.existsSync(`${TMPD}/cli/cli.json`) ? ok('승인 → CLI 연결됨 (토큰 저장)') : bad(`login (${lr.code}: ${lr.err})`);
  const cfg = JSON.parse(fs.readFileSync(`${TMPD}/cli/cli.json`, 'utf8'));
  (fs.statSync(`${TMPD}/cli/cli.json`).mode & 0o077) === 0 && cfg.token.startsWith('dv_') ? ok('토큰 파일은 나만 읽음 (600)') : bad('토큰 파일 권한');
  sql("SELECT count(*) FROM cli_tokens WHERE length(token_hash)=32") === '1' && !sql('SELECT hex(token_hash) FROM cli_tokens').includes(cfg.token)
    ? ok('Hub에는 토큰의 해시만') : bad('토큰 저장');
  // 같은 코드는 다시 쓸 수 없다
  const again = await page.evaluate(async (c) => (await fetch(`/api/cli/login/info?code=${c}`)).status, code);
  again === 404 ? ok('쓴 코드는 다시 쓸 수 없음') : bad(`코드 재사용 (${again})`);

  // 허용되지 않은 계정·없는 서버는 요청부터 거부
  let r = await runCli(['ssh', 'root@ssh1', 'true']).done;
  r.code !== 0 && r.err.includes('접속할 수 없는 계정') ? ok('허용되지 않은 계정(root) 거부') : bad(`root (${r.err})`);
  r = await runCli(['ssh', `${ME}@nope`, 'true']).done;
  r.code !== 0 && r.err.includes('그런 서버가 없거나') ? ok('없는 서버 거부') : bad(`없는 서버 (${r.err})`);

  // 2) douve ssh: 승인 화면의 지문 = 터미널의 지문, 패스키 서명 → 명령 실행
  const approve = async (cli, label) => {
    const url = await cli.url;
    const fp = (cli.text().match(/키 지문: (\S+)/) || [])[1];
    await page.goto(url);
    await page.locator('#ap-go:not([hidden])').waitFor({ timeout: 8000 });
    const info = await page.textContent('#ap-info');
    if (label) (fp && info.includes(fp) && info.includes(ME) && info.includes('ssh1') ? ok(label) : bad(`${label} (${fp} / ${info})`));
    await page.click('#ap-go');
    await page.waitForFunction(() => document.getElementById('ap-sub').textContent.includes('승인했습니다'), null, { timeout: 10000 })
      .catch(async () => bad(`승인 (${await page.textContent('#msg')})`));
    return url;
  };
  let cli = runCli(['ssh', `${ME}@ssh1`, 'echo douve-ssh-$((40+2)); id -un; echo "tty=$SSH_TTY"']);
  const firstUrl = await approve(cli, '승인 화면에 서버·계정·같은 키 지문');
  r = await cli.done;
  r.code === 0 && r.out.includes('douve-ssh-42') && r.out.includes(ME) ? ok('패스키 승인 → 서버에서 명령 실행') : bad(`ssh (${r.code}: ${r.out} | ${r.err})`);
  const kh = fs.readFileSync(`${TMPD}/cli/known_hosts`, 'utf8');
  / ssh-ed25519 \S+/.test(kh) && kh.trim().split('\n').length === 1 ? ok('호스트 키를 이 컴퓨터에 고정 (known_hosts)') : bad(`known_hosts (${kh})`);
  fs.readdirSync('/tmp').filter((f) => f.startsWith('douve-ssh-')).length === 0 ? ok('임시 키는 접속 뒤 삭제') : bad('임시 키가 남음');

  // 승인한 요청은 다시 쓸 수 없다 (같은 주소를 다시 열어도, 통로를 다시 열어도)
  await page.goto(firstUrl);
  await page.waitForFunction(() => /없거나 만료/.test(document.getElementById('ap-sub').textContent), null, { timeout: 5000 })
    .then(() => ok('끝난 요청의 승인 주소는 다시 쓸 수 없음'), async () => bad(`재사용 (${await page.textContent('#ap-sub')})`));

  // 3) 종료 코드와 표준 입력
  cli = runCli(['ssh', `${ME}@ssh1`, 'exit 7']);
  await approve(cli);
  r = await cli.done;
  r.code === 7 ? ok('원격 명령의 종료 코드 전달 (7)') : bad(`종료 코드 (${r.code}: ${r.err})`);

  // 4) 호스트 키가 바뀌면(중간자) ssh가 거부한다 — Hub가 알려 주는 키를 믿지 않는다
  const other = execFileSync('sh', ['-c', `ssh-keygen -q -t ed25519 -N '' -f ${TMPD}/other && cut -d' ' -f1,2 ${TMPD}/other.pub`]).toString().trim();
  fs.writeFileSync(`${TMPD}/cli/known_hosts`, kh.replace(/ssh-ed25519 \S+/, other));
  cli = runCli(['ssh', `${ME}@ssh1`, 'echo SHOULD-NOT-RUN']);
  await approve(cli);
  r = await cli.done;
  r.code !== 0 && !r.out.includes('SHOULD-NOT-RUN') && /HOST IDENTIFICATION HAS CHANGED|Host key verification failed/.test(r.err)
    ? ok('호스트 키가 바뀌면 접속 거부 (명령 실행 안 됨)') : bad(`호스트 키 (${r.code}: ${r.out} | ${r.err})`);
  fs.writeFileSync(`${TMPD}/cli/known_hosts`, kh);

  // 5) 계정 화면에서 연결 끊기 → 토큰 무효
  await page.goto(`${BASE}/account`);
  await page.locator('#cli-tokens li button').waitFor({ timeout: 8000 })
    .then(() => ok('계정 화면에 연결한 컴퓨터'), () => bad('계정 화면 목록'));
  await page.click('#cli-tokens li button');
  await page.waitForFunction(() => !document.querySelector('#cli-tokens li button'), null, { timeout: 5000 }).catch(() => {});
  r = await runCli(['ssh', `${ME}@ssh1`, 'true']).done;
  r.code !== 0 && r.err.includes('douve login') ? ok('연결을 끊으면 그 컴퓨터의 토큰은 무효') : bad(`끊은 뒤 (${r.err})`);

  errs.length === 0 ? ok('페이지 오류 없음') : bad(`페이지 오류: ${errs.join(' | ')}`);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
