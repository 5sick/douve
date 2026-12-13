// 백업 화면 시험 (backup_flow.sh가 Hub·Agent를 띄우고 백업 하나를 만든 뒤 실행)
import { chromium } from 'playwright';

const { BASE, SESSION, SHOT } = process.env;
let failed = 0;
const ok = (m) => console.log(`  ok   ${m}`);
const bad = (m) => { console.log(`  FAIL ${m}`); failed++; };

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ locale: 'ko-KR', viewport: { width: 1100, height: 900 } });
  const [name, value] = SESSION.split('=');
  await ctx.addCookies([{ name, value, domain: 'localhost', path: '/' }]);
  const page = await ctx.newPage();
  const errs = [];
  page.on('pageerror', (e) => errs.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error' && !m.text().includes('404')) errs.push(m.text()); });

  await page.goto(`${BASE}/backups`);
  const jobCard = (n) => page.locator('#jobs .card').filter({ has: page.locator('strong', { hasText: new RegExp(`^${n}$`) }) });
  const card = jobCard('salpim');
  await card.waitFor({ timeout: 10000 }).then(() => ok('백업 목록'), () => bad('백업 목록'));
  (await card.innerText()).includes('box1 → box2') ? ok('서버 → 맡길 노드 표시') : bad(`카드 ${await card.innerText()}`);
  (await page.locator('#recovery').innerText()).includes('복구 키 등록됨') ? ok('복구 키 등록됨') : bad('복구 키 표시');
  (await page.locator('#stored').innerText()).includes('box1 / salpim') ? ok('맡아 둔 사본') : bad('맡아 둔 사본');

  // 사본·되돌리기 (backup_flow.sh가 되돌리기를 한 번 한 뒤): 사본 목록 → 되돌리기 창 (서명은 API 시험에서)
  const copiesBtn = card.getByRole('button', { name: '사본·되돌리기' });
  (await copiesBtn.isEnabled()) ? ok('사본·되돌리기 버튼') : bad('사본 버튼');
  await copiesBtn.click();
  await page.locator('#copies-dialog[open]').waitFor();
  const rows = page.locator('#copies-list li');
  const listText = await page.locator('#copies-list').innerText();
  (await rows.count()) >= 2 && listText.includes('되돌리기 전 백업') ? ok('사본 목록 (되돌리기 전 백업 표시)') : bad(`사본 목록 ${listText}`);
  if (SHOT) await page.screenshot({ path: SHOT.replace('.png', '-copies.png') });
  await rows.first().getByRole('button', { name: '되돌리기' }).click();
  await page.locator('#restore-dialog[open]').waitFor();
  const what = await page.locator('#restore-what').innerText();
  const app = page.locator('#restore-items input[data-service=app]');
  what.startsWith('box1 · salpim') && (await app.isChecked()) && (await page.locator('#restore-items input[data-host]').isChecked())
    && (await page.locator('#restore-safety').isChecked())
    ? ok('되돌리기 창: 서비스·서버 경로·먼저 백업 기본 선택') : bad(`되돌리기 창 ${what}`);
  await app.uncheck();
  await page.locator('#restore-items input[data-host]').uncheck();
  await page.click('#restore-go');
  (await page.locator('#msg').innerText()).includes('되돌릴 것을 고르세요') ? ok('고른 것이 없으면 시작하지 않음') : bad('빈 선택');
  if (SHOT) await page.screenshot({ path: SHOT.replace('.png', '-restore.png') });
  await page.click('#restore-cancel');
  await card.getByRole('button', { name: '기록' }).click();
  await page.locator('#runs-dialog[open]').waitFor();
  await page.locator('#runs-list', { hasText: '되돌리기 전 백업' }).waitFor({ timeout: 5000 })
    .then(() => ok('기록에 되돌리기 전 백업'), async () => bad(`기록 ${await page.locator('#runs-list').innerText()}`));
  await page.click('#runs-close');

  // 새 백업: 앱 고르기 → 서비스 고르기(라벨대로 기본) → 볼륨 추가 → 저장
  await page.click('#add-job');
  await page.locator('#job-dialog[open]').waitFor();
  await page.selectOption('#job-project', 'salpim');
  (await page.inputValue('#job-name')) === 'salpim' ? ok('앱 이름으로 이름 채움') : bad('이름');
  (await page.inputValue('#job-every')) === '1800' ? ok('라벨 권장 주기 (30분)') : bad(`주기 ${await page.inputValue('#job-every')}`);
  (await page.inputValue('#job-target')) === '2' ? ok('맡길 노드 기본: 다른 서버') : bad('맡길 노드');
  const svc = page.locator('[data-service=app]');
  await svc.locator('input[type=checkbox]').first().check();
  (await svc.locator('[data-k=label]').isChecked()) ? ok('라벨대로 기본 선택') : bad('라벨대로');
  (await svc.locator('[data-k=path][value="/var/run/docker.sock"]').count()) === 0 || !(await svc.locator('[data-k=path][value="/var/run/docker.sock"]').isChecked())
    ? ok('docker.sock은 기본 선택 안 함') : bad('docker.sock');
  await svc.locator('[data-k=path][value="/data"]').check();
  await page.fill('#job-name', 'salpim-full');
  await page.fill('#job-paths', '/etc/hostname');
  await page.selectOption('#job-every', '86400');
  if (SHOT) await page.screenshot({ path: SHOT.replace('.png', '-dialog.png'), fullPage: true });
  await page.click('#job-save');
  const full = jobCard('salpim-full');
  await full.waitFor({ timeout: 5000 }).then(() => ok('화면에서 백업 추가'), async () => bad(`추가 (${await page.locator('#msg').innerText()})`));
  const t = await full.innerText().catch(() => '');
  t.includes('salpim/app (라벨대로 + /data)') && t.includes('서버 경로 /etc/hostname') && t.includes('하루마다')
    ? ok('고른 서비스·경로·주기가 그대로') : bad(`내용 ${t}`);

  // 수정: 서버·이름은 바꿀 수 없다
  await full.getByRole('button', { name: '수정' }).click();
  await page.locator('#job-dialog[open]').waitFor();
  (await page.locator('#job-node').isDisabled()) && (await page.locator('#job-name').isDisabled()) ? ok('수정: 서버·이름 고정') : bad('수정 잠금');
  (await page.locator('[data-service=app] [data-k=path][value="/data"]').isChecked()) ? ok('수정: 고른 볼륨 유지') : bad('수정 볼륨');
  await page.click('#job-cancel');
  if (SHOT) await page.screenshot({ path: SHOT, fullPage: true });

  // 앱 화면: 앱마다 백업 상태 (이 앱을 담는 작업 중 가장 나쁜 것)
  await page.evaluate(async () => {
    await fetch('/api/compose/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ node_id: 1 }) });
    for (let i = 0; i < 50; i++) {
      const d = await (await fetch('/api/compose')).json();
      if (d.nodes.some((n) => n.apps.length)) return;
      await new Promise((r) => setTimeout(r, 200));
    }
  });
  await page.goto(`${BASE}/apps`);
  const tag = page.locator('.card', { hasText: 'salpim' }).locator('a.tag[href^="/backups"]').first();
  await tag.waitFor({ timeout: 8000 }).then(async () => {
    const tt = await tag.innerText();
    /^백업 /.test(tt) && !tt.includes('없음') ? ok(`앱 화면에 백업 상태 (${tt})`) : bad(`앱 화면 백업 상태 (${tt})`);
  }, async () => bad(`앱 화면 백업 상태 없음 (${JSON.stringify(await page.evaluate(async () => (await fetch('/api/compose')).json())).slice(0, 600)})`));
  // "백업 없음"에서 오는 주소: 그 서버·앱으로 채운 백업 추가 창
  await page.goto(`${BASE}/backups#new=1:salpim`);
  await page.locator('#job-dialog[open]').waitFor({ timeout: 8000 }).catch(() => {});
  (await page.inputValue('#job-project').catch(() => '')) === 'salpim' && (await page.inputValue('#job-node').catch(() => '')) === '1'
    && (await page.inputValue('#job-name').catch(() => '')) === 'salpim' && !(await page.evaluate(() => location.hash))
    ? ok('앱 화면에서 바로 백업 추가 (서버·앱·이름 채움)') : bad(`바로 추가 (${await page.inputValue('#job-project').catch(() => '?')})`);
  await page.click('#job-cancel');
  errs.length === 0 ? ok('콘솔·CSP 오류 없음') : bad(`콘솔 오류: ${errs.join(' | ')}`);
} finally {
  await browser.close();
}
process.exit(failed ? 1 : 0);
