// 웹 터미널·파일 전송 속도 재기 (브라우저 대신 Node가 같은 WebSocket 메시지를 주고받는다).
// tests/e2e/bench_term_files.sh가 Hub·Agent를 띄우고 부른다. 결과는 JSON 한 줄씩.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import net from 'node:net';

const { BASE, COOKIE, NODE, ME, KEY, SOFTKEY, BIGFILE, HUB_PID, AGENT_PID } = process.env;
const node = Number(NODE);
const hdr = { Cookie: COOKIE, Origin: BASE };

async function post(path, body) {
  const r = await fetch(BASE + path, { method: 'POST', headers: { ...hdr, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const j = await r.json();
  if (j.error) throw new Error(`${path}: ${j.error}`);
  return j;
}
function sign(opts) {
  return JSON.parse(execFileSync('python3', [SOFTKEY, 'sign', KEY, BASE, 'localhost'], { input: JSON.stringify(opts) }).toString());
}
async function ticket(optsPath, ticketPath, body) {
  const o = await post(optsPath, body);
  const { ticket: tk } = await post(ticketPath, { pending: o.pending, credential: sign(o) });
  return tk;
}
function open(path, tk) {
  const ws = new WebSocket(`${BASE.replace('http', 'ws')}${path}?ticket=${encodeURIComponent(tk)}`, { headers: hdr });
  return ws;
}
// Hub·Agent가 쓴 CPU 시간 (초)
function cpu(pid) {
  const f = readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
  return (Number(f[11]) + Number(f[12])) / 100;
}
function cpus() { return { hub: cpu(HUB_PID), agent: cpu(AGENT_PID) }; }
const used = (a, b) => ({ hub_cpu: +(b.hub - a.hub).toFixed(2), agent_cpu: +(b.agent - a.agent).toFixed(2) });
const out = (o) => console.log(JSON.stringify(o));
const mbps = (bytes, ms) => +(bytes / 1048576 / (ms / 1000)).toFixed(1);

async function download(path, label, limit = 0) {
  const tk = await ticket('/api/files/options', '/api/files/ticket', { node_id: node, user: ME, op: 'get', path });
  const c0 = cpus();
  const t0 = performance.now();
  const ws = open('/api/files/ws', tk);
  let got = 0;
  const h = createHash('sha256');
  const done = await new Promise((res, rej) => {
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.t === 'data') {
        const b = Buffer.from(m.d, 'base64'); got += b.length; h.update(b);
        if (limit && got >= limit) { ws.onclose = null; ws.close(); res({ partial: true }); }
      }
      else if (m.t === 'done') res(m);
      else if (m.t === 'error') rej(new Error(m.error));
    };
    ws.onclose = () => rej(new Error('끊김'));
  });
  const ms = performance.now() - t0;
  const r = { test: label, bytes: got, ms: Math.round(ms), mb_s: mbps(got, ms), ok: done.partial || done.sha256 === h.digest('hex'), ...used(c0, cpus()) };
  if (label) out(r);
  return r;
}

async function upload(size, path, label, win = 2 << 20, chunk = 192 << 10) {
  const buf = randomBytes(size);
  const sha = createHash('sha256').update(buf).digest('hex');
  const tk = await ticket('/api/files/options', '/api/files/ticket', { node_id: node, user: ME, op: 'put', path, size, sha256: sha });
  const c0 = cpus();
  const t0 = performance.now();
  const ws = open('/api/files/ws', tk);
  const done = await new Promise((res, rej) => {
    let sent = 0, acked = 0, ended = false;
    const pump = () => {
      while (sent < size && sent - acked < win) {
        const end = Math.min(sent + chunk, size);
        ws.send(JSON.stringify({ t: 'chunk', d: buf.subarray(sent, end).toString('base64') }));
        sent = end;
      }
      if (sent === size && !ended) { ended = true; ws.send(JSON.stringify({ t: 'end' })); }
    };
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.t === 'ready') pump();
      else if (m.t === 'ack') { acked = m.n; pump(); }
      else if (m.t === 'done') res(m);
      else if (m.t === 'error') rej(new Error(m.error));
    };
    ws.onclose = () => rej(new Error('끊김'));
  });
  const ms = performance.now() - t0;
  const r = { test: label, bytes: size, ms: Math.round(ms), mb_s: mbps(size, ms), ok: done.sha256 === sha, ...used(c0, cpus()) };
  if (label) out(r);
  return r;
}

async function terminal() {
  const t0 = performance.now();
  const tk = await ticket('/api/terminal/options', '/api/terminal/ticket', { node_id: node, user: ME, cols: 200, rows: 50 });
  const ws = open('/api/terminal/ws', tk);
  let buf = '';
  let waiter = null;
  const wait = (pred) => new Promise((res) => { waiter = () => { if (pred(buf)) { waiter = null; res(); } }; waiter(); });
  let outBytes = 0;
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.t === 'out') { const s = Buffer.from(m.d, 'base64'); outBytes += s.length; buf += s.toString('latin1'); if (buf.length > 64 << 10) buf = buf.slice(-4096); }
    if (m.t === 'opened') buf += '\u0000OPENED';
    if (waiter) waiter();
  };
  const send = (s) => ws.send(JSON.stringify({ t: 'in', d: Buffer.from(s).toString('base64') }));
  await wait((b) => b.includes('\u0000OPENED'));
  send('export PS1="P> "; stty -ixon\r');
  await wait((b) => b.endsWith('P> '));
  out({ test: '터미널 열기 (서명 포함)', ms: Math.round(performance.now() - t0) });
  // 글자 하나 치고 화면에 보일 때까지 (에코)
  const lat = [];
  for (let i = 0; i < 300; i++) {
    const ch = String.fromCharCode(97 + (i % 26));
    buf = '';
    const s = performance.now();
    send(ch);
    await wait((b) => b.includes(ch));
    lat.push(performance.now() - s);
  }
  send('\u0015');
  lat.sort((a, b) => a - b);
  const q = (p) => +lat[Math.floor(lat.length * p)].toFixed(2);
  out({ test: '글자 에코 (300번)', p50_ms: q(0.5), p90_ms: q(0.9), p99_ms: q(0.99), max_ms: +lat[lat.length - 1].toFixed(2) });
  // 많은 출력 (30MB 랜덤 → base64 줄)
  for (const [label, cmd] of [['출력 많이 (base64 40MB)', 'head -c 30000000 /dev/urandom | base64 -w 160'], ['출력 많이 (seq 300만 줄)', 'seq 1 3000000']]) {
    buf = '';
    const b0 = outBytes;
    const c0 = cpus();
    const s = performance.now();
    send(`${cmd}; echo END-$((40+2))\r`);
    await wait((b) => b.includes('END-42'));
    const ms = performance.now() - s;
    out({ test: label, bytes: outBytes - b0, ms: Math.round(ms), mb_s: mbps(outBytes - b0, ms), ...used(c0, cpus()) });
    // 출력 중에 친 글자가 얼마나 늦게 보이나
  }
  // 출력이 쏟아지는 중 Ctrl+C가 먹는 데 걸리는 시간
  buf = '';
  send('yes douve-flood\r');
  await wait((b) => b.includes('douve-flood\r\ndouve-flood'));
  await new Promise((r) => setTimeout(r, 500));
  const sc = performance.now();
  send('\u0003');
  buf = '';
  send('echo STOP-$((1+1))\r');
  await wait((b) => b.includes('STOP-2'));
  out({ test: '쏟아지는 출력 중 Ctrl+C 후 프롬프트', ms: Math.round(performance.now() - sc) });
  ws.send(JSON.stringify({ t: 'close' }));
}

// 느린 브라우저 흉내: 내려받기를 초당 약 rate바이트로만 읽는다 (휴대폰·느린 회선)
async function slowDownload(path, rate) {
  const tk = await ticket('/api/files/options', '/api/files/ticket', { node_id: node, user: ME, op: 'get', path });
  const u = new URL(BASE);
  const sock = net.connect(Number(u.port), u.hostname);
  sock.setNoDelay(true);
  sock.write(`GET /api/files/ws?ticket=${encodeURIComponent(tk)} HTTP/1.1\r\nHost: ${u.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
    `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\nCookie: ${COOKIE}\r\nOrigin: ${BASE}\r\n\r\n`);
  let got = 0;
  sock.on('data', (d) => {
    got += d.length;
    sock.pause();
    setTimeout(() => sock.resume(), (d.length / rate) * 1000);
  });
  sock.on('error', () => {});
  return { stop: () => sock.destroy(), got: () => got };
}

// 같은 서버에서 파일을 느리게 내려받는 동안 터미널 글자 에코
async function echoDuringSlowDownload() {
  const tk = await ticket('/api/terminal/options', '/api/terminal/ticket', { node_id: node, user: ME, cols: 80, rows: 24 });
  const ws = open('/api/terminal/ws', tk);
  let buf = '';
  let waiter = null;
  const wait = (pred, ms = 15000) => new Promise((res) => {
    const t = setTimeout(() => { waiter = null; res(false); }, ms);
    waiter = () => { if (pred(buf)) { clearTimeout(t); waiter = null; res(true); } };
    waiter();
  });
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.t === 'out') buf += Buffer.from(m.d, 'base64').toString('latin1');
    if (m.t === 'opened') buf += '\u0000OPENED';
    if (waiter) waiter();
  };
  const send = (x) => ws.send(JSON.stringify({ t: 'in', d: Buffer.from(x).toString('base64') }));
  await wait((b) => b.includes('\u0000OPENED'));
  send('export PS1="P> "\r');
  await wait((b) => b.endsWith('P> '));
  const dl = await slowDownload(BIGFILE, 1 << 20);
  await new Promise((r) => setTimeout(r, 3000));
  const lat = [];
  let lost = 0;
  for (let i = 0; i < 20; i++) {
    const ch = String.fromCharCode(97 + i);
    buf = '';
    const st = performance.now();
    send(ch);
    if (!(await wait((b) => b.includes(ch)))) lost++;
    lat.push(performance.now() - st);
    await new Promise((r) => setTimeout(r, 200));
  }
  dl.stop();
  lat.sort((a, b) => a - b);
  out({ test: '느린 내려받기(1MB/s) 중 같은 서버 터미널 에코', p50_ms: Math.round(lat[10]), max_ms: Math.round(lat[19]), timeouts: lost, downloaded: dl.got() });
  ws.send(JSON.stringify({ t: 'close' }));
}

// 같은 서버로 파일을 올리는 동안 터미널 글자 에코 (LINK_RATE로 Hub–Agent 링크를 줄여 재면 차이가 보인다)
async function echoDuringTransfer(kind) {
  const tk = await ticket('/api/terminal/options', '/api/terminal/ticket', { node_id: node, user: ME, cols: 80, rows: 24 });
  const ws = open('/api/terminal/ws', tk);
  let buf = '';
  let waiter = null;
  const wait = (pred, ms = 15000) => new Promise((res) => {
    const t = setTimeout(() => { waiter = null; res(false); }, ms);
    waiter = () => { if (pred(buf)) { clearTimeout(t); waiter = null; res(true); } };
    waiter();
  });
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.t === 'out') buf += Buffer.from(m.d, 'base64').toString('latin1');
    if (m.t === 'opened') buf += '\u0000OPENED';
    if (waiter) waiter();
  };
  const send = (x) => ws.send(JSON.stringify({ t: 'in', d: Buffer.from(x).toString('base64') }));
  await wait((b) => b.includes('\u0000OPENED'));
  send('export PS1="P> "\r');
  await wait((b) => b.endsWith('P> '));
  const rate = Number(process.env.LINK_RATE || 0);
  const size = rate ? Math.min(50 << 20, rate * 20) : 50 << 20; // 링크로 20초쯤
  // 기준: 올리기 없이
  const measure = async (n) => {
    const lat = []; let lost = 0;
    for (let i = 0; i < n; i++) {
      const ch = String.fromCharCode(97 + (i % 26));
      buf = '';
      const st = performance.now();
      send(ch);
      if (!(await wait((b) => b.includes(ch)))) lost++;
      lat.push(performance.now() - st);
      await new Promise((r) => setTimeout(r, 200));
    }
    lat.sort((a, b) => a - b);
    return { p50_ms: Math.round(lat[n >> 1]), max_ms: Math.round(lat[n - 1]), timeouts: lost };
  };
  const base = await measure(10);
  let upDone = false;
  const up = (kind === 'up' ? upload(size, `bench-up-${Date.now()}.bin`, '') : download(BIGFILE, '', size)).then((r) => { upDone = true; return r; });
  await new Promise((r) => setTimeout(r, 1000));
  const during = await measure(20);
  const r = await up;
  out({ test: `${kind === 'up' ? '올리기' : '내려받기'}(${size >> 20}MB) 중 같은 서버 터미널 에코`, link_kb_s: rate ? rate >> 10 : 'local', idle: base, during,
    mb_s: r.mb_s, ok: r.ok, still_running_at_end: !upDone });
  ws.send(JSON.stringify({ t: 'close' }));
}

// 브라우저가 보내는 WebSocket 텍스트 프레임 (마스크 필수)
function wsFrame(text) {
  const p = Buffer.from(text);
  const head = p.length < 126 ? Buffer.from([0x81, 0x80 | p.length])
    : Buffer.concat([Buffer.from([0x81, 0x80 | 126]), Buffer.from([p.length >> 8, p.length & 255])]);
  const mask = randomBytes(4);
  return Buffer.concat([head, mask, Buffer.from(p.map((b, i) => b ^ mask[i % 4]))]);
}

// 느린 브라우저의 터미널(초당 rate바이트만 읽음)에서 출력을 쏟아내는 동안, 같은 서버의 다른 터미널 글자 에코
async function echoDuringSlowTerminal(rate) {
  const tkA = await ticket('/api/terminal/options', '/api/terminal/ticket', { node_id: node, user: ME, cols: 80, rows: 24 });
  const u = new URL(BASE);
  const sock = net.connect(Number(u.port), u.hostname);
  sock.write(`GET /api/terminal/ws?ticket=${encodeURIComponent(tkA)} HTTP/1.1\r\nHost: ${u.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
    `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\nCookie: ${COOKIE}\r\nOrigin: ${BASE}\r\n\r\n`);
  let got = 0;
  let head = '';
  sock.on('data', (d) => {
    if (got < 4096) head += d.toString('latin1');
    got += d.length;
    sock.pause();
    setTimeout(() => sock.resume(), (d.length / rate) * 1000);
  });
  sock.on('error', () => {});
  for (let i = 0; i < 50 && !head.includes('opened'); i++) await new Promise((r) => setTimeout(r, 100));
  sock.write(wsFrame(JSON.stringify({ t: 'in', d: Buffer.from('yes douve-slow-flood\r').toString('base64') })));

  const tk = await ticket('/api/terminal/options', '/api/terminal/ticket', { node_id: node, user: ME, cols: 80, rows: 24 });
  const ws = open('/api/terminal/ws', tk);
  let buf = '';
  let waiter = null;
  const wait = (pred, ms = 15000) => new Promise((res) => {
    const t = setTimeout(() => { waiter = null; res(false); }, ms);
    waiter = () => { if (pred(buf)) { clearTimeout(t); waiter = null; res(true); } };
    waiter();
  });
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.t === 'out') buf += Buffer.from(m.d, 'base64').toString('latin1');
    if (m.t === 'opened') buf += '\u0000OPENED';
    if (waiter) waiter();
  };
  const send = (x) => ws.send(JSON.stringify({ t: 'in', d: Buffer.from(x).toString('base64') }));
  await wait((b) => b.includes('\u0000OPENED'));
  send('export PS1="P> "\r');
  await wait((b) => b.endsWith('P> '));
  await new Promise((r) => setTimeout(r, 3000));
  const c0 = cpus();
  const lat = [];
  let lost = 0;
  for (let i = 0; i < 20; i++) {
    const ch = String.fromCharCode(97 + i);
    buf = '';
    const st = performance.now();
    send(ch);
    if (!(await wait((b) => b.includes(ch)))) lost++;
    lat.push(performance.now() - st);
    await new Promise((r) => setTimeout(r, 200));
  }
  const used0 = used(c0, cpus());
  lat.sort((a, b) => a - b);
  let rss = 0;
  try { rss = Number(readFileSync(`/proc/${HUB_PID}/status`, 'utf8').match(/VmRSS:\s+(\d+)/)[1]) >> 10; } catch {}
  out({ test: `느린 터미널(${rate >> 10}KB/s)에 출력이 쏟아지는 중 다른 터미널 에코`, p50_ms: Math.round(lat[10]), max_ms: Math.round(lat[19]),
    timeouts: lost, slow_got: got, hub_rss_mb: rss, ...used0 });
  sock.destroy();
  ws.send(JSON.stringify({ t: 'close' }));
}

const which = process.argv[2] || 'all';
if (which === 'slowterm') await echoDuringSlowTerminal(100 << 10);
if (which === 'slow') await echoDuringSlowDownload();
if (which === 'upterm') await echoDuringTransfer('up');
if (which === 'downterm') await echoDuringTransfer('down');
if (which === 'all' || which === 'term') await terminal();
if (which === 'all' || which === 'files') {
  await download(BIGFILE, '내려받기 100MB');
  await upload(50 << 20, `bench-up-${Date.now()}.bin`, '올리기 50MB');
}
process.exit(0);
