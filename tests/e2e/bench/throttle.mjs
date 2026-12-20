// 느린 서버 사이 링크 흉내: listen 포트로 받은 TCP를 target 포트로 넘기며 방향마다 초당 rate바이트로 줄인다.
// 사용: node throttle.mjs <listen> <target> <rate>
import net from 'node:net';

const [listen, target, rate] = process.argv.slice(2).map(Number);
function pipe(from, to) {
  from.on('data', (d) => {
    if (!to.write(d)) from.pause();
    from.pause();
    setTimeout(() => { if (to.writableNeedDrain) to.once('drain', () => from.resume()); else from.resume(); }, (d.length / rate) * 1000);
  });
  from.on('end', () => to.end());
  from.on('error', () => to.destroy());
}
net.createServer((c) => {
  const up = net.connect(target, '127.0.0.1');
  c.setNoDelay(true); up.setNoDelay(true);
  pipe(c, up); pipe(up, c);
  up.on('error', () => c.destroy());
}).listen(listen, '127.0.0.1');
