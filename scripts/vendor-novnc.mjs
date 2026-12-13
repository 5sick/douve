// noVNC(브라우저 VNC 클라이언트, MPL-2.0)를 web/novnc.js 파일 하나로 묶는다. 빌드 도구 없이 모듈을 이어 붙이기만 한다.
//
//   npm pack @novnc/novnc@<버전>  &&  tar xzf novnc-novnc-<버전>.tgz      (다른 폴더에서)
//   node scripts/vendor-novnc.mjs <푼 폴더>/package web/novnc.js
//
// 패키지의 lib/(CommonJS)를 경로 → 함수 표로 감싸고, lib/rfb.js의 기본 내보내기를 window.NoVNC로 둔다.
// 원본 코드는 고치지 않는다 (MPL-2.0: 원본은 https://github.com/novnc/noVNC 의 같은 버전).
import fs from 'node:fs';
import path from 'node:path';

const [pkgDir, outFile] = process.argv.slice(2);
if (!pkgDir || !outFile) { console.error('사용: node scripts/vendor-novnc.mjs <package 폴더> <출력 파일>'); process.exit(1); }
const version = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')).version;

const mods = new Map(); // 패키지 기준 경로 → 소스
const pending = ['lib/rfb.js'];
while (pending.length) {
  const rel = pending.pop();
  if (mods.has(rel)) continue;
  const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
  mods.set(rel, src);
  for (const m of src.matchAll(/require\("([^"]+)"\)/g)) {
    if (!m[1].startsWith('.')) throw new Error(`${rel}: 바깥 모듈 ${m[1]}`);
    const dep = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1]));
    if (dep.startsWith('..')) throw new Error(`${rel}: 패키지 밖 경로 ${m[1]}`);
    pending.push(dep);
  }
}

let out = `/*! noVNC ${version} — https://github.com/novnc/noVNC (MPL-2.0; 일부 파일은 BSD·MIT, 원본 저장소의 LICENSE.txt 참고)
 * Copyright (C) The noVNC Authors. 원본 lib/ 모듈 ${mods.size}개를 고치지 않고 이어 붙였다 (scripts/vendor-novnc.mjs). */
(function () {
'use strict';
var defs = {};
var cache = {};
function dirname(p) { var i = p.lastIndexOf('/'); return i < 0 ? '' : p.slice(0, i); }
function resolve(from, to) {
  var parts = (dirname(from) ? dirname(from).split('/') : []).concat(to.split('/')), out = [];
  for (var i = 0; i < parts.length; i++) {
    if (parts[i] === '.' || parts[i] === '') continue;
    if (parts[i] === '..') out.pop(); else out.push(parts[i]);
  }
  return out.join('/');
}
function load(name) {
  if (cache[name]) return cache[name].exports;
  if (!defs[name]) throw new Error('noVNC 모듈 없음: ' + name);
  var module = cache[name] = { exports: {} };
  defs[name](module, module.exports, function (to) { return load(resolve(name, to)); });
  return module.exports;
}
`;
for (const [rel, src] of [...mods].sort((a, b) => a[0].localeCompare(b[0]))) {
  out += `defs[${JSON.stringify(rel)}] = function (module, exports, require) {\n${src}\n};\n`;
}
out += `window.NoVNC = load('lib/rfb.js').default;\n})();\n`;
fs.writeFileSync(outFile, out);
console.log(`${outFile}: noVNC ${version}, 모듈 ${mods.size}개, ${(out.length / 1024).toFixed(0)}KB`);
