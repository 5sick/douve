'use strict';
// 화면 보기 설정 (테마·강조 색·글꼴·글자 크기·배경). 이 브라우저에 저장하고(기기마다 설치된 글꼴이 다르다),
// 그리기 전에 적용하려고 <head>에서 바로 읽는다. 저장소를 쓸 수 없으면 기본값으로 그린다.
(function () {
  const KEY = 'douve.view';
  const THEMES = ['auto', 'light', 'dark', 'black', 'paper'];
  // auto: 고르지 않음 — 유리 배경이면 검정, 아니면 파랑 (style.css). ink: 검정
  const ACCENTS = ['auto', 'ink', 'blue', 'green', 'purple', 'orange', 'pink', 'teal'];
  const SIZES = ['small', 'normal', 'large', 'xlarge'];
  // 배경: 메뉴가 있는 화면 뒤의 색. none이면 예전처럼 단색에 유리도 없다 (터미널·원격 화면은 늘 단색)
  const BGS = ['fog', 'sky', 'lilac', 'peach', 'none'];

  // 글꼴 이름: 글자·숫자·공백·-_만 (CSS에 그대로 넣으므로)
  const cleanFont = (f) => (typeof f === 'string' && /^[\p{L}\p{N} _-]{1,60}$/u.test(f.trim()) ? f.trim() : '');

  function read() {
    let v = {};
    try { v = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (_) { v = {}; }
    return {
      theme: THEMES.includes(v.theme) ? v.theme : 'auto',
      // 예전 판은 고르지 않아도 'blue'를 저장했다: 직접 고른 표시(accentSet)가 없으면 자동으로 본다
      accent: ACCENTS.includes(v.accent) && !(v.accent === 'blue' && !v.accentSet) ? v.accent : 'auto',
      accentSet: v.accentSet === true,
      size: SIZES.includes(v.size) ? v.size : 'normal',
      font: cleanFont(v.font),
      mono: cleanFont(v.mono),
      bg: BGS.includes(v.bg) ? v.bg : 'fog',
      blobs: v.blobs !== false, // 색 번짐. 끄면 흐림(유리)도 꺼져 가벼워진다
    };
  }

  function apply(v) {
    const d = document.documentElement;
    if (v.theme === 'auto') delete d.dataset.theme; else d.dataset.theme = v.theme;
    if (v.accent === 'blue') delete d.dataset.accent; else d.dataset.accent = v.accent;
    if (v.size === 'normal') delete d.dataset.size; else d.dataset.size = v.size;
    d.dataset.bg = v.bg;
    if (v.blobs) delete d.dataset.blobs; else d.dataset.blobs = 'off';
    // CSP상 style 속성 대신 CSSOM
    d.style.setProperty('--font-ui', v.font ? `"${v.font}", var(--font-ui-default)` : 'var(--font-ui-default)');
    d.style.setProperty('--font-mono', v.mono ? `"${v.mono}", var(--font-mono-default)` : 'var(--font-mono-default)');
  }

  // 지금 실제로 어두운 테마인가 (자동이면 기기 설정)
  function dark() {
    const t = read().theme;
    return t === 'dark' || t === 'black' || (t === 'auto' && matchMedia('(prefers-color-scheme: dark)').matches);
  }

  window.douveView = {
    THEMES, ACCENTS, SIZES, BGS, cleanFont, read, dark,
    save(v) {
      const next = { ...read(), ...v };
      next.font = cleanFont(next.font);
      next.mono = cleanFont(next.mono);
      next.blobs = next.blobs !== false;
      try { localStorage.setItem(KEY, JSON.stringify(next)); } catch (_) { /* 저장 못 해도 이번 화면에는 적용 */ }
      apply(next);
      window.dispatchEvent(new CustomEvent('douve-view', { detail: next }));
      return next;
    },
  };
  apply(read());
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => window.dispatchEvent(new CustomEvent('douve-view', { detail: read() })));
})();
