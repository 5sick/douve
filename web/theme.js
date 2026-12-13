'use strict';
// 화면 보기 설정 (테마·강조 색·글꼴·글자 크기). 이 브라우저에 저장하고(기기마다 설치된 글꼴이 다르다),
// 그리기 전에 적용하려고 <head>에서 바로 읽는다. 저장소를 쓸 수 없으면 기본값으로 그린다.
(function () {
  const KEY = 'douve.view';
  const THEMES = ['auto', 'light', 'dark', 'black', 'paper'];
  const ACCENTS = ['blue', 'green', 'purple', 'orange', 'pink', 'teal'];
  const SIZES = ['small', 'normal', 'large', 'xlarge'];

  // 글꼴 이름: 글자·숫자·공백·-_만 (CSS에 그대로 넣으므로)
  const cleanFont = (f) => (typeof f === 'string' && /^[\p{L}\p{N} _-]{1,60}$/u.test(f.trim()) ? f.trim() : '');

  function read() {
    let v = {};
    try { v = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (_) { v = {}; }
    return {
      theme: THEMES.includes(v.theme) ? v.theme : 'auto',
      accent: ACCENTS.includes(v.accent) ? v.accent : 'blue',
      size: SIZES.includes(v.size) ? v.size : 'normal',
      font: cleanFont(v.font),
      mono: cleanFont(v.mono),
    };
  }

  function apply(v) {
    const d = document.documentElement;
    if (v.theme === 'auto') delete d.dataset.theme; else d.dataset.theme = v.theme;
    if (v.accent === 'blue') delete d.dataset.accent; else d.dataset.accent = v.accent;
    if (v.size === 'normal') delete d.dataset.size; else d.dataset.size = v.size;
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
    THEMES, ACCENTS, SIZES, cleanFont, read, dark,
    save(v) {
      const next = { ...read(), ...v };
      next.font = cleanFont(next.font);
      next.mono = cleanFont(next.mono);
      try { localStorage.setItem(KEY, JSON.stringify(next)); } catch (_) { /* 저장 못 해도 이번 화면에는 적용 */ }
      apply(next);
      window.dispatchEvent(new CustomEvent('douve-view', { detail: next }));
      return next;
    },
  };
  apply(read());
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => window.dispatchEvent(new CustomEvent('douve-view', { detail: read() })));
})();
