'use strict';
// 보기 설정 화면: 계정 화면의 "화면" (테마·강조 색·배경·글꼴·글자 크기)과, 터미널 화면이 함께 쓰는 글꼴 고르기.
// 값은 theme.js(window.douveView)가 이 브라우저에 저장하고 적용한다.

const FONT_UI = ['Pretendard', 'Noto Sans KR', 'Spoqa Han Sans Neo', 'IBM Plex Sans KR', 'SUIT', 'Nanum Gothic', 'Inter', 'Segoe UI', 'Roboto'];
const FONT_MONO = ['D2Coding', 'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'Source Code Pro', 'IBM Plex Mono', 'Hack',
  'Ubuntu Mono', 'Consolas', 'Menlo', 'SF Mono', 'Noto Sans Mono'];

function vEl(tag, attrs = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  e.append(...children);
  return e;
}

// 이 기기에 그 글꼴이 있는가 (웹 글꼴은 CSP로 받지 않으므로 설치된 것만 쓸 수 있다): 기본 글꼴 둘과 폭을 비교
const fontCanvas = document.createElement('canvas').getContext('2d');
function fontInstalled(name) {
  const sample = 'mmmmmmmmmmlli1WW가나다 0O';
  return ['monospace', 'serif', 'sans-serif'].some((base) => {
    fontCanvas.font = `16px ${base}`;
    const w0 = fontCanvas.measureText(sample).width;
    fontCanvas.font = `16px "${name}", ${base}`;
    return fontCanvas.measureText(sample).width !== w0;
  });
}

// 글꼴 고르기: 목록(설치 여부 표시) + 직접 입력. onChange(이름 또는 '')
function fontPicker(id, list, current, defaultLabel, onChange) {
  const sel = vEl('select', { id });
  const custom = vEl('input', { id: `${id}-custom`, placeholder: '글꼴 이름 (이 기기에 설치된 것)', autocomplete: 'off', maxlength: '60' });
  const opt = (value, text) => Object.assign(vEl('option', { value, text }), { selected: value === current });
  const known = list.filter((f) => fontInstalled(f));
  const missing = list.filter((f) => !known.includes(f));
  sel.append(opt('', defaultLabel), ...known.map((f) => Object.assign(opt(f, f), { 'data-no-i18n': '' })));
  if (missing.length) {
    const g = vEl('optgroup', { label: window.t ? window.t('이 기기에 없음') : '이 기기에 없음' });
    g.append(...missing.map((f) => { const o = opt(f, f); o.disabled = f !== current; return o; }));
    sel.append(g);
  }
  sel.append(opt('__custom', '직접 입력…'));
  if (current && !list.includes(current)) { sel.value = '__custom'; custom.value = current; }
  custom.hidden = sel.value !== '__custom';
  const fire = () => {
    const v = sel.value === '__custom' ? window.douveView.cleanFont(custom.value) : sel.value;
    custom.classList.toggle('invalid', sel.value === '__custom' && custom.value.trim() !== '' && (!v || !fontInstalled(v)));
    onChange(v);
  };
  sel.addEventListener('change', () => { custom.hidden = sel.value !== '__custom'; if (!custom.hidden) custom.focus(); fire(); });
  custom.addEventListener('input', fire);
  return vEl('div', { class: 'stack tight' }, [sel, custom]);
}

const THEME_TEXT = { auto: '기기 설정 따라', light: '밝게', dark: '어둡게', black: '검정 (OLED)', paper: '종이 (따뜻한 밝은 색)' };
const ACCENT_TEXT = { auto: '자동 (유리 배경이면 검정)', ink: '검정', blue: '파랑', green: '초록', purple: '보라', orange: '주황', pink: '분홍', teal: '청록' };
const SIZE_TEXT = { small: '작게', normal: '보통', large: '크게', xlarge: '아주 크게' };

// 계정 화면 "화면" 칸
function renderViewSettings(box) {
  const V = window.douveView;
  const cur = V.read();
  const field = (label, control) => vEl('label', { class: 'field' }, [vEl('span', { text: label }), control]);
  const select = (id, values, texts, value, key) => {
    const s = vEl('select', { id });
    s.append(...values.map((v) => Object.assign(vEl('option', { value: v, text: texts[v] }), { selected: v === value })));
    s.addEventListener('change', () => V.save({ [key]: s.value }));
    return s;
  };
  const swatches = vEl('div', { class: 'swatches', role: 'radiogroup', id: 'view-accent' });
  for (const a of V.ACCENTS) {
    const b = vEl('button', { type: 'button', class: `swatch swatch-${a}`, role: 'radio', title: ACCENT_TEXT[a], 'aria-label': ACCENT_TEXT[a], 'data-accent': a });
    b.setAttribute('aria-checked', String(a === cur.accent));
    b.addEventListener('click', () => {
      V.save({ accent: a, accentSet: a !== 'auto' });
      for (const x of swatches.children) x.setAttribute('aria-checked', String(x.dataset.accent === a));
    });
    swatches.append(b);
  }
  const reset = vEl('button', { type: 'button', class: 'small', text: '기본값으로', id: 'view-reset' });
  reset.addEventListener('click', () => {
    V.save({ theme: 'auto', accent: 'auto', accentSet: false, size: 'normal', font: '', mono: '', bg: 'fog', blobs: true });
    renderViewSettings(box);
  });
  box.replaceChildren(vEl('div', { class: 'card stack view-settings' }, [
    field('테마', select('view-theme', V.THEMES, THEME_TEXT, cur.theme, 'theme')),
    vEl('div', { class: 'field' }, [vEl('span', { text: '강조 색' }), swatches]),
    // 배경 고르기는 app.js(위 경로 줄의 "배경" 창과 같은 것)
    ...(typeof bgPicker === 'function' ? [vEl('div', { class: 'field view-bg' }, [vEl('span', { text: '배경' }), bgPicker(),
      vEl('span', { class: 'meta', text: '메뉴가 있는 화면의 바탕입니다. 색 번짐을 끄면 흐림도 꺼져 가벼워집니다. 종이 테마에서는 쓰지 않습니다.' })])] : []),
    field('글자 크기', select('view-size', V.SIZES, SIZE_TEXT, cur.size, 'size')),
    vEl('div', { class: 'field' }, [vEl('span', { text: '글꼴' }),
      fontPicker('view-font', FONT_UI, cur.font, '기본 (Pretendard·시스템 글꼴)', (f) => V.save({ font: f }))]),
    vEl('div', { class: 'field' }, [vEl('span', { text: '고정폭 글꼴 (코드·터미널 기본)' }),
      fontPicker('view-mono', FONT_MONO, cur.mono, '기본 (시스템 고정폭)', (f) => V.save({ mono: f }))]),
    vEl('p', { class: 'meta', text: '이 브라우저에만 저장됩니다. 글꼴은 이 기기에 설치된 것만 쓸 수 있습니다.' }),
    vEl('div', { class: 'row end' }, [reset]),
  ]));
}

document.addEventListener('DOMContentLoaded', () => {
  const box = document.getElementById('view-settings');
  if (box) renderViewSettings(box);
});
