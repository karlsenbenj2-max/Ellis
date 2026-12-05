/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 The Ellis authors */
/* scanview.js: Ellis "Threat scan in progress" screen (SPEC v1.2).
 *
 * Standalone, no dependencies, no network. Exposes a global `ScanView`:
 *   ScanView.mount(hostEl, {api, onViewResults, onClose, sheetUrl})
 *   ScanView.onEvent(evt)      scan_start | scan_stage | scan_progress | scan_paused | scan_done
 *   ScanView.show() / ScanView.hide()
 *   ScanView.setTheme('modern' | 'legacy')
 *   ScanView.getState()        read-only snapshot, for tests
 * Every class name and CSS variable starts with `sv-`.
 *
 * The "code Pixel" is Pixel the gatekeeper (Ellis's own buddy) drawn
 * as green 0/1 glyphs. The silhouette is sampled from frame 0 of buddy-frames.png. If the image
 * can't be read (a file:// page taints the canvas), a built-in copy of the same frame-0 mask is used.
 */
(function (global) {
  'use strict';

  /* ------------------------------------------------------------------ constants */
  const CSS_W = 260, CSS_H = 190;      // canvas size in CSS px
  const CELL = 9;                      // glyph cell, CSS px
  const FONT_PX = 10.5;                // glyph size, CSS px
  const FPS = 30;
  const FRAME_W = 104, FRAME_H = 70;   // one frame of buddy-frames.png
  const SWEEP_S = 1.1;                 // done-clean sweep duration
  const BASE_A = 0.58;                 // steady body glyph alpha while raining
  const OUT_A = 0.17;                  // max alpha of rain outside the silhouette (spec: <= 0.18)
  const MONO = '"Cascadia Mono", "Cascadia Code", Consolas, "Courier New", monospace';

  /* Frame 0 of buddy-frames.png, cropped to its bounding box (48x70): run-length rows,
     '#' body, 'o' dark opaque (eyes, gate), '.' transparent; "*n" repeats a row. */
  const FALLBACK_RLE =
    '22.12#14.*2|22.10#16.*2|22.6#20.*2|22.2#24.*6|4.8#8.8#8.8#4.*8|4.40#4.*12|4.10#2o16#2o10#4.*2|4.8#4o14#4o10#4.*4|4.40#4.*6|20#6o22#*2|18#2o2#2o2#2o20#*4|48#*2|18#2o2#2o2#2o20#*2|4.40#4.*12|8.10#12.10#8.*4';

  const reducedMq = global.matchMedia ? global.matchMedia('(prefers-reduced-motion: reduce)') : null;
  const isReduced = () => !!(reducedMq && reducedMq.matches);
  const rand = (a, b) => a + Math.random() * (b - a);
  const nf = (global.Intl && Intl.NumberFormat) ? new Intl.NumberFormat() : null;
  const fmtN = (n) => (nf ? nf.format(n) : String(n));
  const isNum = (v) => typeof v === 'number' && isFinite(v);

  function fmtDur(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    return h + ':' + String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }
  function plural(n, word) { return fmtN(n) + ' ' + word + (n === 1 ? '' : 's'); }
  function shortPath(p, max) {
    p = String(p || '');
    if (p.length <= max) return p;
    const cut = p.length - (max - 1);
    const slash = p.indexOf('\\', cut);                 // prefer cutting at a folder boundary
    return '…' + (slash > 0 && slash < cut + 16 ? p.slice(slash) : p.slice(cut));
  }

  /* ------------------------------------------------------------------ silhouette mask */
  function parseFallback() {
    const rows = [];
    for (const part of FALLBACK_RLE.split('|')) {
      const bits = part.split('*');
      let line = '';
      bits[0].replace(/(\d+)([.#o])/g, (_, n, ch) => { line += ch.repeat(+n); return ''; });
      const rep = bits[1] ? +bits[1] : 1;
      for (let i = 0; i < rep; i++) rows.push(line);
    }
    const w = rows[0].length, h = rows.length, cls = new Uint8Array(w * h);
    rows.forEach((line, y) => {
      for (let x = 0; x < w; x++) cls[y * w + x] = line[x] === '#' ? 1 : line[x] === 'o' ? 2 : 0;
    });
    return { w, h, cls };
  }

  // 0 = transparent, 1 = body (alpha > 128, luminance > 60), 2 = dark opaque (eyes)
  function classifyImage(img) {
    const c = document.createElement('canvas');
    c.width = FRAME_W; c.height = FRAME_H;
    const x = c.getContext('2d', { willReadFrequently: true });
    x.drawImage(img, 0, 0, FRAME_W, FRAME_H, 0, 0, FRAME_W, FRAME_H);
    const d = x.getImageData(0, 0, FRAME_W, FRAME_H).data;   // throws on a tainted canvas
    const cls = new Uint8Array(FRAME_W * FRAME_H);
    for (let i = 0, p = 0; i < cls.length; i++, p += 4) {
      if (d[p + 3] <= 128) continue;
      const lum = 0.299 * d[p] + 0.587 * d[p + 1] + 0.114 * d[p + 2];
      cls[i] = lum > 60 ? 1 : 2;
    }
    return cropToContent({ w: FRAME_W, h: FRAME_H, cls });
  }

  function cropToContent(src) {
    let x0 = src.w, y0 = src.h, x1 = -1, y1 = -1;
    for (let y = 0; y < src.h; y++) for (let x = 0; x < src.w; x++) {
      if (!src.cls[y * src.w + x]) continue;
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
    if (x1 < 0) return null;
    const w = x1 - x0 + 1, h = y1 - y0 + 1, cls = new Uint8Array(w * h);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) cls[y * w + x] = src.cls[(y + y0) * src.w + x + x0];
    return { w, h, cls };
  }

  // Area-sample the source into the cell grid, scaled to fill most of the canvas, centred.
  // Cell value: 0 outside, 1 body, 2 eye (kept empty so the eyes read as holes).
  function buildMask(src, cols, rows) {
    const cw = Math.max(4, Math.min(cols - 4, Math.floor((rows - 4) * src.w / src.h)));
    const s = src.w / cw;
    const ch = Math.round(src.h / s);
    const ox = Math.floor((cols - cw) / 2), oy = Math.floor((rows - ch) / 2);
    const mask = new Uint8Array(cols * rows);
    let body = 0;
    for (let cy = 0; cy < ch; cy++) for (let cx = 0; cx < cw; cx++) {
      const ax = Math.floor(cx * s), bx = Math.ceil((cx + 1) * s);
      const ay = Math.floor(cy * s), by = Math.ceil((cy + 1) * s);
      let n = 0, nb = 0, nd = 0;
      for (let y = ay; y < by && y < src.h; y++) for (let x = ax; x < bx && x < src.w; x++) {
        n++; const v = src.cls[y * src.w + x]; if (v === 1) nb++; else if (v === 2) nd++;
      }
      const gr = oy + cy, gc = ox + cx;
      if (!n || gr < 0 || gr >= rows || gc < 0 || gc >= cols) continue;
      const v = nd * 2 >= n ? 2 : nb * 2 >= n ? 1 : 0;
      mask[gr * cols + gc] = v;
      if (v === 1) body++;
    }
    return { mask, body };
  }

  /* ------------------------------------------------------------------ the code-Pixel canvas */
  const cv = {
    canvas: null, ctx: null, dpr: 1, cols: 0, rows: 0, cellPx: 0, spx: 0, xs: null, ys: null,
    atlas: null, backdrops: [null, null], src: null, mask: null, maskSource: 'none',
    bits: null, inten: null, head: null, drops: [], hasRain: false,
    mode: 'idle', tint: 0, sweepT: 0, sweepRow: -1, raf: 0, last: 0, inView: true, io: null,
  };

  function readColors() {
    const cs = view.root ? getComputedStyle(view.root) : null;
    const v = (name, fb) => (cs && cs.getPropertyValue(name).trim()) || fb;
    return [
      [v('--sv-code', '#3fd68a'), v('--sv-code-head', '#b6ffd6')],
      [v('--sv-code-alert', '#ff9b3d'), v('--sv-code-alert-head', '#ffe2c4')],
    ];
  }

  function setupCanvas() {
    const c = cv.canvas;
    cv.dpr = Math.max(1, Math.min(3, global.devicePixelRatio || 1));
    c.width = Math.round(CSS_W * cv.dpr);
    c.height = Math.round(CSS_H * cv.dpr);
    cv.ctx = c.getContext('2d');
    const cols = Math.floor(CSS_W / CELL), rows = Math.floor(CSS_H / CELL);
    if (cols !== cv.cols || rows !== cv.rows) {
      cv.cols = cols; cv.rows = rows;
      cv.bits = new Uint8Array(cols * rows);
      for (let i = 0; i < cv.bits.length; i++) cv.bits[i] = Math.random() < 0.5 ? 1 : 0;
      cv.inten = new Float32Array(cols * rows);
      cv.head = new Uint8Array(cols * rows);
      cv.hasRain = false;
    }
    cv.cellPx = CELL * cv.dpr;
    cv.spx = Math.ceil(cv.cellPx);
    const gx = (c.width - cols * cv.cellPx) / 2, gy = (c.height - rows * cv.cellPx) / 2;
    cv.xs = new Int32Array(cols); cv.ys = new Int32Array(rows);
    for (let i = 0; i < cols; i++) cv.xs[i] = Math.round(gx + i * cv.cellPx);
    for (let i = 0; i < rows; i++) cv.ys[i] = Math.round(gy + i * cv.cellPx);
    buildSprites();
    if (cv.src) applyMask(cv.src, cv.maskSource);
  }

  // Glyph sprites: rows = tint (green, amber); columns = body '0', body '1', head '0', head '1'.
  function buildSprites() {
    const spx = cv.spx, colors = readColors();
    const a = document.createElement('canvas');
    a.width = spx * 4; a.height = spx * 2;
    const x = a.getContext('2d');
    x.font = '500 ' + (FONT_PX * cv.dpr).toFixed(2) + 'px ' + MONO;
    x.textAlign = 'center'; x.textBaseline = 'middle';
    for (let t = 0; t < 2; t++) for (let k = 0; k < 2; k++) for (let b = 0; b < 2; b++) {
      x.fillStyle = colors[t][k];
      x.fillText(b ? '1' : '0', (k * 2 + b) * spx + spx / 2, t * spx + spx / 2 + cv.dpr * 0.5);
    }
    cv.atlas = a;
    cv.colors = colors;
    buildBackdrops();
  }

  // A very faint solid fill under the body cells, so the silhouette holds together between glyphs.
  function buildBackdrops() {
    if (!cv.mask || !cv.colors) return;
    for (let t = 0; t < 2; t++) {
      const b = document.createElement('canvas');
      b.width = cv.canvas.width; b.height = cv.canvas.height;
      const x = b.getContext('2d');
      x.fillStyle = cv.colors[t][0];
      const w = Math.ceil(cv.cellPx);
      for (let r = 0; r < cv.rows; r++) for (let c = 0; c < cv.cols; c++) {
        if (cv.mask[r * cv.cols + c] === 1) x.fillRect(cv.xs[c], cv.ys[r], w, w);
      }
      cv.backdrops[t] = b;
    }
  }

  function applyMask(src, source) {
    const m = buildMask(src, cv.cols, cv.rows);
    if (m.body < 40) return false;
    cv.src = src; cv.mask = m.mask; cv.maskSource = source;
    cv.colBody = new Uint8Array(cv.cols);
    for (let i = 0; i < m.mask.length; i++) if (m.mask[i] === 1) cv.colBody[i % cv.cols] = 1;
    initDrops();
    buildBackdrops();
    draw();
    return true;
  }

  function loadSheet(url) {
    const img = new Image();
    img.decoding = 'async';
    img.onload = () => {
      try {
        const src = classifyImage(img);
        if (src && applyMask(src, 'png')) return;
      } catch (e) { /* tainted canvas (file://): keep the built-in mask */ }
    };
    img.src = url;
  }

  function newDrop(c, initial) {
    const rows = cv.rows;
    return {
      c,
      y: initial ? rand(-rows * 0.8, rows) : -rand(0, rows * 0.7),   // negative start = a pause before it falls
      v: rand(4.5, 13),                                                 // rows per second
      len: Math.round(rand(4, 11)),
      row: -999,
    };
  }
  function initDrops() {
    cv.drops = [];
    for (let c = 0; c < cv.cols; c++) {
      cv.drops.push(newDrop(c, true));
      if (cv.colBody && cv.colBody[c]) cv.drops.push(newDrop(c, true));
    }
  }

  function stepRain(dt) {
    const { cols, rows, inten, head, bits } = cv;
    inten.fill(0); head.fill(0);
    for (const d of cv.drops) {
      d.y += d.v * dt;
      if (d.y - d.len > rows) Object.assign(d, newDrop(d.c, false));
      const hr = Math.floor(d.y);
      if (hr !== d.row) { d.row = hr; if (hr >= 0 && hr < rows) bits[hr * cols + d.c] = Math.random() < 0.5 ? 1 : 0; }
      for (let k = 0; k < d.len; k++) {
        const r = hr - k;
        if (r < 0) break;
        if (r >= rows) continue;
        const i = r * cols + d.c, v = 1 - k / d.len;
        if (v > inten[i]) inten[i] = v;
        if (k === 0) head[i] = 1;
      }
    }
    flip(0.012);
    cv.hasRain = true;
  }
  function flip(frac) {
    const n = Math.ceil(cv.bits.length * frac);
    for (let k = 0; k < n; k++) cv.bits[(Math.random() * cv.bits.length) | 0] ^= 1;
  }
  function stepSweep(ts) {                           // wall-clock timed, so throttled frames can't stretch it
    if (!cv.sweepStart) cv.sweepStart = ts;
    cv.sweepT = Math.min(SWEEP_S, (ts - cv.sweepStart) / 1000);
    const hr = Math.floor((cv.sweepT / SWEEP_S) * (cv.rows + 5));
    while (cv.sweepRow < hr) {                       // glyphs re-roll as the sweep head crosses them
      cv.sweepRow++;
      if (cv.sweepRow >= 0 && cv.sweepRow < cv.rows) {
        for (let c = 0; c < cv.cols; c++) cv.bits[cv.sweepRow * cv.cols + c] = Math.random() < 0.5 ? 1 : 0;
      }
    }
    if (cv.sweepT >= SWEEP_S) cv.mode = 'settled';
  }

  function draw() {
    const ctx = cv.ctx;
    if (!ctx || !cv.atlas) return;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalAlpha = 1;
    ctx.clearRect(0, 0, cv.canvas.width, cv.canvas.height);
    if (!cv.mask) return;

    const motion = !isReduced();
    const { cols, rows, mask, bits, inten, head, xs, ys, spx, atlas } = cv;
    const sy = cv.tint * spx;
    let kind = 'static', staticA = 0.62, dim = 1;
    switch (cv.mode) {
      case 'run': if (motion) kind = 'rain'; else staticA = 0.78; break;
      case 'paused': if (motion && cv.hasRain) { kind = 'rain'; dim = 0.48; } else staticA = 0.42; break;
      case 'sweep': if (motion) kind = 'sweep'; else staticA = 0.9; break;
      case 'settled': staticA = 0.9; break;
      case 'stopped': staticA = 0.36; break;
      default: staticA = 0.62;
    }

    const bd = cv.backdrops[cv.tint];
    if (bd) { ctx.globalAlpha = (kind === 'static' ? staticA : 0.8) * 0.14 * dim; ctx.drawImage(bd, 0, 0); }

    const sweepH = kind === 'sweep' ? (cv.sweepT / SWEEP_S) * (rows + 5) : 0;
    for (let r = 0; r < rows; r++) {
      const y = ys[r];
      for (let c = 0; c < cols; c++) {
        const i = r * cols + c, m = mask[i];
        if (m === 2) continue;                        // eyes stay empty
        let a = 0, hd = 0;
        if (kind === 'static') {
          if (m !== 1) continue;
          a = staticA;
        } else if (kind === 'rain') {
          const I = inten[i];
          if (m === 1) { a = BASE_A + (1 - BASE_A) * I; hd = head[i]; }
          else { if (I < 0.05) continue; a = OUT_A * I; hd = head[i]; }
          a *= dim;
        } else {                                      // sweep: settled above the band, bright band, steady below
          const d = sweepH - r;
          if (m === 1) {
            if (d < 0) a = BASE_A;
            else if (d < 5) { a = 0.9 + 0.1 * (1 - d / 5); hd = d < 1.2 ? 1 : 0; }
            else a = 0.9;
          } else {
            if (d < 0 || d >= 5) continue;
            a = OUT_A * (1 - d / 5); hd = d < 1.2 ? 1 : 0;
          }
        }
        ctx.globalAlpha = a;
        ctx.drawImage(atlas, ((hd ? 2 : 0) + bits[i]) * spx, sy, spx, spx, xs[c], y, spx, spx);
      }
    }
    ctx.globalAlpha = 1;
  }

  function wantLoop() {
    return !!(cv.ctx && cv.mask && view.visible && cv.inView && !document.hidden && !isReduced() &&
      (cv.mode === 'run' || cv.mode === 'sweep'));
  }
  function frame(ts) {
    cv.raf = 0;
    if (!wantLoop()) return;
    cv.raf = requestAnimationFrame(frame);
    if (cv.last && ts - cv.last < 1000 / FPS - 1.5) return;      // 30 fps cap
    const dt = cv.last ? Math.min(0.1, (ts - cv.last) / 1000) : 1 / FPS;
    cv.last = ts;
    if (cv.mode === 'run') stepRain(dt);
    else if (cv.mode === 'sweep') stepSweep(ts);
    draw();
    if (!wantLoop() && cv.raf) { cancelAnimationFrame(cv.raf); cv.raf = 0; }
  }
  function kick() {
    if (wantLoop()) {
      if (!cv.raf) { cv.last = 0; cv.raf = requestAnimationFrame(frame); }
    } else if (cv.raf) { cancelAnimationFrame(cv.raf); cv.raf = 0; }
  }
  function setScene(mode, tint) {
    if (tint != null) cv.tint = tint;
    if (mode && mode !== cv.mode) {
      cv.mode = mode;
      if (mode === 'sweep') { cv.sweepT = 0; cv.sweepStart = 0; cv.sweepRow = -1; }
    }
    draw();
    kick();
  }

  /* ------------------------------------------------------------------ the view */
  const view = {
    host: null, root: null, el: {}, api: null, onViewResults: null, onClose: null,
    visible: false, theme: 'modern',
    phase: 'idle',             // idle | running | paused | done | stopped
    label: '', kind: '', t0: 0, finalSecs: null,
    scanned: 0, detections: 0, done: 0, total: 0, path: '',
    stages: null, stage: '', counts: null, doneEvt: null,
    busyPause: false, stopping: false, note: '', clockT: 0,
  };

  const TEMPLATE =
    '<div class="sv-left">' +
      '<figure class="sv-figure">' +
        '<div class="sv-screen"><canvas class="sv-canvas" role="img" aria-label="Pixel drawn in falling binary digits"></canvas></div>' +
      '</figure>' +
      '<dl class="sv-stats">' +
        '<div class="sv-stat"><dt>Scan duration</dt><dd data-sv="dur">0:00:00</dd></div>' +
        '<div class="sv-stat"><dt>Items scanned</dt><dd data-sv="scanned">0</dd></div>' +
        '<div class="sv-stat"><dt>Detections</dt><dd data-sv="det">0</dd></div>' +
      '</dl>' +
    '</div>' +
    '<div class="sv-right">' +
      '<p class="sv-eyebrow"><span class="sv-led" aria-hidden="true"></span><span data-sv="label">Threat scan</span></p>' +
      '<h2 class="sv-title" data-sv="title" aria-live="polite">Threat scan in progress…</h2>' +
      '<p class="sv-path" data-sv="path"></p>' +
      '<ol class="sv-stages" data-sv="stages" hidden></ol>' +
      '<div class="sv-prog" data-sv="prog" hidden>' +
        '<div class="sv-prog-row"><span class="sv-prog-label" data-sv="progLabel">Scanning files</span><span class="sv-prog-count" data-sv="progCount"></span></div>' +
        '<div class="sv-bar"><i data-sv="progBar"></i></div>' +
      '</div>' +
      '<p class="sv-summary" data-sv="summary" hidden></p>' +
      '<p class="sv-note" data-sv="note" role="status" hidden></p>' +
      '<div class="sv-actions">' +
        '<button type="button" class="sv-btn" data-sv="pause">Pause</button>' +
        '<button type="button" class="sv-btn" data-sv="cancel">Cancel</button>' +
        '<button type="button" class="sv-btn sv-primary" data-sv="results" hidden>View results</button>' +
        '<button type="button" class="sv-btn" data-sv="close" hidden>Close</button>' +
      '</div>' +
    '</div>';

  const ICONS = {
    done: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.2 8.4l3.1 3.1 6.5-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="square"/></svg>',
    run: '<span class="sv-spin" aria-hidden="true"></span>',
    wait: '<span class="sv-dot" aria-hidden="true"></span>',
    skip: '<span class="sv-dash" aria-hidden="true"></span>',
  };
  const STATE_WORD = { done: 'done', run: 'running', wait: 'waiting', skip: 'skipped' };

  function mount(hostEl, opts) {
    if (!hostEl) throw new Error('ScanView.mount: no host element');
    if (view.root) unmount();
    opts = opts || {};
    view.host = hostEl;
    view.api = opts.api || null;
    view.onViewResults = typeof opts.onViewResults === 'function' ? opts.onViewResults : null;
    view.onClose = typeof opts.onClose === 'function' ? opts.onClose : null;

    const root = document.createElement('section');
    root.className = 'sv-root';
    root.setAttribute('aria-label', 'Threat scan');
    root.dataset.svTheme = view.theme;
    root.innerHTML = TEMPLATE;
    hostEl.appendChild(root);
    view.root = root;
    view.el = {};
    root.querySelectorAll('[data-sv]').forEach((n) => { view.el[n.dataset.sv] = n; });

    view.el.pause.addEventListener('click', togglePause);
    view.el.cancel.addEventListener('click', cancelScan);
    view.el.results.addEventListener('click', () => { if (view.onViewResults) view.onViewResults(view.doneEvt); });
    view.el.close.addEventListener('click', () => { if (view.onClose) view.onClose(view.doneEvt); });

    cv.canvas = root.querySelector('.sv-canvas');
    cv.canvas.style.width = CSS_W + 'px';
    cv.canvas.style.height = CSS_H + 'px';
    setupCanvas();
    applyMask(parseFallback(), 'builtin');
    loadSheet(opts.sheetUrl || 'buddy-frames.png');

    if ('IntersectionObserver' in global) {
      cv.io = new IntersectionObserver((ents) => {
        for (const e of ents) cv.inView = e.isIntersecting;
        kick(); tickClock();
      });
      cv.io.observe(cv.canvas);
    }
    document.addEventListener('visibilitychange', onVisibility);
    global.addEventListener('resize', onResize);
    if (reducedMq) (reducedMq.addEventListener ? reducedMq.addEventListener('change', onMotionPref) : reducedMq.addListener(onMotionPref));

    view.visible = true;
    paint();
    return root;
  }

  function unmount() {
    if (cv.raf) cancelAnimationFrame(cv.raf);
    cv.raf = 0;
    if (cv.io) cv.io.disconnect();
    cv.io = null;
    clearTimeout(view.clockT);
    document.removeEventListener('visibilitychange', onVisibility);
    global.removeEventListener('resize', onResize);
    if (reducedMq) (reducedMq.removeEventListener ? reducedMq.removeEventListener('change', onMotionPref) : reducedMq.removeListener(onMotionPref));
    if (view.root && view.root.parentNode) view.root.parentNode.removeChild(view.root);
    view.root = null;
    cv.ctx = null;
  }

  function onVisibility() { kick(); tickClock(); }
  function onMotionPref() { draw(); kick(); }
  function onResize() {
    const dpr = Math.max(1, Math.min(3, global.devicePixelRatio || 1));
    if (cv.canvas && dpr !== cv.dpr) { setupCanvas(); draw(); }
  }

  function show() {
    if (!view.root) return;
    view.root.hidden = false;
    view.visible = true;
    onResize();
    draw(); kick(); tickClock();
  }
  function hide() {
    if (!view.root) return;
    view.root.hidden = true;
    view.visible = false;
    kick(); tickClock();
  }
  function setTheme(t) {
    view.theme = t === 'legacy' ? 'legacy' : 'modern';
    if (!view.root) return;
    view.root.dataset.svTheme = view.theme;
    buildSprites();
    draw();
  }

  /* ---------------------------------------------------------------- events */
  function startScan(evt) {
    view.phase = 'running';
    view.label = (evt && evt.label) || 'Threat scan';
    view.kind = (evt && evt.kind) || '';
    view.t0 = Date.now();
    view.finalSecs = null;
    view.scanned = 0; view.detections = 0; view.done = 0;
    view.total = (evt && isNum(evt.total)) ? evt.total : 0;
    view.path = ''; view.stages = null; view.stage = ''; view.counts = null; view.doneEvt = null;
    view.busyPause = false; view.stopping = false; view.note = '';
    if (view.el.stages) view.el.stages.textContent = '';
    initDrops();
    setScene('run', 0);
  }

  function onEvent(evt) {
    if (!evt || typeof evt !== 'object') return;
    switch (evt.type) {
      case 'scan_start':
        startScan(evt);
        break;

      case 'scan_stage': {
        if (view.phase !== 'running' && view.phase !== 'paused') startScan({ label: view.label || 'Threat scan' });
        const list = Array.isArray(evt.stages) ? evt.stages : [];
        view.stages = list.filter((s) => s && typeof s === 'object').map((s, i) => ({
          key: String(s.key != null ? s.key : i),
          label: String(s.label || s.key || 'Stage ' + (i + 1)),
          state: STATE_WORD[s.state] ? s.state : 'wait',
        }));
        if (!view.stages.length) view.stages = null;
        view.stage = evt.stage != null ? String(evt.stage) : '';
        if (view.stages && view.stages.some((s) => s.state === 'run')) { view.done = 0; view.total = 0; }
        renderStages();
        break;
      }

      case 'scan_progress': {
        if (view.phase !== 'running' && view.phase !== 'paused') startScan({ label: view.label || 'Threat scan', total: evt.total });
        if (isNum(evt.done)) view.done = evt.done;
        if (isNum(evt.total)) view.total = evt.total;
        if (typeof evt.path === 'string') view.path = evt.path;
        if (isNum(evt.scanned)) view.scanned = evt.scanned;
        else if (!view.stages && isNum(evt.done)) view.scanned = Math.max(view.scanned, evt.done);   // old backends
        if (isNum(evt.detections)) view.detections = evt.detections;
        if (view.detections > 0 && cv.tint !== 1) setScene(null, 1);
        break;
      }

      case 'scan_paused':
        if (view.phase === 'running' || view.phase === 'paused') applyPaused(!!evt.paused);
        break;

      case 'scan_done': {
        const stopped = !!evt.stopped;
        view.phase = stopped ? 'stopped' : 'done';
        view.doneEvt = evt;
        view.counts = evt.counts && typeof evt.counts === 'object' ? evt.counts : null;
        if (view.counts) {
          const c = view.counts;
          const risky = (+c.critical || 0) + (+c.high || 0) + (+c.medium || 0);
          view.detections = Math.max(isNum(view.detections) ? view.detections : 0, risky);
        }
        if (isNum(evt.scanned)) view.scanned = evt.scanned;
        else if (isNum(evt.files)) view.scanned = Math.max(view.scanned, evt.files);
        view.finalSecs = isNum(evt.seconds) ? evt.seconds : (view.t0 ? (Date.now() - view.t0) / 1000 : 0);
        if (evt.kind) view.kind = String(evt.kind);
        if (view.stages) {
          for (const s of view.stages) {
            if (s.state === 'run') s.state = stopped ? 'skip' : 'done';
            else if (s.state === 'wait' && stopped) s.state = 'skip';
          }
          renderStages();
        }
        view.busyPause = false; view.stopping = false;
        const alert = view.detections > 0;
        setScene(stopped ? 'stopped' : alert ? 'settled' : 'sweep', alert ? 1 : 0);
        break;
      }
      default:
        return;
    }
    paint();
  }

  function applyPaused(p) {
    view.phase = p ? 'paused' : 'running';
    setScene(p ? 'paused' : 'run');
  }

  /* ---------------------------------------------------------------- actions */
  function apiFn(name) {
    const a = view.api;
    return a && typeof a[name] === 'function' ? a[name].bind(a) : null;
  }
  function setNote(text) { view.note = text || ''; paint(); }

  async function togglePause() {
    if (view.busyPause || view.stopping || (view.phase !== 'running' && view.phase !== 'paused')) return;
    const wantPause = view.phase === 'running';
    const fn = apiFn(wantPause ? 'pause_scan' : 'resume_scan');
    if (!fn) return;
    view.busyPause = true; view.note = ''; paint();
    try {
      const r = await fn();
      if (r && r.ok === false) setNote(r.error ? 'Could not ' + (wantPause ? 'pause' : 'resume') + ': ' + r.error : '');
      else if (r && typeof r.paused === 'boolean' && (view.phase === 'running' || view.phase === 'paused')) applyPaused(r.paused);
    } catch (e) {
      setNote('Could not ' + (wantPause ? 'pause' : 'resume') + ' the scan.');
    }
    view.busyPause = false;
    paint();
  }

  async function cancelScan() {
    if (view.stopping || (view.phase !== 'running' && view.phase !== 'paused')) return;
    const fn = apiFn('stop_scan');
    if (!fn) return;
    view.stopping = true; view.note = ''; paint();
    try {
      const r = await fn();
      if (r && r.ok === false) { view.stopping = false; setNote(r.error ? 'Could not stop: ' + r.error : 'Could not stop the scan.'); }
    } catch (e) {
      view.stopping = false; setNote('Could not stop the scan.');
    }
    paint();
  }

  /* ---------------------------------------------------------------- rendering */
  function elapsedSecs() {
    if (view.finalSecs != null) return view.finalSecs;
    return view.t0 ? (Date.now() - view.t0) / 1000 : 0;
  }
  function clockRunning() {
    return view.visible && !document.hidden && (view.phase === 'running' || view.phase === 'paused');
  }
  function tickClock() {
    clearTimeout(view.clockT); view.clockT = 0;
    if (!view.root) return;
    view.el.dur.textContent = fmtDur(elapsedSecs());
    if (clockRunning()) {
      const ms = 1000 - ((Date.now() - view.t0) % 1000) + 8;
      view.clockT = setTimeout(tickClock, ms);
    }
  }

  function renderStages() {
    const ol = view.el.stages;
    if (!ol) return;
    ol.textContent = '';
    if (!view.stages) return;
    view.stages.forEach((s, i) => {
      const li = document.createElement('li');
      li.className = 'sv-stage';
      li.dataset.state = s.state;
      li.dataset.key = s.key;
      const idx = document.createElement('span'); idx.className = 'sv-idx'; idx.textContent = String(i + 1).padStart(2, '0');
      const ic = document.createElement('span'); ic.className = 'sv-icon'; ic.innerHTML = ICONS[s.state];
      const lb = document.createElement('span'); lb.className = 'sv-label'; lb.textContent = s.label;
      const st = document.createElement('span'); st.className = 'sv-state';
      li.append(idx, ic, lb, st);
      ol.appendChild(li);
    });
  }

  function summaryText() {
    const det = view.detections || 0;
    const items = plural(view.scanned || 0, 'item');
    const dur = fmtDur(elapsedSecs());
    const c = view.counts || {};
    const parts = [];
    for (const k of ['critical', 'high', 'medium']) if (+c[k] > 0) parts.push(fmtN(+c[k]) + ' ' + k);
    const detLine = plural(det, 'detection') + (parts.length ? ' (' + parts.join(', ') + ')' : '');
    if (view.phase === 'stopped') {
      return 'Stopped after ' + items + ' in ' + dur + '. ' +
        (det ? detLine + ' so far.' : 'Nothing risky found before it stopped.');
    }
    if (det) return detLine + '. ' + items + ' scanned in ' + dur + '.';
    return 'No threats found. ' + items + ' scanned in ' + dur + '.';
  }

  function paint() {
    const el = view.el, root = view.root;
    if (!root) return;
    const ph = view.phase, active = ph === 'running' || ph === 'paused';
    root.dataset.svPhase = ph;
    root.dataset.svAlert = view.detections > 0 ? '1' : '0';

    el.label.textContent = view.label || 'Threat scan';
    el.title.textContent =
      ph === 'paused' ? 'Paused' :
      ph === 'done' ? 'Threat scan complete' :
      ph === 'stopped' ? 'Scan stopped' :
      ph === 'running' ? (view.stopping ? 'Stopping…' : 'Threat scan in progress…') :
      'Ready to scan';

    const showPath = active && view.path;
    el.path.textContent = showPath ? shortPath(view.path, 78) : (active ? 'Preparing…' : '');
    el.path.title = showPath ? view.path : '';

    el.scanned.textContent = fmtN(view.scanned || 0);
    el.det.textContent = fmtN(view.detections || 0);
    el.det.classList.toggle('sv-is-bad', view.detections > 0);
    tickClock();

    // stage checklist, or the old single progress line when the backend sends no scan_stage
    const hasStages = !!view.stages;
    el.stages.hidden = !hasStages;
    if (hasStages) {
      const rows = el.stages.children;
      for (let i = 0; i < rows.length; i++) {
        const s = view.stages[i], li = rows[i], stEl = li.lastChild;
        let txt = STATE_WORD[s.state];
        if (s.state === 'run') {
          if (ph === 'paused') txt = 'paused';
          else if (view.total > 0) txt = fmtN(Math.min(view.done, view.total)) + ' / ' + fmtN(view.total);
          li.style.setProperty('--sv-p', view.total > 0 ? Math.min(1, view.done / view.total).toFixed(4) : '0');
          li.classList.toggle('sv-indet', !(view.total > 0));
        }
        stEl.textContent = txt;
        li.classList.toggle('sv-held', ph === 'paused');
      }
    }
    const showProg = !hasStages && active;
    el.prog.hidden = !showProg;
    if (showProg) {
      const known = view.total > 0;
      el.progLabel.textContent = ph === 'paused' ? 'Paused' : known ? 'Scanning files' : 'Listing files';
      el.progCount.textContent = known ? fmtN(Math.min(view.done, view.total)) + ' of ' + fmtN(view.total) : '';
      el.prog.classList.toggle('sv-indet', !known);
      el.progBar.style.width = known ? (Math.min(1, view.done / view.total) * 100).toFixed(2) + '%' : '';
    }

    const finished = ph === 'done' || ph === 'stopped';
    el.summary.hidden = !finished;
    if (finished) el.summary.textContent = summaryText();
    el.note.hidden = !view.note;
    el.note.textContent = view.note;

    const canPause = !!(apiFn('pause_scan') && apiFn('resume_scan'));
    el.pause.hidden = finished || !canPause;
    el.pause.textContent = ph === 'paused' ? 'Resume' : 'Pause';
    el.pause.disabled = !active || view.busyPause || view.stopping;
    el.cancel.hidden = finished;
    el.cancel.textContent = view.stopping ? 'Stopping…' : 'Cancel';
    el.cancel.disabled = !active || view.stopping || !apiFn('stop_scan');
    el.results.hidden = !finished || !view.onViewResults;
    el.close.hidden = !finished || !view.onClose;
  }

  function getState() {
    return {
      phase: view.phase, label: view.label, kind: view.kind, scanned: view.scanned,
      detections: view.detections, done: view.done, total: view.total,
      seconds: Math.round(elapsedSecs()), stages: view.stages ? view.stages.map((s) => ({ ...s })) : null,
      visible: view.visible, theme: view.theme,
      canvas: { mode: cv.mode, tint: cv.tint ? 'amber' : 'green', looping: !!cv.raf, maskSource: cv.maskSource, cols: cv.cols, rows: cv.rows },
    };
  }

  // Debug helper: the current mask as text ('#' body, 'o' eye, '.' empty).
  function maskText() {
    if (!cv.mask) return '';
    const out = [];
    for (let r = 0; r < cv.rows; r++) {
      let s = '';
      for (let c = 0; c < cv.cols; c++) s += '.#o'[cv.mask[r * cv.cols + c]];
      out.push(s);
    }
    return out.join('\n');
  }

  global.ScanView = Object.freeze({ mount, onEvent, show, hide, setTheme, getState, _maskText: maskText });
})(window);
