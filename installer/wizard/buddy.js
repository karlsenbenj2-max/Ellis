/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 The Ellis authors */
/* The Ellis logo in the installer: the smooth shield with a tick (the same shapes as logo.py and ui/mark.svg).
   Usage: <span class="buddy" data-scale="5"></span>, then Buddy.mount() once and Buddy.hop(el) when wanted.
   Reduced motion: no hop. */
(() => {
  'use strict';
  const SHIELD = 'M4.5 1.5H19.5Q22.5 1.5 22.5 4.5V12.5C22.5 19.2 18.2 23.9 12 26.6C5.8 23.9 1.5 19.2 1.5 12.5V4.5Q1.5 1.5 4.5 1.5Z';
  const TICK = 'M7 13.6 10.6 17.2 17.2 9.8';
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');

  function draw(el) {
    const g = el.querySelector('g.b');
    g.innerHTML = `<path class="body" d="${SHIELD}"/><path class="hole" d="${TICK}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>`;
  }

  function mount(root) {
    (root || document).querySelectorAll('.buddy:not([data-ready])').forEach((el) => {
      const s = Math.max(1, parseInt(el.dataset.scale || '2', 10));
      el.innerHTML = `<svg viewBox="0 0 24 28" width="${12 * s}" height="${14 * s}" aria-hidden="true"><g class="b"></g></svg>`;
      el.dataset.ready = '1';
      draw(el);
    });
  }

  function hop(el) {
    if (!el || reduce.matches) return;
    const g = el.querySelector('g.b');
    if (!g) return;
    g.setAttribute('transform', 'translate(0 -2)');
    setTimeout(() => g.removeAttribute('transform'), 120);
  }

  function schedule() {}                       // the shield has nothing to animate while idle

  window.Buddy = { mount, hop, start: schedule };
})();
