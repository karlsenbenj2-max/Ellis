/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 Riza Karlsen */
/* The Ellis logo in the installer: a white tick on a rounded-square tile (the same shapes as logo.py and ui/mark.svg).
   Usage: <span class="buddy" data-scale="5"></span>, then Buddy.mount() once and Buddy.hop(el) when wanted.
   Reduced motion: no hop. */
(() => {
  'use strict';
  const TILE = 'M12 0.96C22.49 0.96 23.04 1.51 23.04 12C23.04 22.49 22.49 23.04 12 23.04C1.51 23.04 0.96 22.49 0.96 12C0.96 1.51 1.51 0.96 12 0.96Z';
  const TICK = 'M8.1 12.1 10.85 14.85 15.9 9.15';
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');

  function draw(el) {
    const g = el.querySelector('g.b');
    g.innerHTML = `<path class="body" d="${TILE}"/><path class="hole" d="${TICK}" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>`;
  }

  function mount(root) {
    (root || document).querySelectorAll('.buddy:not([data-ready])').forEach((el) => {
      const s = Math.max(1, parseInt(el.dataset.scale || '2', 10));
      el.innerHTML = `<svg viewBox="0 0 24 24" width="${13 * s}" height="${13 * s}" aria-hidden="true"><g class="b"></g></svg>`;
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

  function schedule() {}                       // the logo has nothing to animate while idle

  window.Buddy = { mount, hop, start: schedule };
})();
