/* SPDX-License-Identifier: GPL-3.0-or-later
   Copyright (C) 2026 The Ellis authors */
/* Theme before first paint: the last theme used on this PC, else Modern. app.js corrects it from settings.ui_theme. */
(function () { try { if (/[?&]nointro=1/.test(location.search) || matchMedia('(prefers-reduced-motion: reduce)').matches) document.documentElement.classList.add('no-intro'); } catch (e) {} })();
(function () { var t = 'modern'; try { var s = localStorage.getItem('ellis.theme'); if (s === 'legacy' || s === 'modern') t = s; } catch (e) {} document.documentElement.setAttribute('data-theme', t); })();
