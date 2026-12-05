# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The Ellis authors
# Ellis build hook for pystray (LGPL-3.0).
# pystray is collected as plain .py source files in _internal\pystray\ instead of inside the
# compiled archive, so anyone can swap in their own modified pystray, as the LGPL expects.
# This replaces the pyinstaller-hooks-contrib hook (user hooks take priority).
module_collection_mode = 'py'
hiddenimports = ['pystray._base', 'pystray._win32', 'pystray._util', 'pystray._util.win32']
