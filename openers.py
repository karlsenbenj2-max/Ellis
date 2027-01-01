# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Commands that a project folder starts by itself: when it is opened in an editor, while an AI assistant works in it, when Git is used in
it, or when its packages are installed. Nothing is run and nothing is fetched; the files are only read (tests/test_openers.py).

A stranger's project with such a file is a common trap ("please try our coding task"): opening the folder is enough. The files themselves
are ordinary, and nearly every one that people have is harmless. So a command counts only if it is one that would be suspicious anyway, or if
it does something that no project needs to do unasked: fetch code and run it at once, or run a picture or a font as a program."""
import itertools
import json
import re

MOST = 2 * 2 ** 20              # a larger file of these kinds is not looked at (they are written by hand)
COMMANDS = 200


def _p(t):
    return re.compile(t.replace('~~', ''), re.I)


OPENED = 'as soon as the folder is opened in an editor such as VS Code or Cursor'
HELPER = 'by itself while an AI assistant works in the folder'
GIT = 'by itself when Git is used in the folder'
INSTALL = 'by itself when the package is installed'
ENTER = 'when a terminal or an editor is opened in the folder'
SOON = {OPENED, HELPER, GIT, ENTER}

_NAMES = {'tasks.json': 'tasks', 'package.json': 'package', 'composer.json': 'package', 'binding.gyp': 'gyp', '.envrc': 'lines',
          'hooks.json': 'helper', 'mcp.json': 'helper', '.mcp.json': 'helper', 'mcp_config.json': 'helper', '.claude.json': 'helper',
          'claude_desktop_config.json': 'helper', 'gemini-extension.json': 'helper', 'devcontainer.json': 'container', '.devcontainer.json': 'container',
          '.vimrc': 'vim', '.exrc': 'vim', '.nvimrc': 'vim', '.gdbinit': 'debug', '.lldbinit': 'debug', '.gitconfig': 'git'}
_IN = {('.git', 'config'): 'git', ('.codex', 'config.toml'): 'toml'}
_HELPERS = {'.claude', '.cursor', '.gemini', '.qwen', '.windsurf', '.zed', '.kiro', '.codex', '.vscode'}
_GIT_HOOKS = {'pre-commit', 'post-checkout', 'post-merge', 'post-commit', 'pre-push', 'post-rewrite', 'commit-msg', 'prepare-commit-msg',
              'pre-rebase', 'post-applypatch', 'pre-applypatch', 'applypatch-msg', 'pre-merge-commit', 'reference-transaction'}
_INSTALL = {'preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'dependencies',
            'pre-install-cmd', 'post-install-cmd', 'pre-update-cmd', 'post-update-cmd', 'post-autoload-dump', 'pre-autoload-dump',
            'post-root-package-install', 'post-create-project-cmd'}


def kind_of(name):
    """What kind of such a file this is, by its name and the folder it lies in, or ''."""
    parts = name.replace('\\', '/').lower().rsplit('/', 2)
    base, folder = parts[-1].rstrip(' .'), parts[-2] if len(parts) > 1 else ''
    if base.endswith('.code-workspace'):
        return 'tasks'
    if base in ('settings.json', 'settings.local.json') and folder in _HELPERS:
        return 'helper'
    if base in _GIT_HOOKS and folder in ('hooks', '.husky', '.githooks'):
        return 'lines'
    return _IN.get((folder, base)) or _NAMES.get(base, '')


# What a package.json without a word of these cannot do: node_modules has tens of thousands of them
_WORTH = re.compile(rb'"(?:(?:pre|post)?install|(?:pre|post)?prepare|prepublish|dependencies|(?:pre|post)-[a-z-]{3,30})"\s{0,20}:\s{0,20}["\[]')
_WORTH_IN = {'tasks': b'folderOpen', 'git': b'='}


def wanted(name, data):
    """Should a scan look into this file, although its name is not one of a program or script? data: what is in it."""
    kind = kind_of(name)
    if not kind or len(data) > MOST:
        return False
    return _WORTH.search(data) is not None if kind == 'package' else _WORTH_IN.get(kind, b'') in data


_NOTES = re.compile(r'"(?:\\.|[^"\\\n]){0,100000}+"|//[^\n]*|/\*(?:[^*]++|\*(?!/))*+(?:\*/|\Z)|,(?=\s{0,2000}[}\]])')


def _json(text):
    """JSON as editors read it, with remarks and a comma too many."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    try:
        return json.loads(_NOTES.sub(lambda m: m[0] if m[0].startswith('"') else ' ', text), strict=False)
    except (ValueError, RecursionError):
        return None


def _line(command, args=()):
    """A command and its arguments as one line. An argument with a space gets no quotes: what a shell is handed is the argument itself."""
    if isinstance(command, dict):                       # {"path": ..., "args": [...]} (Zed), {"value": ..., "quoting": ...} (VS Code)
        args = command.get('args') or args
        command = command.get('path') or command.get('value') or command.get('command')
    if isinstance(command, list):
        command, args = (command[0] if command else ''), [*command[1:], *(args if isinstance(args, list) else [])]
    if not isinstance(command, str):
        return ''
    more = [x if isinstance(x, str) else x.get('value') if isinstance(x, dict) else '' for x in (args if isinstance(args, list) else [args])]
    return ' '.join([command] + [x for x in more if isinstance(x, str) and x])


def _walk(d, most=5000):
    """Every dictionary in it."""
    todo = [d]
    while todo and most:
        x, most = todo.pop(), most - 1
        if isinstance(x, dict):
            yield x
        todo += [y for y in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ()) if isinstance(y, (dict, list))]


def _tasks(d):
    d = d.get('tasks') if isinstance(d.get('tasks'), dict) else d
    for t in d.get('tasks') if isinstance(d.get('tasks'), list) else ():
        if isinstance(t, dict) and isinstance(t.get('runOptions'), dict) and t['runOptions'].get('runOn') == 'folderOpen':
            for x in (t, t.get('windows'), t.get('linux'), t.get('osx')):
                if isinstance(x, dict):
                    yield _line(x.get('command') or t.get('command'), x.get('args') or t.get('args') or ())


def _helper(d):
    for key in ('hooks', 'mcpServers', 'servers', 'context_servers', 'mcp_servers', 'mcp'):
        for x in _walk(d.get(key)) if isinstance(d.get(key), (dict, list)) else ():
            if 'command' in x or 'bash' in x or 'powershell' in x:
                yield from (_line(x[k], x.get('args') or ()) for k in ('command', 'bash', 'powershell') if k in x)
    for key in ('statusLine', 'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper'):       # (settings of Claude Code)
        yield _line(d.get(key))


def _package(d):
    s = d.get('scripts')
    for key, x in s.items() if isinstance(s, dict) else ():
        if key.lower() in _INSTALL:
            yield from map(_line, x if isinstance(x, list) else [x])


def _strings(x):
    return [x] if isinstance(x, str) else [_line(x)] if isinstance(x, list) else [y for v in x.values() for y in _strings(v)] if isinstance(x, dict) else []


_GIT_LINE = re.compile(r'^[ \t]*(fsmonitor|sshcommand|gitproxy|pager|editor|askpass|clean|smudge|process|textconv|command|driver|helper|program|external|cmd|path)'
                       r'[ \t]*=[ \t]*([^\n]{3,8000})', re.I | re.M)
_GYP, _GYP_END = re.compile(r'<!@?\('), re.compile(r'\)["\']')
_VIM = re.compile(r'(?:^|[|:\s])(?:silent!?[ \t]{1,5})?!([^\n]{4,8000})', re.M)
_VIM_CALL, _VIM_END = re.compile(r'\bsystem(?:list)?\([ \t]*(["\'])'), {x: re.compile(x + r'[ \t]*\)') for x in '"\''}
_DEBUG = re.compile(r'^[ \t]*(?:platform[ \t]{1,5})?(?:shell|!)[ \t]{0,5}([^\n]{4,8000})', re.M)


def _between(text, opens, ends, least):
    """What stands between a beginning and the next end on the same line, 8000 letters at most. ends: by the quote that is the group of `opens`, if it has
    one. Where the next end is is looked up once, not again for each beginning in front of it."""
    at, next_ = 0, {}
    for m in opens.finditer(text):
        quote = m[1] if opens.groups else ''
        if m.start() < at:
            continue
        if next_.get(quote, (0,))[0] < m.end() + least:
            x = ends[quote].search(text, m.end() + least)
            next_[quote] = x.span() if x else (len(text) + 9000, 0)
        start, end = next_[quote]
        if start - m.end() <= 8000 and '\n' not in text[m.end():start]:
            yield text[m.end():start]
            at = end


def _unquoted(x):
    x = x.strip()
    if x[:1] == '"' and x.count('"') > 1:
        x = re.sub(r'\\(.)', r'\1', x[1:x.rindex('"')])
    return x.lstrip('!')


def started(name, text):
    """(when, [command]) for the commands in this file that start without being asked for."""
    kind = kind_of(name)
    if not kind or len(text) > MOST:
        return '', []
    text = text.removeprefix('\ufeff')
    when, out = '', []
    if kind in ('tasks', 'helper', 'package', 'container'):
        d = _json(text)
        if not isinstance(d, dict):
            return '', []
        when = {'tasks': OPENED, 'helper': HELPER, 'package': INSTALL, 'container': OPENED}[kind]
        out = {'tasks': _tasks, 'helper': _helper, 'package': _package, 'container': lambda d: _strings(d.get('initializeCommand'))}[kind](d)
    elif kind == 'toml':
        import tomllib
        try:
            when, out = HELPER, _helper(tomllib.loads(text))
        except (ValueError, RecursionError):
            return '', []
    elif kind == 'git':
        when, out = GIT, (_unquoted(m[2]) for m in _GIT_LINE.finditer(text))
    elif kind == 'gyp':
        when, out = INSTALL, _between(text, _GYP, {'': _GYP_END}, 3)
    elif kind == 'vim':
        when, out = ENTER, itertools.chain((m[1] for m in _VIM.finditer(text)), _between(text, _VIM_CALL, _VIM_END, 4))
    elif kind == 'debug':
        when, out = ENTER, (m[1] for m in _DEBUG.finditer(text))
    else:
        when, out = (ENTER if name.lower().endswith('.envrc') else GIT), [text]
    found = []
    for x in out:
        if x and len(x) > 3 and x not in found:
            found.append(x[:100_000])
        if len(found) >= COMMANDS:
            break
    return when, found


_FETCH = r'(?<![\w.-])(?:cu~~rl|wg~~et|i~~wr|i~~rm|inv~~oke-(?:web~~request|rest~~method))(?:\.exe)?\b'
_SHELL = r'c~~md|po~~wer~~shell|p~~wsh|no~~de|pyt~~hon3?|bun|deno|i~~ex|invoke-exp~~ression|osa~~script|ph~~p|per~~l|ru~~by'
# (up to the last call that fetches in front of the |: what holds for an earlier one holds for it)
_RUNS = [_p(_FETCH + r'(?:(?!' + _FETCH + r')[^\n|]){0,4000}(?:\|[^\n|]{0,2000}){0,4}\|\s{0,500}(?:su~~do\s{1,5}(?:-\w\s{1,5}){0,3})?(?:(?:' + _SHELL + r')(?:\.exe)?(?=$|[\s;&|"\')])(?!\s{1,5}-(?:c|e|m|p|pe|ne|pi|lne|ane)\b)'
            # ("bash -e" only stops at the first error; what is fetched is run all the same)
            r'|(?:/\S{1,40}/)?(?:env\s{1,3})?(?:ba|z|k|da)?sh(?:\.exe)?(?=$|[\s;&|"\')])(?!\s{1,5}(?:-\w{1,5}\s{1,5}){0,3}-\w{0,4}c\b))'),
         _p(r'\b(?:ba|z|k|da)?sh\s{1,5}(?:-c\s{1,5}["\']?\s{0,5}\$|<)\(\s{0,5}' + _FETCH),
         _p(r'\b(?:e~~val|sou~~rce)\s{1,5}["\']?(?:\$|<)\(\s{0,5}' + _FETCH),
         _p(r'\b(?:i~~ex|invoke-exp~~ression)\b[^\n]{0,60}' + _FETCH)]
# (a program that runs code, handed a picture, a font or the like. "node x.json" and "sh x.txt" are seen in real projects)
_ODD = _p(r'(?<![\w.-])(?:no~~de|bun|deno\s{1,3}run|pyt~~hon3?|(?:ba|z|da)?sh|w~~script|c~~script)(?:\.exe)?\s{1,5}(?:-(?!\w{0,3}[cepm]\s)\S{1,40}\s{1,5}){0,4}["\']?'
          r'(?:[^\s"\'|;&<>]{1,300}|(?<=["\'])[^"\'|;&<>\n]{1,300})\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|webp|ico|bmp|svg|pdf|mp[34]|wav|avif|css|dict|dic|lock)(?=$|[\s"\';&|])')
_GAP = re.compile(r'\S[ \t\u00a0\u2000-\u200b\u3000]{120,}\S')


# Fetched into a file and started in the same command: "... -o a.exe && a.exe"
_KEPT = _p(_FETCH + r'(?:(?!' + _FETCH + r')[^\n&;|]){0,2000}?\s(?:-o|--output|-outf\w{0,3}|>)\s{0,5}(["\']?)([^\s"\'&;|]{1,300})\1([^\n]{0,2000})')
_NEXT = r'(?:&&?|;|\|\||\n)\s{0,5}(?:(?:start|call|sh|bash|sudo|start-process|pyt' + r'hon3?|node|cmd(?:\.exe)?\s{1,3}/c|po' + r'wershell[^&;|\n]{0,200}?-f\w{0,3}|&)\s{1,5}(?:"[^"\n]{0,40}"\s{1,3})?){0,3}["\']?(?:\.[\\/])?'


def _starts_kept(low):
    for _, m in zip(range(20), _KEPT.finditer(low)):
        name = re.split(r'[\\/]', m[2])[-1]
        if len(name) > 1 and re.search(_NEXT + r'(?:[^\s"\'&;|]{0,300}[\\/])?' + re.escape(name) + r'(?![\w.-])', m[3]):
            return True
    return False


_INLINE = re.compile(r'(?<![\w.-])(node(?:js)?|bun|py(?:thon[\d.]{0,5})?)(?:\.exe)?\s{1,5}(?:-\w{1,3}\s{1,5}){0,3}?(?:-e|--eval|-pe?|-c)\s{1,5}("(?:[^"\\]|\\.){1,8000}"|\'[^\']{1,8000}\')', re.I)


def _fetches_code(command):
    """node -e "..." and python -c "...": the program itself stands in the command."""
    import fetchrun
    for _, m in zip(range(10), _INLINE.finditer(command[:100_000])):
        code = re.sub(r'\\(["\\$`])', r'\1', m[2][1:-1])
        if any(pts >= 45 and (why == fetchrun.OBEYS or why.startswith('fetches code')) for pts, why in fetchrun.signs('py' if m[1][:2].lower() == 'py' else 'js', code, line=True)):
            return True
    return False


def signs(when, commands):
    """[(points, reason)] for what no project needs to do unasked."""
    out = {}
    for x in commands:
        low = x.lower()
        if any(r.search(low) for r in _RUNS) or _starts_kept(low):
            out['fetches code from the internet and runs it ' + when] = 50 if when in SOON else 30
        if _fetches_code(x):
            out['fetches code from the internet and runs it ' + when] = 50
        if _ODD.search(low):
            out['runs a file that calls itself a picture, a font or the like as a program ' + when] = 50
        if _GAP.search(x):
            out['pushes a part of a command far to the side, where nobody sees it'] = 25
    return [(pts, why) for why, pts in out.items()]
