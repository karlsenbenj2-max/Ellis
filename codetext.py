# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Tells a script that was saved under a harmless name (notes.txt, data.log, photo.jpg) from ordinary text. Such a file does nothing
by itself, but one short command makes Windows run it, and nobody expects a program in it.

Only the form of the lines is looked at here: a text counts as a script when most of its lines are lines of code. A guide that explains
a command in words is none. engine.py then rates what is a script like one."""
import re

LINES, WIDE = 400, 400                                  # lines of a text looked at, and letters of each
SHORT = 3                                               # with fewer commands than this it may be a note about one
MOSTLY = 0.7                                            # this part of the lines
_VERB = (r'(?:get|set|new|add|remove|start|stop|invoke|write|out|import|export|convertto|convertfrom|test|select|where|foreach|copy|move|rename|'
         r'expand|compress|register|unregister|enable|disable|clear|wait|join|split|read|resolve|update|install|uninstall|restart|sort|measure|format)')
# ending: (a line that can be one of its code, a line that is hardly anything else)
_KINDS = {
    'ps1': (r'\$[\w:{(]|' + _VERB + r'-[a-z]{2,30}\b|[{}()\]]|\[[\w.\[\]]{2,60}\](?:::|\$|\()|(?:if|elseif|foreach|while|switch|for|until|catch|param)\s?\(|'
            r'(?:function|filter)\s+[\w:-]+\s*[({]?\s*$|(?:try|else|finally|do|begin|process|end|catch)\s*\{|[&.]\s+["$\'(]|["\']@|\|',
            r'\$[\w:]+\s*=|' + _VERB + r'-[a-z]{2,30}\b|\$[\w:]+\.\w'),
    'bat': (r'@|rem\b|::|:\w+\s*$|set\s+(?:/[ap]\s|"?\w+=)|echo(?:\s|\.|$)|if\s+(?:/i\s+)?(?:not\s+)?(?:exist|defined|errorlevel|["%!])|'
            r'for\s+(?:/\w\s+)?.{0,40}%|goto\s+:?\w+\s*$|call\s+[:"%]|start\s+(?:["/]|\w+\.\w)|\)|["%]|[a-z]:\\|setlocal|endlocal|exit(?:\s|$)|cls\s*$|'
            r'pause\s*$|(?:cd|md|rd|del|copy|move|mkdir|rmdir|pushd|popd)\s+["%/\\.]|[\w.-]+\s+(?:[^\s/-]\S{0,200}\s+){0,3}(?:/|--?)[a-z?]',
            r'@echo off|set\s+(?:/[ap]\s|"?\w+=)|echo\s|if\s+(?:not\s+)?(?:exist|defined|errorlevel)|[\w.-]+\s+(?:[^\s/-]\S{0,200}\s+){0,3}/[a-z]'),
    'vbs': (r'dim\s+\w|set\s+[\w.()]+\s*=|on error (?:resume|goto)|end\s+(?:if|sub|function|with|select)|(?:else)?if\s.+\sthen|'
            r'(?:private |public )?(?:sub|function|class|const)\s+\w+|[\w.()"]+\s*=\s*\S|\w+\.\w+(?:[\s(.]|$)|next\b|loop\b|wend\b|\'|rem\b|'
            r'for\s+(?:each\s+)?\w+\s*(?:=|in\b)|else\s*$|do\b|while\s|call\s+\w|execute|with\s',
            r'dim\s+\w|set\s+\w+\s*=\s*\w+|on error resume next'),
    'js': (r'(?:var|let|const)\s+[\w${\[]|function\b|[})\](]|//|(?:if|for|while|switch|catch|with)\s*\(|return\b|(?:try|else|do)\s*\{|'
           r'[\w$]+(?:[.\[][\w$\]]+)*\s*(?:\(|[+-]?=)|.*[;{,]\s*$',
           r'(?:var|let|const)\s+[\w${\[]|(?:async )?function\b|\(function|[\w$]+(?:\.[\w$]+)+\s*\(.*;\s*$|(?:var )?\w+\s*=\s*new\s'),
}
_KINDS = {k: (re.compile(r'\s*(?:' + a + ')', re.I), re.compile(r'\s*(?:' + b + ')', re.I)) for k, (a, b) in _KINDS.items()}
_REMARKS = {'ps1': re.compile(r'<#.*?(?:#>|\Z)|^[ \t]*#[^\n]*', re.S | re.M), 'js': re.compile(r'/\*.*?(?:\*/|\Z)', re.S)}
# Endings that say "nothing to run here". Texts in another language's source files are not looked at: they are what they seem
ENDINGS = frozenset('txt text log dat data tmp bak old jpg jpeg png gif bmp webp ico mp3 mp4 wav pdf csv ini cfg'.split()) | {''}
NAMES = {'ps1': 'PowerShell', 'bat': 'a batch file', 'vbs': 'VBScript', 'js': 'JavaScript'}


def script_in(text):
    """(ending of a file with such code, is it more than a command or two), or ('', False) for a text that is no script."""
    text = text[:LINES * WIDE]
    best, most, long = '', MOSTLY, False
    for kind, (line, sure) in _KINDS.items():
        code = _REMARKS[kind].sub('', text) if kind in _REMARKS else text
        lines = [x[:WIDE] for x in code.splitlines() if x.strip()][:LINES]
        n = sum(1 for x in lines if line.match(x)) / max(1, len(lines))
        if n >= most and (n > most or not best) and sum(1 for x in lines if sure.match(x)) >= max(1, len(lines) * 0.05):
            best, most, long = kind, n, sum(len(re.split(r'[;|&]\s', x)) for x in lines) >= SHORT
    return best, long
