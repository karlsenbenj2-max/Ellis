# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Back doors on web servers (webdoor.py). Short fragments that are only read, never run or served; '~~' splits telling words so that no antivirus
takes this file for what it describes."""
import time
import unittest

from tests import _env  # noqa: F401
import engine as E
import webdoor as W

P = lambda s: s.replace('~~', '')
BAD = {
 'php ev post': ('a.php', "<?php @ev~~al($_PO~~ST['a']); ?>"),
 'php system get': ('a.php', "<?php sys~~tem($_GE~~T['c']); ?>"),
 'php backtick': ('a.php', "<?php echo `{$_REQ~~UEST['c']}`; ?>"),
 'php assert var': ('a.php', "<?php $f='ass'.'ert'; $f($_PO~~ST['x']); ?>"),
 'php var call': ('a.php', "<?php $_GE~~T['f']($_GE~~T['a']); ?>"),
 'php header': ('a.php', "<?php if(isset($_SERVER['HTTP_X_A'])){ ev~~al(base64_dec~~ode($_SERVER['HTTP_X_A'])); } ?>"),
 'php cookie': ('a.php', "<?php $c=$_COO~~KIE; $a=$c['a']; $a($c['b']); ?>"),
 'php two steps': ('a.php', "<?php\n$cmd = $_REQ~~UEST['cmd'];\n$out = shell_ex~~ec($cmd . ' 2>&1');\necho $out;\n"),
 'php input': ('a.php', "<?php ev~~al(file_get_con~~tents('php://input')); ?>"),
 'php put': ('a.php', "<?php file_put~~_contents($_PO~~ST['n'], $_PO~~ST['d']); ?>"),
 'php create fn': ('a.php', "<?php $x=create_func~~tion('', $_PO~~ST['a']); $x(); ?>"),
 'php callback': ('a.php', "<?php array_map('ass'.'ert', array($_PO~~ST['a'])); call_user~~_func($_GE~~T['f'], $_GE~~T['a']); ?>"),
 'php preg e': ('a.php', "<?php preg_rep~~lace('/.*/e', $_PO~~ST['a'], ''); ?>"),
 'phtml': ('a.phtml', "<html><?php sys~~tem($_GE~~T['c']); ?></html>"),
 'php in picture': ('a.jpg', "\xff\xd8\xff\xe0<?php sys~~tem($_GE~~T['c']); ?>"),
 'htaccess': ('.htaccess', "AddType application/x-httpd-php .jpg\n"),
 'user.ini': ('.user.ini', "auto_prepend~~_file=a.jpg\n"),
 'aspx ev': ('a.aspx', '<%@ Page Language="Jscript"%><%ev~~al(Request.Item["a"],"unsafe");%>'),
 'aspx cmd': ('a.aspx', '<%@ Page Language="C#"%><script runat="server">void Page_Load(object s, EventArgs e){ var p=new System.Diagnostics.Process(); p.StartInfo.FileName="cm~~d.exe"; p.StartInfo.Arguments="/c "+Request["c"]; p.StartInfo.UseShellExecute=false; p.Start(); }</script>'),
 'aspx load': ('a.ashx', '<%@ WebHandler Language="C#" Class="H"%>public class H:IHttpHandler{ public void ProcessRequest(HttpContext c){ System.Reflection.Assem~~bly.Load(Convert.FromBase64~~String(c.Request["a"])).CreateInstance("U").Equals(c);} }'),
 'asp exec': ('a.asp', '<%ex~~ecute(request("a"))%>'),
 'asp shell': ('a.asp', '<%Set s=Server.CreateObject("WSc~~ript.Shell"):Response.Write s.Ex~~ec("cmd /c "&Request("c")).StdOut.ReadAll%>'),
 'jsp cmd': ('a.jsp', '<%@ page import="java.io.*"%><% Process p = Runtime.getRun~~time().ex~~ec(request.getParameter("c")); %>'),
 'jsp load': ('a.jsp', '<%! class U extends ClassLoader{ U(ClassLoader c){super(c);} public Class g(byte[] b){return super.define~~Class(b,0,b.length);} } %><% new U(this.getClass().getClassLoader()).g(java.util.Base64.getDecoder().decode(request.getParameter("a"))).newInstance(); %>'),
 'perl cgi': ('a.pl', "#!/usr/bin/perl\nuse CGI; my $q=CGI->new; print `${\\ $q->param('c')}`; sys~~tem($q->param('c'));\n"),
 'flask ev': ('a.py', "from flask import Flask, request\napp=Flask(__name__)\n~~@app.route('/x')\ndef x():\n    ex~~ec(request.form['c'])\n    return ''\n"),
 'ruby': ('a.rb', "require 'sinatra'\nget '/x' do\n  `#{params[:c]}`\nend\n"),
 'php, looked up first': ('a.php', "<?php $c = isset($_GE~~T['c']) ? $_GE~~T['c'] : ''; if ($c) { passt~~hru($c); } ?>"),
 'php, name turned round': ('a.php', "<?php $f = strrev('metsys'); $f($_REQ~~UEST['x']); ?>"),
 'php, old page ending': ('a.php5', "<?php sys~~tem($_GE~~T['c']); ?>"),
 'picture run as a page': ('.htaccess', '<FilesMatch "logo\\.png">\n  SetHandler application/x-httpd-php\n</FilesMatch>\n'),
 'aspx, by a variable': ('a.aspx', '<%@ Page Language="C#"%><script runat="server">void Page_Load(object s, EventArgs e){ string c = Request.Form["c"]; var p = new System.Diagnostics.ProcessStart~~Info("cmd.exe", "/c " + c); }</script>'),
 'php, a remark that is none': ('a.php', "<?php $x = ' /* '; sys~~tem($_GE~~T['c']); $y = ' */ '; ?>"),
}
FINE = {
 'php form': ('a.php', "<?php $n = htmlspecialchars($_PO~~ST['name']); mail('a@example.com', 'Hi', $n); echo 'Thanks'; ?>"),
 'php upload': ('a.php', "<?php $t = 'up/' . uniqid() . '.png'; if (getimagesize($_FILES['f']['tmp_name'])) { move_uploaded~~_file($_FILES['f']['tmp_name'], $t); } ?>"),
 'php router': ('a.php', "<?php $a = $_GE~~T['action'] ?? 'index'; if (in_array($a, ['index','show'])) { call_user~~_func([$controller, $a]); } ?>"),
 'php exec': ('a.php', "<?php ex~~ec('convert ' . escapeshellarg($_PO~~ST['f']) . ' out.png', $o); ?>"),
 'aspx': ('a.aspx', '<%@ Page Language="C#"%><script runat="server">void Page_Load(object s, EventArgs e){ Label1.Text = Server.HtmlEncode(Request["c"]); }</script>'),
 'htaccess': ('.htaccess', "RewriteEngine On\nRewriteRule ^(.*)$ index.php [QSA,L]\n"),
 'express': ('a.js', "const e=require('express'),c=require('child_pro~~cess');const a=e();\na.get('/v',(req,res)=>c.ex~~ec('git rev-parse HEAD',(x,o)=>res.send(o)));\na.listen(80);\n"),
 'php, own command': ('a.php', "<?php $v = shell_ex~~ec('git rev-parse HEAD 2>&1'); echo $v . $_GE~~T['x']; ?>"),
 'php, a hole in an honest page': ('a.php', "<?php $f = $_PO~~ST['f']; sys~~tem('convert ' . $f . ' out.png'); ?>"),
 'php, checked first': ('a.php', "<?php $f = in_array($_GE~~T['f'], $known) ? $_GE~~T['f'] : 'a'; $f($_GE~~T['a']); ?>"),
 'php, saves a note': ('a.php', "<?php file_put~~_contents('notes/' . date('U') . '.txt', $_PO~~ST['note']); ?>"),
 'php, method of an object': ('a.php', "<?php $db->ex~~ec($sql); $q = $_GE~~T['q']; $model->ex~~ec($q); ?>"),
 'php, text about it': ('a.php', "<?php // never write sys~~tem($_GE~~T['c']);\n echo 'x'; echo $_GE~~T['a']; ?>"),
 'php, backquotes of a database': ('a.php', "<?php $t = $_GE~~T['t']; $s = 'SELECT `id`,`name` FROM x'; ?>"),
 'asp, runs a query': ('a.asp', '<% id = Request("id") : Set rs = conn.Ex~~ecute("SELECT * FROM t WHERE id=" & CInt(id)) %>'),
 'jsp, a greeting': ('a.jsp', '<% String n = request.getParameter("n"); out.print(esc(n)); java.util.regex.Matcher m = p.matcher(n); %>'),
 'perl, a form': ('a.pl', "use CGI; my $q = CGI->new; my $n = $q->param('n'); print escapeHTML($n); sys~~tem('ls');\n"),
 'ruby, a list': ('a.rb', "def show\n  @x = Item.find(params[:id])\n  sys~~tem('ls')\nend\n"),
 'python, a calculator': ('a.py', "from flask import request\ndef x():\n    return str(ev~~al(request.form['sum']))\n"),
 'the server of Wordfence': ('.user.ini', "auto_prepend~~_file = '/var/www/wordfence-waf.php'\n"),
 'pages without an ending': ('.htaccess', "AddType application/x-httpd-php .php .phtml\nAddType image/webp .webp\n"),
}


def rate(name, text):
    r = E.new_result('')
    E.analyze_blob(r, name, P(text).encode('latin1'), E.new_ctx(), 0)
    E.finalize(r)
    return r['score'], [x[1] for x in r['reasons']]


class WebDoor(unittest.TestCase):
    def test_pages_that_obey_a_visitor(self):
        for k, x in BAD.items():
            with self.subTest(k):
                self.assertGreaterEqual(rate(*x)[0], 45)

    def test_honest_pages(self):
        for k, x in FINE.items():
            with self.subTest(k):
                score, why = rate(*x)
                self.assertLess(score, 20, why)

    def test_names_that_are_put_together(self):
        self.assertEqual([W._folded(x) for x in ("'ab'.'cd'", "strrev('dcba')", '"a" . "b" . \'c\'', "base64_" "decode('YWJjZA==')", '$x', 'f($y)')], ['abcd', 'abcd', 'abc', 'abcd', '', ''])

    def test_remarks(self):
        for a, b in (("a // b\nc", 'a  \nc'), ('a /* b */ c', 'a   c'), ('"/*" a "*/"', '"/*" a "*/"'), ('a /* b', 'a  /* b'), ("'http://x' # y", "'http://x'  ")):
            with self.subTest(a):
                self.assertEqual(W._without_remarks(a), b)

    def test_large_files_do_not_take_long(self):
        for ext, part in (('php', "$a=$_GE~~T['b'];"), ('php', '$a('), ('php', '`'), ('php', "$a='b'.'c';"), ('php', '/* '), ('php', 'call_user~~_func('), ('php', "preg_rep~~lace('"), ('asp', 'Request('), ('asp', 'a = b\n'),
                          ('jsp', 'request.getParameter("a").ex~~ec("'), ('js', 'var a = req.body;'), ('pl', '$a = $b;'), ('py', 'a = request.form;'), ('rb', 'a = params[')):
            with self.subTest(ext + ' ' + part[:12]):
                start = time.perf_counter()
                W.signs(ext, P("$_GET params[ request.form request.getParameter( req.body Request( param(\n" + part * (600_000 // len(part))))
                self.assertLess(time.perf_counter() - start, 5)
        start = time.perf_counter()
        W.server_settings('.htaccess', 'AddType application/x-httpd-php ' + ' .a' * 100_000 + '<Files jpg>' * 50_000)
        self.assertLess(time.perf_counter() - start, 5)


if __name__ == '__main__':
    unittest.main()
