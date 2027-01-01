# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Riza Karlsen
"""Honest scripts that come close to what the rules for scripts look for: updaters, bots, backups, sign-in pages, build tools. None may set off a
warning. Made-up programs, only read as text; words that could alarm a scanner are split up."""
import unittest

from tests import _env  # noqa: F401
import engine as E
import fetchrun as F

CALM = [
    ('py: video fetched, converted with ffmpeg', 'clip.py', '''
import requests, sub~~process
VIDEO = "https://media.ourschool.edu/lectures/week1.mp4"
def fetch():
    r = requests.get(VIDEO, timeout=60)
    r.raise_for_status()
    with open("week1.mp4", "wb") as f:
        f.write(r.content)
def convert():
    sub~~process.run(["ffmpeg", "-i", "week1.mp4", "-vn", "week1.mp3"], check=True)
fetch()
convert()
'''),
    ('py: data set fetched and unpacked with tar', 'data.py', '''
import urllib.request, sub~~process
url = "https://data.rain-mirror.net/2026/rain.tar.gz"
urllib.request.urlre~~trieve(url, "rain.tar.gz")
sub~~process.check_call(["tar", "xzf", "rain.tar.gz"])
'''),
    ('py: installs the version the server names', 'pipup.py', '''
import requests, sub~~process, sys
latest = requests.get("https://pkgs.contoso.com/tool/latest.txt").text.strip()
sub~~process.run([sys.executable, "-m", "pip", "install", "ourtool==" + latest], check=True)
'''),
    ('py: job worker, ffmpeg with names from an API', 'worker.py', '''
import requests, sub~~process, time
while True:
    job = requests.get("https://jobs.ourstudio.tv/next", headers={"X-Key": KEY}).json()
    if job:
        sub~~process.run(["ffmpeg", "-i", job["input"], "-c:v", "libx264", job["output"]], check=True)
    time.sleep(5)
'''),
    ('py: flask, git log through a variable', 'weblog.py', '''
from flask import Flask, request
import sub~~process
app = Flask(__name__)
@app.route("/log")
def log():
    branch = request.args.get("branch", "main")
    cmd = ["git", "log", "--oneline", "-20", branch, "--"]
    out = sub~~process.run(cmd, capture_output=True, text=True, cwd="/srv/repo")
    return "<pre>" + out.stdout + "</pre>"
'''),
    ('py: flask, a table of own commands', 'remote.py', '''
from flask import Flask, abort
import sub~~process
app = Flask(__name__)
COMMANDS = {"lights_on": ["/opt/home/lights.sh", "on"], "lights_off": ["/opt/home/lights.sh", "off"]}
@app.route("/do/<action>", methods=["POST"])
def do(action):
    if action not in COMMANDS:
        abort(404)
    sub~~process.run(COMMANDS[action], check=True)
    return "ok"
'''),
    ('py: mqtt home automation, table of commands', 'mqtt_pc.py', '''
import paho.mqtt.client as mqtt
import sub~~process
COMMANDS = {"sleep": "rundll32.exe powrprof.dll,SetSuspendState 0,1,0", "mute": "nircmd.exe mutesysvolume 1"}
def on_message(client, userdata, msg):
    what = msg.payload.decode()
    if what in COMMANDS:
        sub~~process.run(COMMANDS[what], shell=True)
c = mqtt.Client()
c.on_message = on_message
c.connect("homeassistant.local", 1883)
c.subscribe("pc/command")
c.loop_forever()
'''),
    ('py: mqtt, command from userdata settings', 'bell.py', '''
import paho.mqtt.client as mqtt, sub~~process
def on_message(client, userdata, msg):
    if msg.topic == "door/bell":
        sub~~process.Popen([userdata["player"], userdata["sound"]])
c = mqtt.Client(userdata={"player": "aplay", "sound": "/home/example/ding.wav"})
c.on_message = on_message
c.connect("homeassistant.local")
c.loop_forever()
'''),
    ('py: discord bot, yt-dlp with the link given', 'musicbot.py', '''
import discord, sub~~process
from discord.ext import commands
bot = commands.Bot(command_prefix="!", intents=discord.Intents.default())
@bot.command()
async def play(ctx, url: str):
    sub~~process.run(["yt-dlp", "-x", "--audio-format", "mp3", "-o", "song.mp3", "--", url], check=True)
    ctx.voice_client.play(discord.FFmpegPCMAudio("song.mp3"))
bot.run(TOKEN)
'''),
    ('py: telegram bot, converts a document sent to it', 'pdfbot.py', '''
import telebot, sub~~process
bot = telebot.TeleBot(TOKEN)
@bot.message_handler(commands=["ping"])
def ping(message):
    host = message.text.split()[-1]
    out = sub~~process.run(["ping", "-n", "3", host], capture_output=True, text=True)
    bot.reply_to(message, out.stdout)
bot.polling()
'''),
    ('py: telegram notifier of a build', 'notify.py', '''
import requests, sub~~process
out = sub~~process.run(["make", "all"], capture_output=True, text=True)
requests.post("https://api.telegram.org/bot%s/sendMessage" % TOKEN, json={"chat_id": ME, "text": out.stdout[-3000:]})
'''),
    ('py: uploads saved games, words seed and password near', 'saves.py', '''
import os, random, requests
from pathlib import Path
user, password = os.environ["SAVE_USER"], os.environ["SAVE_PASSWORD"]
random.seed()
ROOT = Path.home() / "Saved Games" / "Farmland"
for folder, _, names in os.walk(ROOT):
    for n in names:
        p = os.path.join(folder, n)
        requests.post("https://saves.farmland-game.com/upload", files={"f": open(p, "rb")}, auth=(user, password))
'''),
    ('py: backup to own server, disaster recovery', 'backup.py', '''
"""Nightly backup for disaster recovery. The password of the WebDAV account comes from the environment."""
import glob, os, requests
AUTH = ("backup", os.environ["BACKUP_PASSWORD"])
HOME = os.path.expanduser("~")
for p in glob.glob(HOME + "/Documents/**/*.docx", recursive=True):
    with open(p, "rb") as f:
        requests.put("https://cloud.our-family.net/dav/" + os.path.basename(p), data=f, auth=AUTH)
'''),
    ('py: crash reporter', 'crash.py', '''
import platform, requests, sys, traceback
def hook(t, v, tb):
    requests.post("https://crash.paintbox-app.com/v1", json={"os": platform.platform(), "trace": "".join(traceback.format_exception(t, v, tb))})
    sys.__excepthook__(t, v, tb)
sys.excepthook = hook
'''),
    ('py: screenshot for support, own site', 'feedback.py', '''
import io, requests
from PIL import ImageGrab
img = ImageGrab.grab()
b = io.BytesIO()
img.save(b, "PNG")
requests.post("https://support.paintbox-app.com/ticket", files={"shot": b.getvalue()}, data={"text": input("What went wrong? ")})
'''),
    ('py: fabric deployment', 'fabfile.py', '''
from fabric import Connection, task
@task
def deploy(c):
    with Connection("deploy@~~www.our-club.org") as r:
        r.put("dist/site.tar.gz", "/tmp/site.tar.gz")
        r.run("tar xzf /tmp/site.tar.gz -C /srv/www && sudo systemctl reload nginx")
'''),
    ('py: selenium test, picture to the test server', 'test_ui.py', '''
from selenium import webdriver
import requests
d = webdriver.Chrome()
d.get("https://staging.our-club.org/login")
d.find_element("name", "password").send_keys("test")
d.save_screenshot("login.png")
requests.post("https://ci.our-club.org/shots", files={"f": open("login.png", "rb")})
'''),
    ('py: websocket agent of a printer', 'printagent.py', '''
import asyncio, json, sub~~process, websockets
async def main():
    async with websockets.connect("wss://print.our-shop.com/agent") as ws:
        async for message in ws:
            job = json.loads(message)
            sub~~process.run(["lp", "-d", job["printer"], "/spool/" + str(int(job["id"])) + ".pdf"])
asyncio.run(main())
'''),
    ('js: extension shows a price it fetched', 'background.js', '''
chrome.action.onClicked.addListener(async (tab) => {
  const res = await fetch("https://api.pricewatch.shop/v1/price?u=" + encodeURIComponent(tab.url));
  const data = await res.json();
  chrome.scripting.execute~~Script({ target: { tabId: tab.id }, func: showPrice, args: [data] });
});
function showPrice(d) { const e = document.createElement("div"); e.textContent = d.price; document.body.append(e); }
'''),
    ('js: saves json, then a pattern runs over the name', 'fonts.js', '''
const fs = require("fs");
async function main() {
  const res = await fetch("https://fonts.our-studio.tv/list.json");
  const list = await res.text();
  const file = "fonts-2026.json";
  fs.writeFileSync(file, list);
  const year = /fonts-(\\d+)/.ex~~ec(file)[1];
  console.log(year);
}
main();
'''),
    ('js: saves json and loads it with require', 'i18n.js', '''
const fs = require("fs"); const got = require("got");
(async () => {
  const { body } = await got("https://translate.our-studio.tv/export/de.json");
  fs.writeFileSync("./de.json", body);
  const de = require("./de.json");
  console.log(Object.keys(de).length);
})();
'''),
    ('js: express, git log with execFile', 'server.js', '''
const express = require("express"); const { exec~~File } = require("child_pro~~cess");
const app = express();
app.get("/log", (req, res) => {
  exec~~File("git", ["log", "-20", "--", req.query.file], (e, out) => res.type("text").send(out));
});
app.listen(3000);
'''),
    ('js: express, own table of scripts', 'jobs.js', '''
const express = require("express"); const { ex~~ec } = require("child_pro~~cess");
const JOBS = { build: "npm run build", test: "npm test" };
const app = express();
app.post("/jobs/:name", (req, res) => {
  const job = JOBS[req.params.name];
  if (!job) return res.sendStatus(404);
  ex~~ec(job, (e, out) => res.send(out));
});
app.listen(3000, "127.0.0.1");
'''),
    ('js: own npm registry, publishes with the key of .npmrc', 'publish.js', '''
const fs = require("fs"); const os = require("os"); const path = require("path");
const rc = fs.readFileSync(path.join(os.homedir(), ".np~~mrc"), "utf8");
const token = rc.match(/_authToken=(.+)/)[1];
fetch("https://npm.contoso.com/ourtool/-/package/ourtool/dist-tags/latest", {
  method: "PUT", headers: { Authorization: "Bearer " + token }, body: JSON.stringify("2.1.0") }).then(r => console.log(r.status));
'''),
    ('js: discord bot, ffmpeg with the link', 'bot.js', '''
const { Client } = require("discord.js"); const { sp~~awn } = require("child_pro~~cess");
const client = new Client({ intents: [1, 512] });
client.on("messageCreate", (message) => {
  if (!message.content.startsWith("!gif ")) return;
  const link = message.content.slice(5).trim();
  const p = sp~~awn("ffmpeg", ["-i", link, "-t", "5", "out.gif"]);
  p.on("close", () => message.reply({ files: ["out.gif"] }));
});
client.login(process.env.TOKEN);
'''),
    ('js: telegraf bot, table of own scripts', 'ops.js', '''
const { Telegraf } = require("telegraf"); const { ex~~ec } = require("child_pro~~cess");
const bot = new Telegraf(process.env.BOT); const SCRIPTS = { status: "systemctl status web", restart: "systemctl restart web" };
bot.on("text", (ctx) => {
  const script = SCRIPTS[ctx.message.text];
  if (script) ex~~ec(script, (e, out) => ctx.reply(out));
});
bot.launch();
'''),
    ('js: electron wallet, paste and donate buttons', 'wallet.js', '''
const { clip~~board, ipcMain } = require("electron");
const DONATE = "0x52908400098527886E0F7030069857D2E4169EE7";
ipcMain.handle("paste-recipient", () => clip~~board.readText().trim());
ipcMain.handle("copy-donation", () => { clip~~board.writeText(DONATE); });
'''),
    ('js: dev server, reload over a socket', 'dev.js', '''
const http = require("http"); const fs = require("fs"); const { WebSocketServer } = require("ws"); const { sp~~awn } = require("child_pro~~cess");
const s = http.createServer((req, res) => fs.createReadStream("public" + req.url).pipe(res)).listen(8080);
const wss = new WebSocketServer({ server: s });
fs.watch("src", () => { sp~~awn("npm", ["run", "build"]).on("close", () => wss.clients.forEach(c => c.send("reload"))); });
'''),
    ('js: userscript, csrf word of the page itself', 'helper.user.js', '''
// ==UserScript==
// @name     Forum helper
// @match    https://forum.our-club.org/*
// @grant    none
// ==/UserScript==
(function () {
  const csrf = document.cookie.match(/csrf=([^;]+)/)[1];
  document.querySelector("#mark").onclick = () =>
    fetch("https://forum.our-club.org/api/read-all", { method: "POST", headers: { "X-CSRF-Token": csrf } });
})();
'''),
    ('js: extension, cookies of its own site', 'session.js', '''
async function session() {
  const all = await chrome.cookies.getAll({ domain: "pricewatch.shop" });
  const sid = all.find(c => c.name === "sid");
  return fetch("https://api.pricewatch.shop/v1/me", { headers: { "X-Session": sid.value } });
}
chrome.runtime.onMessage.addListener((m, s, r) => { session().then(x => x.json()).then(r); return true; });
'''),
    ('js: sign-up page, show password, newsletter', 'signup.js', '''
document.querySelectorAll('input[type="password"]').forEach((p) => {
  p.nextElementSibling.onclick = () => { p.type = p.type === "password" ? "text" : "password"; };
});
const mail = document.querySelector("#mail");
document.querySelector("#news").onclick = () => fetch("https://api.our-shop.com/newsletter", { method: "POST", body: JSON.stringify({ email: mail.value }) });
'''),
    ('js: token page, copy the contract address, check an address', 'token.js', '''
const isAddress = (a) => /^0x[a-fA-F0-9]{40}$/.test(a);
document.querySelector("#copy").addEventListener("click", () => {
  navigator.clipboard.writeText("0x52908400098527886E0F7030069857D2E4169EE7");
});
document.querySelector("#to").addEventListener("input", (e) => e.target.classList.toggle("bad", !isAddress(e.target.value)));
'''),
    ('js: sentry style telemetry', 'telemetry.js', '''
const os = require("os");
function report(err) { return fetch("https://telemetry.paintbox-app.com/e", { method: "POST", body: JSON.stringify({ node: process.version, env: process.env.NODE_ENV, os: os.platform(), msg: err.stack }) }); }
process.on("uncaughtException", report);
'''),
    ('js: playwright test', 'login.spec.ts', '''
import { test, expect } from "@playwright/test";
test("login", async ({ page }) => {
  await page.goto("https://staging.our-club.org/login");
  await page.fill('input[type="password"]', process.env.TEST_PW!);
  await page.evaluate(() => localStorage.setItem("seen", "1"));
  await expect(page).toHaveURL(/home/);
});
'''),
    ('php: WordPress theme puts a logo in with include', 'header.php', '''
<?php /** Theme header */ ?>
<header class="site"><a href="<?php echo esc_url( home_url() ); ?>">
<?php include get_template_directory() . '/images/logo.svg'; ?>
</a><?php wp_nav_menu( array( 'theme_location' => 'main' ) ); ?></header>
'''),
    ('php: admin page, name of a table in back quotes', 'table.php', '''
<?php
require 'db.php';
$table = $_GET['table'];
$tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
if (!in_array($table, $tables, true)) { http_response_code(404); exit; }
$rows = $pdo->query("SELECT * FROM `$table` LIMIT 50")->fetchAll();
foreach ($rows as $r) { echo '<tr><td>' . implode('</td><td>', array_map('htmlspecialchars', $r)) . '</td></tr>'; }
'''),
    ('php: small router with a list of allowed actions', 'ajax.php', '''
<?php
$action = $_POST['action'];
if (!in_array($action, array('list_items', 'save_item'), true)) { die('no'); }
echo json_encode(call_user_func($action, $_POST['item']));
function list_items($x) { return array(); }
function save_item($x) { return true; }
'''),
    ('php: WordPress plugin, settings and a remote check', 'plugin.php', '''
<?php
/* Plugin Name: Opening hours */
add_action('admin_post_oh_save', function () {
  check_admin_referer('oh'); update_option('oh_text', sanitize_text_field($_POST['text'])); wp_safe_redirect(admin_url()); });
$r = wp_remote_get('https://api.openinghours-plugin.com/v1/latest');
'''),
    ('php: geo data base fetched and unpacked', 'geo.php', '''
<?php
$tmp = '/tmp/geo.tar.gz';
file_put_contents($tmp, file_get_contents('https://download.geo-data.com/city.tar.gz'));
ex~~ec('tar xzf /tmp/geo.tar.gz -C /srv/geo');
'''),
    ('php: ordinary login page', 'login.php', '''
<?php session_start();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  $q = $pdo->prepare('SELECT hash FROM users WHERE mail = ?'); $q->execute([$_POST['mail']]);
  if (password_verify($_POST['password'], $q->fetchColumn())) { $_SESSION['u'] = $_POST['mail']; header('Location: /'); exit; } } ?>
<form method="post"><input name="mail"><input type="password" name="password"><button>Sign in</button></form>
'''),
    ('php: image resized with a program', 'thumb.php', '''
<?php
$w = (int) $_GET['w']; $f = basename($_GET['f']);
ex~~ec('convert ' . escapeshellarg("/srv/img/$f") . " -resize {$w}x /srv/thumb/" . escapeshellarg($f));
'''),
    ('rb: table name in back quotes', 'admin.rb', '''
get "/table/:name" do
  table = params[:name]
  halt 404 unless DB.tables.include?(table.to_sym)
  DB.fetch("SELECT * FROM `#{table}` LIMIT 50").all.to_json
end
'''),
    ('aspx/ashx: runs a report by its number', 'report.ashx', '''
<%@ WebHandler Language="C#" Class="ReportHandler" %>
public class ReportHandler : IHttpHandler {
  public void ProcessRequest(HttpContext context) {
    var runner = new ReportRunner(Settings.Db);
    context.Response.Write(runner.Run(context.Request["id"]));
  }
  public bool IsReusable { get { return false; } }
}
'''),
    ('ps1: installer from the folder that is in the registry', 'sqltool.ps1', '''
$dir = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\150\\Tools\\ClientSetup').Path
[void][Reflection.Assembly]::LoadFrom("$dir\\Microsoft.SqlServer.Smo.dll")
$s = New-Object Microsoft.SqlServer.Management.Smo.Server 'localhost'
$s.Databases | Select-Object Name, Size
'''),
    ('ps1: starts a program whose folder is in the registry', 'veeam.ps1', '''
$path = (Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\OurBackup').InstallDir
Inv~~oke-Expression "& '$path\\backup.exe' --job nightly"
if ($LASTEXITCODE -ne 0) { Write-EventLog -LogName Application -Source OurBackup -EventId 1 -Message 'failed' }
'''),
    ('ps1: a build makes .npmrc and uploads the package', 'ci.ps1', '''
"//npm.contoso.com/:_authToken=$env:NPM_TOKEN" | Out-File .np~~mrc -Encoding ascii
npm pack
cu~~rl.exe -F "file=@ourtool-2.1.0.tgz" https://files.contoso.com/upload
'''),
    ('ps1: ssh key for a new server, public half', 'addkey.ps1', '''
$pub = Get-Content "$env:USERPROFILE\\.ssh\\id_ed25519.pub"
Invoke-Rest~~Method -Method Post -Uri 'https://api.our-cloud.net/v1/keys' -Headers @{ 'X-Key' = $env:CLOUD_KEY } -Body (@{ name = $env:COMPUTERNAME; key = $pub } | ConvertTo-Json)
'''),
    ('ps1: remote administration', 'inventory.ps1', '''
$pcs = Get-Content .\\pcs.txt
Invoke-Command -ComputerName $pcs -ScriptBlock { Get-CimInstance Win32_OperatingSystem | Select-Object CSName, Version, LastBootUpTime } |
  Export-Csv inventory.csv -NoTypeInformation
Send-MailMessage -To it@~~contoso.com -From it@~~contoso.com -Subject Inventory -Attachments inventory.csv -SmtpServer mail.contoso.com
'''),
    ('ps1: clipboard to the own paste service', 'paste.ps1', '''
$t = Get-Clip~~board -Raw
$r = Invoke-Rest~~Method -Method Post -Uri 'https://paste.our-family.net/api' -Body $t
Set-Clip~~board $r.url
'''),
    ('ps1: clipboard to the own Discord channel', 'share.ps1', '''
$text = Get-Clip~~board
Invoke-Rest~~Method -Method Post -Uri $env:HOOK -ContentType 'application/json' -Body (@{ content = $text } | ConvertTo-Json)
'''),
    ('ps1: backup of a folder over webdav', 'dav.ps1', '''
Compress-Archive "$env:USERPROFILE\\Documents\\Books" "$env:TEMP\\books.zip" -Force
$c = Get-StoredCredential -Target cloud
Invoke-Web~~Request -Method Put -Uri 'https://cloud.our-family.net/dav/books.zip' -InFile "$env:TEMP\\books.zip" -Credential $c
'''),
    ('ps1: all settings in the log of a build', 'env.ps1', '''
Get-ChildItem env: | Sort-Object Name | Format-Table -AutoSize
$body = @{ build = $env:BUILD_ID; state = 'started' } | ConvertTo-Json
Invoke-Rest~~Method -Method Post -Uri 'https://ci.contoso.com/hook' -Body $body
'''),
    ('bat: uploads logs', 'logs.bat', '''
@echo off
7z a logs.zip C:\\ProgramData\\OurService\\logs\\*.log
cu~~rl -F "file=@logs.zip" https://support.paintbox-app.com/upload
'''),
    ('sh: installs a tool from its site', 'install.sh', '''
#!/bin/sh
set -e
cu~~rl -fsSL https://dl.paintbox-app.com/linux/paintbox.tar.gz -o /tmp/paintbox.tar.gz
echo "$SUM  /tmp/paintbox.tar.gz" | sha256sum -c -
tar xzf /tmp/paintbox.tar.gz -C /opt && ln -sf /opt/paintbox/paintbox /usr/local/bin/paintbox
'''),
    ('package.json: reads the version with curl and node -pe', 'package.json', '''
{"name": "ourtool", "version": "2.1.0", "scripts": {"prepare": "cu~~rl -s https://npm.contoso.com/ourtool/latest | no~~de -pe \\"JSON.parse(require('fs').readFileSync(0)).version\\" > LATEST", "test": "jest"}}
'''),
    ('hook: last tag with curl and perl -ne', '.husky/pre-commit', '''
#!/bin/sh
last=$(cu~~rl -s https://git.our-club.org/api/tags | per~~l -ne 'print $1 if /"name":"([^"]+)"/')
echo "last release: $last"
npx lint-staged
'''),
    ('tasks.json: starts the dev server at opening', '.vscode/tasks.json', '''
{"version": "2.0.0", "tasks": [{"label": "dev", "type": "shell", "command": "npm run dev", "runOptions": {"runOn": "folderOpen"}}]}
'''),
    ('html: sends on to a help page with the support address', 'contact.html', '''
<!doctype html><title>Contact</title><script>location.href = "https://www.our-shop.com/contact?to=support@~~our-shop.com";</script>
'''),
    ('html: token page with copy button', 'token.html', '''
<!doctype html><title>Our token</title><button id="c">Copy contract address</button><input id="to"><script>
const ok = (a) => /^0x[a-fA-F0-9]{40}$/.test(a);
document.querySelector("#c").onclick = () => navigator.clipboard.writeText("0x52908400098527886E0F7030069857D2E4169EE7");
document.querySelector("#to").oninput = (e) => { e.target.style.color = ok(e.target.value) ? "green" : "red"; };
</script>
'''),
    ('html: search field, shortcuts', 'search.html', '''
<!doctype html><title>Docs</title><input id="q"><script>
document.addEventListener("keydown", (e) => { if (e.key === "/") document.querySelector("#q").focus(); });
document.querySelector("#q").oninput = (e) => fetch("https://search.our-docs.org/?q=" + encodeURIComponent(e.target.value)).then(r => r.json()).then(show);
</script>
'''),
    ('java: loads a driver from Maven Central', 'Libs.java', '''
import java.net.*;
public class Libs {
  static Class<?> driver() throws Exception {
    URL jar = new URL("https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/3.45.0.0/sqlite-jdbc-3.45.0.0.jar");
    URLClassLo~~ader loader = new URLClassLo~~ader(new URL[] { jar }, Libs.class.getClassLoader());
    return Class.forName("org.sqlite.JDBC", true, loader);
  }
}
'''),
    ('java: game launcher fetches and starts the game', 'Launcher.java', '''
import java.net.*; import java.nio.file.*;
public class Launcher {
  public static void main(String[] a) throws Exception {
    Path jar = Paths.get(System.getProperty("user.home"), ".blockworld", "client.jar");
    try (var in = new URL("https://cdn.blockworld-game.com/client.jar").openStream()) { Files.copy(in, jar, StandardCopyOption.REPLACE_EXISTING); }
    new Pro~~cessBuilder("java", "-jar", jar.toString()).inheritIO().start();
  }
}
'''),
    ('go: build agent sends its output to a log server', 'agent.go', '''
package main
import ("io"; "net"; "os"; "os/exec")
func main() {
	logs, err := net.Dial("tcp", "logs.contoso.com:5170")
	if err != nil { panic(err) }
	defer logs.Close()
	cmd := ex~~ec.Command("sh", "-c", "make all")
	cmd.Stdout = io.MultiWriter(os.Stdout, logs)
	cmd.Stderr = cmd.Stdout
	cmd.Run()
}
'''),
    ('lua: fetches settings and prints them', 'conf.lua', '''
local http = require("socket.http")
local body = http.request("https://game.our-family.net/motd.txt")
print(body)
'''),
    ('r: lesson fetches data', 'lesson.r', '''
download.file("https://data.our-school.edu/rain.csv", "rain.csv")
d <- read.csv("rain.csv")
plot(d$year, d$mm)
'''),
    ('rb: fetches an archive and unpacks it', 'fetch.rb', '''
require "open-uri"
File.binwrite("rain.tar.gz", URI.open("https://data.our-school.edu/rain.tar.gz").read)
sys~~tem("tar xzf rain.tar.gz")
'''),
    ('iss: ordinary setup', 'setup.iss', '''
[Setup]
AppName=Paintbox
DefaultDirName={autopf}\\Paintbox
[Files]
Source: "Paintbox.exe"; DestDir: "{app}"
[Registry]
Root: HKCU; Subkey: "Software\\Microsoft\\Windows\\CurrentVersion\\Run"; ValueType: string; ValueName: "Paintbox"; ValueData: """{app}\\Paintbox.exe"" /tray"
[Run]
Filename: "{app}\\Paintbox.exe"; Flags: nowait postinstall
Filename: "netsh"; Parameters: "advfirewall firewall add rule name=Paintbox dir=in action=allow program=""{app}\\Paintbox.exe"""; Flags: runhidden
'''),
    ('nsi: setup fetches the .NET runtime', 'setup.nsi', '''
Name "Paintbox"
Section
  SetOutPath "$INSTDIR"
  File "Paintbox.exe"
  inetc::get "https://dot.net/v1/windowsdesktop-runtime-8.0.1-win-x64.exe" "$TEMP\\net8.exe"
  ExecWait '"$TEMP\\net8.exe" /install /quiet /norestart'
SectionEnd
'''),
    ('ahk: reads the list of another window', 'tv.ahk', '''
ReadItem(hwnd, pid) {
  h := DllCall("OpenProcess", "UInt", 0x38, "Int", 0, "UInt", pid, "Ptr")
  p := DllCall("Virtual~~AllocEx", "Ptr", h, "Ptr", 0, "UPtr", 4096, "UInt", 0x1000, "UInt", 4, "Ptr")
  DllCall("Write~~ProcessMemory", "Ptr", h, "Ptr", p, "Ptr", &buf, "UPtr", 40, "Ptr", 0)
}
'''),
]
# These fetch a program and start it, or start with Windows: worth a hint, not a warning
HINT = [
    ('py: report fetched and opened', 'report.py', '''
import os, requests
r = requests.get("https://intranet.contoso.com/report.pdf", auth=("me", os.environ["PW"]))
open("report.pdf", "wb").write(r.content)
os.start~~file("report.pdf")
'''),
    ('py: installs Python from python.org', 'setup_python.py', '''
import urllib.request, sub~~process, os, tempfile
URL = "https://www.python.org/ftp/python/3.13.1/python-3.13.1-amd64.exe"
target = os.path.join(tempfile.gettempdir(), "python-3.13.1-amd64.exe")
urllib.request.urlre~~trieve(URL, target)
sub~~process.run([target, "/quiet", "PrependPath=1"], check=True)
'''),
    ('py: updater, own site, checks the hash', 'updater.py', '''
import hashlib, os, requests, sub~~process, sys, tempfile
BASE = "https://updates.paintbox-app.com/win/"
def main():
    info = requests.get(BASE + "latest.json", timeout=20).json()
    path = os.path.join(tempfile.gettempdir(), "PaintboxSetup.exe")
    r = requests.get("https://updates.paintbox-app.com/win/PaintboxSetup.exe", timeout=300)
    if hashlib.sha256(r.content).hexdigest() != info["sha256"]:
        sys.exit("bad hash")
    with open(path, "wb") as f:
        f.write(r.content)
    sub~~process.Popen([path, "/S"])
main()
'''),
    ('py: starts itself with Windows, portable tool copies itself', 'tray.py', '''
import os, shutil, sys, winreg
def install():
    folder = os.path.join(os.environ["LOCALAPPDATA"], "Programs", "TrayClock")
    os.makedirs(folder, exist_ok=True)
    target = os.path.join(folder, "TrayClock.exe")
    shutil.copy2(sys.executable, target)
    k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, winreg.KEY_SET_VALUE)
    winreg.SetValueEx(k, "TrayClock", 0, winreg.REG_SZ, target)
'''),
    ('js: updater, token in the header (basic, base64)', 'selfupdate.js', '''
const axios = require("axios"); const fs = require("fs"); const path = require("path"); const os = require("os");
const { sp~~awn } = require("child_pro~~cess");
async function update(user, pass) {
  const file = path.join(os.tmpdir(), "AgentSetup.exe");
  const res = await axios.get("https://downloads.contoso.com/agent/AgentSetup.exe", {
    responseType: "arraybuffer", headers: { Authorization: "Basic " + Buffer.from(user + ":" + pass).toString("base64") } });
  fs.writeFileSync(file, res.data);
  sp~~awn(file, ["/S"], { detached: true });
}
module.exports = update;
'''),
    ('js: game launcher fetches java and starts it', 'launcher.js', '''
const fs = require("fs"); const path = require("path"); const { sp~~awn } = require("child_pro~~cess"); const { app } = require("electron");
async function play() {
  const jar = path.join(app.getPath("userData"), "game.jar");
  const r = await fetch("https://cdn.blockworld-game.com/client/game.jar");
  fs.writeFileSync(jar, Buffer.from(await r.arrayBuffer()));
  sp~~awn("java", ["-Xmx4G", "-jar", jar], { detached: true });
}
'''),
    ('ps1: installs 7-Zip from its site', 'zip.ps1', '''
$out = "$env:TEMP\\7z2409-x64.exe"
Invoke-Web~~Request -Uri 'https://www.7-zip.org/a/7z2409-x64.exe' -OutFile $out
Start-Process $out -ArgumentList '/S' -Wait
Remove-Item $out
'''),
    ('bat: fetches and starts the own setup', 'get.bat', '''
@echo off
cu~~rl -L -o "%TEMP%\\PaintboxSetup.exe" https://updates.paintbox-app.com/win/PaintboxSetup.exe
start "" /wait "%TEMP%\\PaintboxSetup.exe" /S
del "%TEMP%\\PaintboxSetup.exe"
'''),
    ('ahk: keeps itself up to date', 'hotkeys.ahk', '''
#Requires AutoHotkey v2.0
Download "https://hotkeys.our-family.net/hotkeys_new.ahk", "hotkeys_new.ahk"
if FileExist("hotkeys_new.ahk")
  Run "hotkeys_new.ahk"
^!t::SendText FormatTime(, "yyyy-MM-dd")
'''),
    ('html: login page of a web app (own API)', 'login.html', '''
<!doctype html><html><head><title>Sign in - Our Shop</title></head><body>
<form id="f"><input name="mail" type="email" placeholder="you@~~example.com" ><input name="pw" type="password"><button>Sign in</button></form>
<script>document.querySelector("#f").onsubmit = async (e) => { e.preventDefault();
 const r = await fetch("https://api.our-shop.com/login", {method: "POST", body: new FormData(e.target)}); if (r.ok) location.href = "/home"; };</script></body></html>
'''),
    ('html: login page of an add-in for Outlook', 'addin.html', '''
<!doctype html><html><head><title>Our Shop for Outlook - sign in</title></head><body>
<form id="f"><input name="mail" type="email" placeholder="you@~~example.com" ><input name="pw" type="password"><button>Sign in</button></form>
<script>document.querySelector("#f").onsubmit = async (e) => { e.preventDefault();
 const r = await fetch("https://api.our-shop.com/login", {method: "POST", body: new FormData(e.target)}); if (r.ok) location.href = "/home"; };</script></body></html>
'''),
    ('html: login page with the demo address filled in', 'demo.html', '''
<!doctype html><html><head><title>Demo</title></head><body>
<form id="f"><input name="mail" type="email" placeholder="you@~~example.com" value="demo@~~our-shop.com"><input name="pw" type="password"><button>Sign in</button></form>
<script>document.querySelector("#f").onsubmit = async (e) => { e.preventDefault();
 const r = await fetch("https://api.our-shop.com/login", {method: "POST", body: new FormData(e.target)}); if (r.ok) location.href = "/home"; };</script></body></html>
'''),
    ('cs: updater of an app', 'Updater.cs', '''
using System.Diagnostics; using System.Net.Http; using System.IO;
class Updater {
  static async System.Threading.Tasks.Task Run() {
    var path = Path.Combine(Path.GetTempPath(), "PaintboxSetup.exe");
    var bytes = await new HttpClient().GetByteArrayAsync("https://updates.paintbox-app.com/win/PaintboxSetup.exe");
    await File.WriteAllBytesAsync(path, bytes);
    Process.Start(new ProcessStartInfo(path, "/S") { UseShellExecute = true });
  }
}
'''),
]


def rate(name, text):
    r = E.new_result('')
    r['name'] = name
    E.analyze_blob(r, name, text.replace('~~', '').encode(), E.new_ctx(), 0, path='C:/x/' + name)
    E.finalize(r)
    return r['score']


class Honest(unittest.TestCase):
    def test_calm(self):
        for what, name, text in CALM:
            with self.subTest(what):
                self.assertLess(rate(name, text), 20)

    def test_no_more_than_a_hint(self):
        for what, name, text in HINT:
            with self.subTest(what):
                self.assertLess(rate(name, text), 45)


class NotTooGenerous(unittest.TestCase):
    """The exceptions for honest scripts must not become a way out for others."""
    def test_programs_that_start_others(self):
        for name in ('osascript', 'awk', 'gawk', 'su', 'busybox', 'runas', 'dotnet', 'py', 'npx', 'uvx', 'setsid', 'find', 'script', 'C:/x/cmd.exe', 'bash', 'python3.12', 'javaw.exe'):
            self.assertFalse(F.fixed(f'["{name}", word])'), name)
        for name in ('ffmpeg', 'git', 'pip', 'tar', 'C:/tools/7z.exe', 'make'):
            self.assertTrue(F.fixed(f'["{name}", word])'), name)
        self.assertFalse(F.fixed('["git", word], shell=True)'))

    def test_a_table_that_is_filled_later(self):
        start, use = 'T = {"a": "x"}\n', '\nrun(T[k])'
        self.assertIn('own_entry_', F.own_tables(start + use))
        self.assertIn('own_entry_', F.own_tables(start + 'if T[k] == 1: pass' + use))
        for change in ('T[k] = got', 'T[k] += got', 'T.update(got)', 'T = got', 'T.setdefault(k, got)', 'Object.assign(T, got);', 'T.a = got', 'T |= got'):
            self.assertNotIn('own_entry_', F.own_tables(start + change + use), change)


if __name__ == '__main__':
    unittest.main()
