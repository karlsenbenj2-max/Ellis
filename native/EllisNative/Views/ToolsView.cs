// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>The Tools page (index.html #view-other; app.js setupOther/loadOther/renderOther and friends).</summary>
public sealed class ToolsView : ViewBase
{
    public override string Key => "other";

    // ---- view state (the S.* fields app.js keeps for this page)
    bool _loaded;
    // link check
    readonly TextBox _linkIn;
    readonly Button _linkGo;
    readonly StackPanel _linkOut;
    // picks
    bool _picksBusy;
    JsonObject? _picks; string? _picksErr;
    readonly Button _picksBtn;
    readonly StackPanel _picksExt, _picksApps;
    // updates
    sealed class UpdItem { public string Name = "", Id = "", Current = "", Available = "", Source = ""; }
    sealed class UpdUpd { public List<UpdItem> Items = new(); public string When = ""; public bool Winget = true; public string Error = ""; }
    sealed class Prog { public string State = ""; public string Message = ""; }
    sealed class UpdRow { public Grid Row = null!; public CheckBox Cb = null!; public ContentControl St = null!; public string Key = ""; }
    UpdUpd? _upd;
    readonly HashSet<string> _updSel = new();
    Dictionary<string, Prog> _updProg = new();
    HashSet<string> _updRun = new();                    // the ids of the run that is going on: _updProg also keeps those of earlier runs
    bool _updScanning;
    readonly DispatcherTimer _updTimer = new() { Interval = TimeSpan.FromMinutes(4) };
    readonly List<(string id, UpdRow row)> _updRows = new();
    readonly Border _updNoWinget;
    readonly TextBlock _updStatus;
    readonly Button _updCheck, _updSelBtn, _updAllBtn;
    readonly CheckBox _updAllBox;
    readonly StackPanel _updBody;
    readonly FrameworkElement _updWrap;
    // device
    bool _devBusy;
    List<JsonObject>? _devItems; string? _devErr;
    readonly Button _devBtn;
    readonly StackPanel _devList;
    // wifi
    bool _wifiBusy;
    JsonObject? _wifi;
    readonly Button _wifiBtn;
    readonly StackPanel _wifiOut;
    // temp
    bool _tempBusy, _cleaning;
    JsonObject? _temp;
    readonly Button _tmpBtn;
    readonly StackPanel _tmpOut;
    // the extensions that are installed
    bool _extBusy;
    JsonObject? _ext;
    string? _extErr;
    readonly Button _extBtn;
    readonly StackPanel _extList;
    // restore point
    bool _rpBusy;
    (bool ok, bool limited, DateTime when, string text, string error)? _rp;
    readonly Button _rpBtn;
    readonly StackPanel _rpOut;
    // offline scan
    bool _wdoBusy;
    JsonObject? _wdo;
    readonly Button _wdoBtn;
    readonly StackPanel _wdoOut;

    static readonly (Regex re, string page)[] DevPages =
    {
        (new Regex("bitlocker|encrypt", RegexOptions.IgnoreCase), "ms-settings:deviceencryption"),
        (new Regex("update", RegexOptions.IgnoreCase), "ms-settings:windowsupdate"),
        (new Regex("tpm|secure.?boot|firewall|defender|signature|antivirus", RegexOptions.IgnoreCase), "ms-settings:windowsdefender"),
    };
    static readonly Dictionary<string, string> Chip = new() { ["ok"] = "OK", ["warn"] = "Check", ["bad"] = "Fix", ["unknown"] = "Unknown" };
    static readonly Dictionary<string, string> StoreNames = new() { ["chrome"] = "Chrome Web Store", ["edge"] = "Edge Add-ons", ["firefox"] = "Firefox Add-ons" };
    static readonly Dictionary<string, string[]> StoreBrowsers = new() { ["chrome"] = new[] { "Chrome", "Brave", "Vivaldi" }, ["edge"] = new[] { "Edge" }, ["firefox"] = new[] { "Firefox" } };

    public ToolsView()
    {
        var page = new StackPanel { Margin = new Thickness(24, 0, 24, 32) };

        // ---------------------------------------------------- check a link
        _linkIn = new TextBox { Tag = "Paste a link, for example https://example.com/invoice", FontFamily = Ui.Mono, FontSize = 14 };
        System.Windows.Automation.AutomationProperties.SetName(_linkIn, "Web address");
        _linkIn.KeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Enter) { e.Handled = true; CheckLink(); } };
        _linkGo = Ui.Btn("Check link", CheckLink, "BtnPrimary");
        _linkGo.Margin = new Thickness(8, 0, 0, 0);
        _linkIn.TabIndex = 0; _linkGo.TabIndex = 1;                // (the button is made first, to stand on the right)
        var form = new DockPanel { MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Stretch };
        DockPanel.SetDock(_linkGo, Dock.Right);
        System.Windows.Input.KeyboardNavigation.SetTabNavigation(form, System.Windows.Input.KeyboardNavigationMode.Local);
        form.Children.Add(_linkGo);
        form.Children.Add(_linkIn);
        var formWrap = new Grid(); formWrap.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MaxWidth = 680 });
        formWrap.Children.Add(form);
        _linkOut = new Reading { Margin = new Thickness(0, 12, 0, 0), MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left, Visibility = Visibility.Collapsed };
        page.Children.Add(Section("Check a link",
            "Paste a web address from an email, text or pop-up before you open it. It is checked on this PC against Ellis's rules and the threat lists: the link is not opened or sent anywhere.",
            null, formWrap, _linkOut));

        // ---------------------------------------------------- the extensions that are installed
        _extBtn = Ui.Btn("Check extensions", () => _ = LoadExtensions(false), "BtnPrimary");
        _extList = DevList();
        page.Children.Add(Section("Your browser extensions",
            "An extension can read every page you open, and some that were fine for years turned bad with an update. Ellis reads the scripts of each one on this PC and says whether it behaves like malware. It can't remove an extension: you do that in the browser.",
            new UIElement[] { _extBtn }, _extList));

        // ---------------------------------------------------- recommended add-ons
        _picksBtn = Ui.Btn("Check again", () => _ = LoadPicks());
        _picksExt = DevList(); _picksApps = DevList();
        var pkNote = Ui.T("Keep one antivirus with real-time protection: Microsoft Defender (with Ellis as a second opinion) is enough. The free Malwarebytes app only scans when you ask, so it doesn't clash with Defender.", size: 14, brush: "Ink2");
        pkNote.Margin = new Thickness(0, 12, 0, 0); pkNote.MaxWidth = 640; pkNote.HorizontalAlignment = HorizontalAlignment.Left;
        page.Children.Add(Section("Recommended add-ons",
            "Free extensions and apps that cover what an antivirus can't: scam sites, phishing and reused passwords. Each button opens the official store or download page in your browser. Ellis doesn't install anything itself, isn't connected with the makers of these products, and nobody pays for a place here.",
            new UIElement[] { _picksBtn }, PkH("Browser extensions", 4), _picksExt, PkH("Apps", 16), _picksApps, pkNote));

        // ---------------------------------------------------- software updates
        _updCheck = Ui.Btn("Check for updates", () => _ = UpdScan(), "BtnPrimary");
        _updNoWinget = new Border { Style = Ui.S("Callout"), Margin = new Thickness(0, 0, 0, 12), Visibility = Visibility.Collapsed };
        _updNoWinget.Child = Ui.Rich("**winget is not on this PC.** Ellis uses winget, the Windows Package Manager, to update apps. Get “App Installer” from the Microsoft Store (it is free and from Microsoft), then press Check again.", "Body");
        _updStatus = new TextBlock { FontSize = 14, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        _updStatus.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        Ui.Live(_updStatus);
        _updSelBtn = Ui.Btn("Update selected", () => _ = UpdInstallFlow(_updSel.ToList()));
        _updAllBtn = Ui.Btn("Update all", () => _ = UpdInstallFlow(UpdPending().Select(i => i.Id).ToList()));
        _updSelBtn.IsEnabled = _updAllBtn.IsEnabled = false;
        _updSelBtn.Margin = new Thickness(0, 0, 8, 0);
        var updActs = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        updActs.Children.Add(_updSelBtn); updActs.Children.Add(_updAllBtn);
        var bar = new DockPanel { MinHeight = 32, Margin = new Thickness(0, 0, 0, 8) };
        DockPanel.SetDock(updActs, Dock.Right);
        updActs.Margin = new Thickness(16, 0, 0, 0);
        bar.Children.Add(updActs); bar.Children.Add(_updStatus);
        _updAllBox = new CheckBox { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, ToolTip = "Select all apps" };
        System.Windows.Automation.AutomationProperties.SetName(_updAllBox, "Select all apps");
        _updAllBox.Click += (_, _) =>
        {
            bool on = _updAllBox.IsChecked == true;
            _updSel.Clear();
            if (on) foreach (var it in UpdPending()) _updSel.Add(it.Id);
            PaintUpd();
        };
        _updBody = new StackPanel();
        _updWrap = UpdTable();
        _updWrap.Visibility = Visibility.Collapsed;
        page.Children.Add(Section("Software updates", "Helps you keep your apps patched against known security holes.",
            new UIElement[] { _updCheck }, _updNoWinget, bar, _updWrap));

        // ---------------------------------------------------- device security
        _devBtn = Ui.Btn("Check again", () => _ = LoadDevice(true));
        _devList = DevList();
        page.Children.Add(Section("Device security", "Hardware and Windows protections. Read-only: Ellis shows them and links to the right Windows page.",
            new UIElement[] { _devBtn }, _devList));

        // ---------------------------------------------------- compact tools
        _wifiBtn = Ui.Btn("Check Wi-Fi", () => _ = LoadWifi()); _wifiOut = Read();
        page.Children.Add(Compact("Wi-Fi check", "How the Wi-Fi network you are on is encrypted. On Open, WEP and old WPA networks, people nearby can read traffic that isn't encrypted in another way.", _wifiOut, _wifiBtn));
        _tmpBtn = Ui.Btn("Clean", () => _ = TempCleanFlow()); _tmpBtn.IsEnabled = false; _tmpOut = Read();
        page.Children.Add(Compact("Temporary files", "Installers and apps leave files in your Temp folder and rarely remove them. Cleaning deletes only inside %TEMP%, and only files that are at least a day old and not in use.", _tmpOut, _tmpBtn));
        _rpBtn = Ui.Btn("Create restore point", () => _ = RestorePointFlow()); _rpOut = Read();
        page.Children.Add(Compact("Restore point", "A snapshot of Windows settings and system files to roll back to if an install or update goes wrong. Windows asks for administrator permission and makes at most one every 24 hours.", _rpOut, _rpBtn));
        _wdoBtn = Ui.Btn("Restart and scan…", () => _ = OfflineScanFlow()); _wdoOut = Read();
        page.Children.Add(Compact("Microsoft Defender Offline scan", "Restarts the PC and scans before Windows starts, when hidden malware such as rootkits is easier to find. Takes about 15 minutes. Windows asks for administrator permission.", _wdoOut, _wdoBtn));

        var root = new DockPanel();
        var head = Header("Tools", null);
        DockPanel.SetDock(head, Dock.Top);
        root.Children.Add(head);
        root.Children.Add(Scroller(Wide(page)));
        Content = root;

        _updTimer.Tick += (_, _) =>
        {
            _updTimer.Stop();
            if (_updScanning) { _updScanning = false; S.Notice("medium", "The update check took too long. Try again."); RenderUpdates(); }
        };
        S.EventArrived += OnEvent;
        RenderOther();
    }

    // ================================================================ page plumbing

    public override void Shown()
    {
        if (!_loaded)
        {
            _loaded = true;
            _ = LoadExtensions(true);
            _ = LoadPicks();
            _ = LoadDevice(false);
            _ = LoadWifi();
        }
        _ = LoadTemp();
    }

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("other")) RenderOther();
    }

    void RenderOther()
    {
        RenderExtensions();
        RenderPicks();
        RenderUpdates();
        RenderDevice();
        RenderWifi();
        RenderTemp();
        RenderRp();
        RenderWdo();
    }

    void OnEvent(JsonObject ev)
    {
        switch (J.Str(ev, "type"))
        {
            case "updates": OnUpdates(ev); break;
            case "update_progress": OnUpdateProgress(ev); break;
            case "updates_done": OnUpdatesDone(ev); break;
            case "restore_point": OnRestorePoint(ev); break;
            case "offline_scan": OnOfflineScan(ev); break;
        }
    }

    // ================================================================ builders

    /// <summary>One tool in its card: heading, lede, buttons on the right, then the body.</summary>
    static FrameworkElement Section(string title, string lede, UIElement[]? acts, params UIElement[] body)
    {
        var sp = new StackPanel();
        var head = new DockPanel { Margin = new Thickness(0, 0, 0, 12), LastChildFill = true };
        if (acts != null && acts.Length > 0)
        {
            var ap = new WrapPanel { VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(24, 0, 0, 0) };
            foreach (var a in acts)
            {
                if (a is FrameworkElement fe) fe.Margin = new Thickness(8, 0, 0, 0);
                System.Windows.Automation.AutomationProperties.SetHelpText(a, title);           // ("Check again" stands on this page four times)
                ap.Children.Add(a);
            }
            DockPanel.SetDock(ap, Dock.Right);
            head.Children.Add(ap);
        }
        head.Children.Add(TitleBlock(title, lede));
        sp.Children.Add(head);
        foreach (var x in body) sp.Children.Add(x);
        return Ui.Card(sp, CardPadding, CardGap);
    }

    static readonly Thickness CardPadding = new(20, 18, 20, 18), CardGap = new(0, 0, 0, 14);

    static FrameworkElement TitleBlock(string title, string lede)
    {
        var t = new StackPanel();
        t.Children.Add(Ui.T(title, "HSec", size: 15));
        var l = Ui.T(lede, size: 14, brush: "Ink2");
        l.Margin = new Thickness(0, -3, 0, 0); l.MaxWidth = 640; l.HorizontalAlignment = HorizontalAlignment.Left;
        t.Children.Add(l);
        return t;
    }

    /// <summary>A .ot.compact section: title and lede on the left, the reading and its button on the right.</summary>
    static FrameworkElement Compact(string title, string lede, StackPanel read, Button btn)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(32) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(300) });
        g.Children.Add(TitleBlock(title, lede));
        var outp = new StackPanel { Margin = new Thickness(0, 2, 0, 0) };
        outp.Children.Add(read);
        btn.Margin = new Thickness(0, 10, 0, 0);
        btn.HorizontalAlignment = HorizontalAlignment.Left;
        System.Windows.Automation.AutomationProperties.SetHelpText(btn, title);
        btn.Click += (_, _) => read.Tag = Asked;
        outp.Children.Add(btn);
        Grid.SetColumn(outp, 2);
        g.Children.Add(outp);
        return Ui.Card(g, CardPadding, CardGap);
    }

    static StackPanel Read() => new Reading { MinHeight = 20 };

    /// <summary>An answer made of several things: a screen reader gets all of it as one text.</summary>
    sealed class Reading : StackPanel
    {
        protected override System.Windows.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new Peer(this);
        sealed class Peer(Reading r) : System.Windows.Automation.Peers.FrameworkElementAutomationPeer(r)
        {
            protected override string GetNameCore() => ListKeys.Words(Owner);
            protected override string GetClassNameCore() => "Reading";
            protected override System.Windows.Automation.Peers.AutomationControlType GetAutomationControlTypeCore() => System.Windows.Automation.Peers.AutomationControlType.Group;
        }
    }

    /// <summary>On a reading whose button was pressed: what comes out is read out.</summary>
    static readonly object Asked = new();

    static void Tell(Panel p, bool urgent = false)
    {
        if (ListKeys.Words(p) == "") return;
        System.Windows.Automation.AutomationProperties.SetLiveSetting(p, urgent ? System.Windows.Automation.AutomationLiveSetting.Assertive : System.Windows.Automation.AutomationLiveSetting.Polite);
        Ui.Announce(p);
    }

    static TextBlock PkH(string text, double top)
    {
        var t = Ui.T(text, size: 14, brush: "Ink2", weight: FontWeights.SemiBold);
        t.Margin = new Thickness(0, top, 0, 6);
        return t;
    }

    static StackPanel DevList() => new();

    /// <summary>chipEl(): OK / Check / Fix / Unknown in its colour.</summary>
    static FrameworkElement ChipEl(string state, string? label = null)
    {
        var s = Chip.ContainsKey(state) ? state : "unknown";
        var b = Ui.Pill(label ?? Chip[s], s switch { "ok" => "Ok", "warn" => "Medium", "bad" => "Critical", _ => "Info" });
        b.VerticalAlignment = VerticalAlignment.Top;
        return b;
    }

    static TextBlock Sub(string text)
    {
        var t = Ui.T(text, size: 14, brush: "Ink2");
        t.Margin = new Thickness(0, 2, 0, 0);
        return t;
    }

    static TextBlock Val(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 22, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, ToolTip = string.IsNullOrEmpty(text) ? null : text };
        t.FontFamily = (FontFamily)Application.Current.Resources["FDisplay"];
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return t;
    }

    static void Fill(StackPanel p, params UIElement?[] kids)
    {
        var before = ListKeys.Words(p);
        p.Children.Clear();
        foreach (var k in kids)
        {
            if (k == null) continue;
            if (k is FrameworkElement fe && p.Children.Count > 0 && fe.Margin == default) fe.Margin = new Thickness(0, 2, 0, 0);
            if (k is Border chip && p.Children.Count == 0) chip.Margin = new Thickness(0, 0, 0, 4);
            p.Children.Add(k);
        }
        if (p.Tag == Asked && ListKeys.Words(p) != before) Tell(p);
    }

    static TextBlock NoneRow(string text)
    {
        var t = Ui.T(text, size: 14, brush: "Ink2");
        t.Margin = new Thickness(0, 9, 0, 9);
        return t;
    }

    /// <summary>A row of the .dev list: what | chip | actions, with a line above.</summary>
    static Border DevRow(FrameworkElement? chip, FrameworkElement what, FrameworkElement? acts)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.Children.Add(what);
        if (chip != null) { chip.Margin = new Thickness(16, 0, 0, 0); chip.VerticalAlignment = VerticalAlignment.Center; Grid.SetColumn(chip, 1); g.Children.Add(chip); }
        if (acts != null) { acts.Margin = new Thickness(16, 0, 0, 0); acts.VerticalAlignment = VerticalAlignment.Center; Grid.SetColumn(acts, 2); g.Children.Add(acts); }
        var b = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 11, 0, 11), Child = g };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        return b;
    }

    static StackPanel What(string strong, string? small, string? where = null)
    {
        var sp = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(Ui.T(strong, "Body"));
        if (!string.IsNullOrEmpty(small)) sp.Children.Add(Ui.T(small, "Hint"));
        if (!string.IsNullOrEmpty(where)) { var w = Ui.T(where, "Hint"); sp.Children.Add(w); }
        return sp;
    }

    static string ListWords(IList<string> a) => a.Count <= 1 ? string.Concat(a) : string.Join(", ", a.Take(a.Count - 1)) + " and " + a[^1];

    static TextBlock Para(params (string text, bool bold)[] parts)
    {
        var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14 };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        Fill(t, parts);
        return t;
    }

    static void Fill(TextBlock t, params (string text, bool bold)[] parts)
    {
        var before = Ui.Words(t);
        t.Inlines.Clear();
        foreach (var (text, bold) in parts)
        {
            var r = new Run(text);
            if (bold) { r.FontWeight = FontWeights.SemiBold; r.SetResourceReference(TextElement.ForegroundProperty, "Ink"); }
            t.Inlines.Add(r);
        }
        if (before != "" && Ui.Words(t) != before && System.Windows.Automation.AutomationProperties.GetLiveSetting(t) != System.Windows.Automation.AutomationLiveSetting.Off) Ui.Announce(t);
    }

    static TextBlock SheetP(string text, string brush = "Ink", bool bold = false)
    {
        var t = Ui.P(text, brush);
        if (bold) t.FontWeight = FontWeights.SemiBold;
        return t;
    }

    static string ErrOf(JsonNode? r) => J.ErrText(r);

    // ================================================================ check a link

    async void CheckLink()
    {
        var v = (_linkIn.Text ?? "").Trim();
        if (v.Length == 0) { _linkIn.Focus(); return; }
        _linkGo.IsEnabled = false;
        var r = await S.Call("check_link", v);
        _linkGo.IsEnabled = true;
        RenderLink(r);
    }

    void RenderLink(JsonNode? r)
    {
        _linkOut.Children.Clear();
        _linkOut.Visibility = Visibility.Visible;
        if (J.IsErr(r)) { _linkOut.Children.Add(Ui.T(ErrOf(r), size: 14, brush: "High")); Tell(_linkOut, true); return; }
        var lvl = J.Str(r, "level");
        bool bad = lvl is "high" or "critical";
        bool mid = lvl == "medium";
        var (cls, word) = bad ? ("bad", "Do not open this link") : mid ? ("warn", "Be careful with this link") : ("ok", "No warning signs found");
        var verdict = new WrapPanel();
        var chip = ChipEl(cls, word); chip.Margin = new Thickness(0, 0, 10, 0);
        verdict.Children.Add(chip);
        var host = new TextBlock { Text = J.Str(r, "host"), FontFamily = Ui.Mono, FontSize = 14, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        host.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        verdict.Children.Add(host);
        _linkOut.Children.Add(verdict);
        var reasons = new JsonArray();
        foreach (var x in J.Arr(r, "reasons").OfType<JsonArray>())
        {
            double p = x.Count > 0 && x[0] is JsonValue pv && pv.TryGetValue(out double d) ? d : x.Count > 0 && x[0] is JsonValue sv && sv.TryGetValue(out string? s) && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var ps) ? ps : 0;
            if (p > 0) reasons.Add(x.DeepClone());
        }
        if (reasons.Count > 0) { var rl = Actions.ReasonList(reasons); rl.Margin = new Thickness(0, 8, 0, 0); _linkOut.Children.Add(rl); }
        if (!bad && !mid) { var m = Ui.T("That does not prove it is safe: new scam sites appear every day. Be wary of any message that rushes you.", size: 14, brush: "Ink2"); m.Margin = new Thickness(0, 8, 0, 0); _linkOut.Children.Add(m); }
        var lists = J.Obj(r, "lists");
        if (!J.Bool(lists, "urls")) { var m = Ui.T("Tip: add your free abuse.ch key in Settings to also check links against the URLhaus list of malware sites.", size: 14, brush: "Ink2"); m.Margin = new Thickness(0, 8, 0, 0); _linkOut.Children.Add(m); _linkOut.Children.Add(Ui.Link("Open the setting", () => Actions.OpenSetting?.Invoke("abuse.ch Auth-Key"))); }
        Tell(_linkOut, bad);
    }

    // ================================================================ recommended add-ons

    /// <summary>quick: only if their scripts were read before, as the first time can take half a minute.</summary>
    async Task LoadExtensions(bool quick)
    {
        if (_extBusy) return;
        _extBusy = true;
        RenderExtensions();
        var r = await S.Call("my_extensions", quick);
        _extBusy = false;
        if (J.IsOk(r) && r is JsonObject o && o["items"] is JsonArray) { _ext = J.Bool(o, "later") ? null : o; _extErr = null; }
        else { _ext = null; _extErr = ErrOf(r); }
        RenderExtensions();
    }

    /// <summary>Test aid: this answer of the engine, with the list in sight.</summary>
    internal void ShowExtensions(JsonObject answer) { _ext = answer; RenderExtensions(); _extList.BringIntoView(); }

    void RenderExtensions()
    {
        _extBtn.IsEnabled = !_extBusy;
        _extBtn.Content = _extBusy ? "Checking…" : _ext == null ? "Check extensions" : "Check again";
        _extList.Children.Clear();
        if (_ext == null)
        {
            _extList.Children.Add(NoneRow(_extErr != null ? "Could not check: " + _extErr
                : _extBusy ? "Reading the scripts of your extensions. The first time this can take half a minute…" : "Not checked yet."));
            return;
        }
        var items = J.Arr(_ext, "items").OfType<JsonObject>().ToList();
        if (items.Count == 0) _extList.Children.Add(NoneRow("No extensions found in the browsers on this PC."));
        foreach (var e in items)
        {
            string List(string key) => ListWords(J.Arr(e, key).Select(x => x?.ToString() ?? "").ToList());
            var level = J.Str(e, "level");
            bool read = J.Bool(e, "read"), low = level == "low";
            var chip = level switch { "critical" => ChipEl("bad", "Malware"), "high" => ChipEl("bad", "Remove"), "medium" => ChipEl("warn", "Check"),
                                      _ => read ? ChipEl("ok", "OK") : ChipEl("unknown", "Not read") };
            var why = J.Arr(e, "why").Select(x => x?.ToString() ?? "").ToList();
            // (some scripts read, but not all: extwatch.CUT and SLOW. Checking again does not help there, so that is not said)
            var partly = low && !read ? why.FirstOrDefault(x => x.StartsWith("Ellis did not read all")) : null;
            if (partly != null) chip = ChipEl("unknown", "Partly read");
            var may = List("may");
            _extList.Children.Add(DevRow(chip, What(J.Str(e, "name"),
                (low && read ? "" : partly != null ? partly + ". " : low ? "Ellis did not get to read its scripts. Check again. " : J.Str(e, "says") + (why.Count > 0 ? " Why: " + string.Join("; ", why) + ". " : " "))
                + "In " + List("browsers") + ".", may != "" ? "It may " + may + "." : "It has no wide rights."), null));
        }
    }

    async Task LoadPicks()
    {
        if (_picksBusy) return;
        _picksBusy = true;
        RenderPicks();
        var r = await S.Call("security_picks");
        _picksBusy = false;
        if (J.IsOk(r) && r is JsonObject o && o["extensions"] is JsonArray) { _picks = o; _picksErr = null; }
        else { _picks = null; _picksErr = ErrOf(r); }
        RenderPicks();
    }

    void OpenPick(string key, string? store) => _ = OneClick.Alone("pick " + key, () => OpenPickNow(key, store));

    async Task OpenPickNow(string key, string? store)
    {
        var r = await S.Call("open_pick", key, store);
        if (J.IsErr(r)) S.Notice("medium", "Could not open the page: " + ErrOf(r));
    }

    void RenderPicks()
    {
        _picksBtn.IsEnabled = !_picksBusy;
        _picksBtn.Content = _picksBusy ? "Checking…" : "Check again";
        _picksExt.Children.Clear(); _picksApps.Children.Clear();
        if (_picks == null && _picksErr == null)
        {
            _picksExt.Children.Add(NoneRow(_picksBusy ? "Looking at your browsers and apps…" : "Not checked yet."));
            return;
        }
        if (_picks == null) { _picksExt.Children.Add(NoneRow("Could not check: " + _picksErr)); return; }
        var p = _picks;
        var browsers = J.Arr(p, "browsers").Select(x => x?.ToString() ?? "").ToList();
        var have = new HashSet<string>(browsers);
        foreach (var e in J.Arr(p, "extensions").OfType<JsonObject>())
        {
            var inn = J.Arr(e, "installed_in").Select(x => x?.ToString() ?? "").ToList();
            var missing = browsers.Where(br => !inn.Contains(br)).ToList();
            string where = inn.Count > 0
                ? "Added in " + ListWords(inn) + (missing.Count > 0 ? ". Not in " + ListWords(missing) + " yet." : ".")
                : (browsers.Count > 0 ? "Not added to " + ListWords(browsers) + " yet." : "");
            var name = J.Str(e, "name");
            var acts = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, MaxWidth = 300 };
            foreach (var st in J.Arr(e, "stores").Select(x => x?.ToString() ?? ""))
            {
                if (!StoreNames.ContainsKey(st)) continue;
                var forList = StoreBrowsers[st].Where(have.Contains).Concat(have.Count > 0 ? Array.Empty<string>() : StoreBrowsers[st]).ToList();
                var key = J.Str(e, "key"); var store = st;
                var b = Ui.Btn(StoreNames[st], () => OpenPick(key, store));
                b.ToolTip = "For " + ListWords(forList);
                b.Margin = new Thickness(8, 2, 0, 2);
                System.Windows.Automation.AutomationProperties.SetName(b, "Open " + name + " in the " + StoreNames[st]);
                acts.Children.Add(b);
            }
            _picksExt.Children.Add(DevRow(inn.Count > 0 ? ChipEl("ok", "Added") : null, What(name, J.Str(e, "what"), where), acts));
        }
        foreach (var a in J.Arr(p, "apps").OfType<JsonObject>())
        {
            var inst = a["installed"] is JsonValue iv && iv.TryGetValue(out bool ib) ? ib : (bool?)null;
            var chip = inst == true ? ChipEl("ok", "Installed") : inst == false ? null : ChipEl("unknown", "Unknown");
            var key = J.Str(a, "key"); var name = J.Str(a, "name");
            var b = Ui.Btn(inst == true ? "Website" : "Download page", () => OpenPick(key, null));
            System.Windows.Automation.AutomationProperties.SetName(b, "Open the " + name + " download page");
            _picksApps.Children.Add(DevRow(chip, What(name, J.Str(a, "what")), b));
        }
    }

    // ================================================================ software updates (winget)

    List<UpdItem> UpdItems() => _upd?.Items ?? new List<UpdItem>();
    List<UpdItem> UpdPending() => UpdItems().Where(it => !(_updProg.TryGetValue(it.Id, out var p) && p.State == "done")).ToList();

    void SyncPending()
    {
        S.UpdatesPending = UpdPending().Count;
        S.Mark("navn");
    }

    async Task UpdScan()
    {
        if (_updScanning || S.UpdInstalling) return;
        _updScanning = true;
        RenderUpdates();
        _updTimer.Stop();
        _updTimer.Start();     // safety net: if the `updates` event never comes, give the button back after 4 minutes
        var r = await S.Call("updates_scan");
        if (J.IsErr(r))
        {
            _updTimer.Stop();
            _updScanning = false;
            S.Notice("high", "Could not check for updates: " + ErrOf(r));
            RenderUpdates();
        }
    }

    static string S2(JsonNode? n) => n == null ? "" : n is JsonValue v && v.TryGetValue(out string? s) ? s ?? "" : n.ToJsonString().Trim('"');

    void OnUpdates(JsonObject ev)
    {
        _updTimer.Stop();
        _updScanning = false;
        var items = new List<UpdItem>();
        foreach (var it in J.Arr(ev, "items").OfType<JsonObject>())
        {
            var id0 = S2(it["id"]); var nm0 = S2(it["name"]);
            if (id0 == "" && nm0 == "") continue;
            items.Add(new UpdItem
            {
                Name = nm0 != "" ? nm0 : id0, Id = id0 != "" ? id0 : nm0,
                Current = S2(it["current"]), Available = S2(it["available"]),
                Source = S2(it["source"]) is { Length: > 0 } src ? src : "winget",
            });
        }
        bool winget = !(ev["winget"] is JsonValue wv && wv.TryGetValue(out bool wb) && !wb);
        _upd = new UpdUpd { Items = items, When = J.Str(ev, "when") is { Length: > 0 } w ? w : DateTime.Now.ToString("o"), Winget = winget, Error = J.Str(ev, "error") };
        if (!S.UpdInstalling) _updProg = new();
        var ids = new HashSet<string>(items.Select(i => i.Id));
        _updSel.RemoveWhere(id => !ids.Contains(id));
        BuildUpdRows();
        RenderUpdates();
        SyncPending();
    }

    void OnUpdateProgress(JsonObject ev)
    {
        var id = S2(ev["id"]);
        if (id == "") return;
        var st0 = J.Str(ev, "state");
        var state = st0 is "queued" or "running" or "done" or "failed" ? st0 : "running";
        if (!S.UpdInstalling) _updRun = new();
        _updRun.Add(id);
        _updProg[id] = new Prog { State = state, Message = J.Str(ev, "message") };
        if (state == "done") _updSel.Remove(id);
        if (!S.UpdInstalling) { S.UpdInstalling = true; S.Mark("side"); }
        RenderUpdates();
        SyncPending();
    }

    void OnUpdatesDone(JsonObject ev)
    {
        S.UpdInstalling = false;
        int done = 0, failed = 0;
        foreach (var id in _updProg.Keys.ToList())
        {
            var p = _updProg[id];
            if (p.State is not ("done" or "failed")) _updProg.Remove(id);      // queued but never started
            else if (!_updRun.Contains(id)) continue;                         // from an earlier run
            else if (p.State == "done") done++;
            else failed++;
        }
        if (J.Num(ev, "done") is { } dn && J.Num(ev, "failed") is { } fn) { done = (int)dn; failed = (int)fn; }
        if (done > 0 || failed > 0)
            S.Notice(failed > 0 ? "medium" : "low", (done > 0 ? "Updated " + Fmt.Plural(done, "app") + "." : "No apps were updated.") + (failed > 0 ? " " + Fmt.Plural(failed, "update") + " failed; the list says why." : ""));
        RenderUpdates();
        SyncPending();
        S.Mark("side");
    }

    // column layout shared by the header and every row (colgroup: chk 38px, app, 17%, 17%, 10%, 21%)
    static Grid UpdGrid()
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(38) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(35, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(17, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(17, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(21, GridUnitType.Star) });
        return g;
    }

    static void Put(Grid g, UIElement e, int col) { Grid.SetColumn(e, col); g.Children.Add(e); }

    FrameworkElement UpdTable()
    {
        var head = UpdGrid();
        head.MinHeight = 30;
        Put(head, _updAllBox, 0);
        string[] hs = { "App", "Installed", "Available", "Source", "Status" };
        for (int i = 0; i < hs.Length; i++)
        {
            var t = new TextBlock { Text = hs[i], FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Put(head, t, i + 1);
        }
        var hb = new Border { Child = head, BorderThickness = new Thickness(0, 0, 0, 1) };
        hb.SetResourceReference(Border.BorderBrushProperty, "Line");
        var sp = new StackPanel();
        sp.Children.Add(hb);
        sp.Children.Add(_updBody);
        var wrap = new Border { BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(4), Child = sp };
        wrap.SetResourceReference(Border.BorderBrushProperty, "Line");
        return wrap;
    }

    void BuildUpdRows()
    {
        _updBody.Children.Clear();
        _updRows.Clear();
        foreach (var it in UpdItems())
        {
            var g = UpdGrid();
            g.MinHeight = 40;
            var cb = new CheckBox { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center };
            System.Windows.Automation.AutomationProperties.SetName(cb, "Select " + it.Name);
            var id = it.Id;
            cb.Click += (_, _) =>
            {
                if (cb.IsChecked == true) _updSel.Add(id); else _updSel.Remove(id);
                PaintUpd();
            };
            Put(g, cb, 0);
            var app = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 6, 8, 6), ToolTip = it.Name + "\n" + it.Id };
            app.Children.Add(Ui.T(it.Name, size: 14, wrap: false));
            var idt = new TextBlock { Text = it.Id, FontFamily = Ui.Mono, FontSize = 11, TextTrimming = TextTrimming.CharacterEllipsis };
            idt.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            app.Children.Add(idt);
            Put(g, app, 1);
            var cur = new TextBlock { Text = it.Current != "" ? it.Current : "Unknown", FontSize = 14, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = it.Current, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
            cur.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            Put(g, cur, 2);
            var av = new TextBlock { Text = it.Available, FontSize = 14, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = it.Available, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
            av.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            Put(g, av, 3);
            var src = new TextBlock { Text = it.Source, FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0) };
            src.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Put(g, src, 4);
            var st = new ContentControl { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 8, 0), Focusable = false };
            Put(g, st, 5);
            var rb = new Border { Child = g, BorderThickness = new Thickness(0, 0, 0, 1), Background = Brushes.Transparent };
            rb.SetResourceReference(Border.BorderBrushProperty, "Line2");
            _updBody.Children.Add(rb);
            _updRows.Add((it.Id, new UpdRow { Row = g, Cb = cb, St = st }));
        }
    }

    void PaintUpd()
    {
        bool busy = _updScanning || S.UpdInstalling;
        var pend = new HashSet<string>(UpdPending().Select(i => i.Id));
        foreach (var (id, row) in _updRows)
        {
            _updProg.TryGetValue(id, out var p);
            bool on = _updSel.Contains(id);
            row.Cb.IsChecked = on;
            row.Cb.IsEnabled = !busy && pend.Contains(id);
            if (row.Row.Parent is Border rb)
            {
                if (on) rb.SetResourceReference(Border.BackgroundProperty, "Sel");
                else rb.Background = Brushes.Transparent;
            }
            var key = p != null ? p.State + "|" + p.Message : "";
            if (key == row.Key) continue;               // keep the running bar's animation when nothing changed
            row.Key = key;
            row.St.ToolTip = p != null && p.Message != "" ? p.Message : null;
            if (p == null) { row.St.Content = null; continue; }
            var sp = new StackPanel { Orientation = Orientation.Horizontal };
            string text = p.State switch
            {
                "queued" => "Waiting",
                "running" => "Updating",
                "done" => "Updated",
                _ => "Failed" + (p.Message != "" ? ": " + p.Message : ""),
            };
            if (p.State == "running") sp.Children.Add(UBar());
            var t = new TextBlock { Text = text, FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
            t.SetResourceReference(TextBlock.ForegroundProperty, p.State switch { "running" => "Ink", "done" => "Low", "failed" => "Critical", _ => "Ink2" });
            if (p.State is "done" or "failed") t.FontWeight = FontWeights.SemiBold;
            sp.Children.Add(t);
            row.St.Content = sp;
        }
        int selN = _updSel.Count(pend.Contains);
        _updSelBtn.IsEnabled = !busy && selN > 0;
        _updSelBtn.Content = selN > 0 ? "Update selected (" + Fmt.Num(selN) + ")" : "Update selected";
        _updAllBtn.IsEnabled = !busy && pend.Count > 0;
        _updAllBox.IsEnabled = !busy && pend.Count > 0;
        _updAllBox.IsChecked = selN > 0 && selN < pend.Count ? null : pend.Count > 0 && selN == pend.Count;
        _updCheck.IsEnabled = !busy;
        _updCheck.Content = _updScanning ? "Checking…" : _upd != null ? "Check again" : "Check for updates";
    }

    /// <summary>.ubar: a small track with a rust segment sliding back and forth.</summary>
    static FrameworkElement UBar()
    {
        var track = new Border { Width = 36, Height = 2, ClipToBounds = true, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
        track.SetResourceReference(Border.BackgroundProperty, "Raised2");
        var seg = new Rectangle { Width = 14.4, Height = 2, HorizontalAlignment = HorizontalAlignment.Left };
        seg.SetResourceReference(Shape.FillProperty, "Rust");
        var tt = new TranslateTransform();
        seg.RenderTransform = tt;
        track.Child = seg;
        if (!Buddy.ReducedMotion)
        {
            var an = new DoubleAnimation(0, 21.6, TimeSpan.FromSeconds(1.1)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } };
            Motion.Loop(tt, TranslateTransform.XProperty, an, seg);
        }
        return track;
    }

    void RenderUpdates()
    {
        var u = _upd;
        var items = UpdItems();
        _updNoWinget.Visibility = u != null && !u.Winget ? Visibility.Visible : Visibility.Collapsed;
        if (_updScanning) Fill(_updStatus, ("Asking winget which apps have updates. This can take a minute.", false));
        else if (S.UpdInstalling)
        {
            var all = _updRun.Where(_updProg.ContainsKey).Select(id => _updProg[id]).ToList();
            int fin = all.Count(p => p.State is "done" or "failed");
            Fill(_updStatus, ("Updating " + Fmt.Num(Math.Min(fin + 1, all.Count)) + " of " + Fmt.Num(all.Count) + ".", true), (" Approve any Windows prompt that appears.", false));
        }
        else if (u == null) Fill(_updStatus, ("Not checked yet. Ellis asks winget, the Windows Package Manager, which of your apps have newer versions, and accepts the terms of its sources (Microsoft's winget and Microsoft Store) for you. Nothing is installed until you choose.", false));
        else if (!u.Winget) Fill(_updStatus, ("Could not check: winget is missing.", false));
        else if (u.Error != "" && items.Count == 0) Fill(_updStatus, ("Could not check: " + u.Error, false));
        else if (items.Count == 0) Fill(_updStatus, ("Everything winget knows about is up to date.", true), (" Checked " + Fmt.When(u.When) + ".", false));
        else
        {
            int n = UpdPending().Count;
            Fill(_updStatus, (n > 0 ? Fmt.Plural(n, "update") + " available." : "All updates installed.", true), (" Checked " + Fmt.When(u.When) + ".", false));
        }
        _updWrap.Visibility = items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        PaintUpd();
    }

    async Task UpdInstallFlow(List<string> ids)
    {
        if (S.UpdInstalling || _updScanning) return;
        var want = new HashSet<string>(ids);
        var list = UpdPending().Where(it => want.Contains(it.Id)).ToList();
        if (list.Count == 0) return;
        bool one = list.Count == 1;
        var ul = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        var ulb = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Child = ul, Margin = new Thickness(0, 0, 0, 8) };
        ulb.SetResourceReference(Border.BorderBrushProperty, "Line2");
        foreach (var it in list.Take(8))
        {
            var dp = new DockPanel { Margin = new Thickness(0, 4, 0, 4) };
            var vv = new TextBlock { Text = (it.Current != "" ? it.Current : "?") + " → " + it.Available, FontSize = 14, Margin = new Thickness(8, 0, 0, 0) };
            vv.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            DockPanel.SetDock(vv, Dock.Right);
            dp.Children.Add(vv);
            var an = Ui.T(it.Name, size: 14, wrap: false); an.ToolTip = it.Name + "\n" + it.Id;
            dp.Children.Add(an);
            var li = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Child = dp };
            li.SetResourceReference(Border.BorderBrushProperty, "Line2");
            ul.Children.Add(li);
        }
        if (list.Count > 8) { var m = Ui.T("and " + Fmt.Num(list.Count - 8) + " more", size: 14, brush: "Ink2"); m.Margin = new Thickness(0, 4, 0, 4); ul.Children.Add(m); }
        var warn = Ui.Rich("**Some updates show a Windows administrator prompt.** Approve it to let that update continue. If you decline, that app is skipped.", "Body");
        warn.Margin = new Thickness(0, 0, 0, 8);
        var ok = await Ui.Confirm(one ? "Update " + list[0].Name + "?" : "Update " + Fmt.Plural(list.Count, "app") + "?",
            new object[]
            {
                "winget downloads each update from its publisher and installs it quietly, one app at a time. Pressing Update accepts, for you, the licence terms of each app listed and the terms of the source it comes from. They are on each publisher's site. If you have not agreed to them, press Cancel.",
                ulb,
                warn,
                SheetP("Close the apps first if you can. An app that is open may fail to update.", "Ink2"),
            },
            one ? "Update" : "Update " + Fmt.Num(list.Count));
        if (!ok) return;
        var want2 = list.Select(it => it.Id).ToList();
        _updRun = new(want2);
        foreach (var id in want2) _updProg[id] = new Prog { State = "queued" };
        S.UpdInstalling = true;
        RenderUpdates();
        S.Mark("side", "navn");
        var r = await S.Call("updates_install", want2);
        if (J.IsErr(r))
        {
            foreach (var id in want2) _updProg.Remove(id);
            S.UpdInstalling = false;
            S.Notice("high", "Could not start the updates: " + ErrOf(r));
            RenderUpdates();
            S.Mark("side", "navn");
        }
    }

    // ================================================================ device security

    string _devWarn = "";

    async Task LoadDevice(bool refresh)
    {
        if (_devBusy) return;
        _devBusy = true;
        RenderDevice();
        var r = refresh ? await S.Call("device_security", true) : await S.Call("device_security");
        _devBusy = false;
        if (J.IsOk(r) && r is JsonObject o && o["items"] is JsonArray a) { _devItems = a.OfType<JsonObject>().ToList(); _devErr = null; _devWarn = J.Str(r, "warning"); }
        else { _devItems = null; _devErr = ErrOf(r); }
        RenderDevice();
    }

    static string DevPage(JsonObject it)
    {
        var page = J.Str(it, "page");
        if (Regex.IsMatch(page, "^ms-settings:", RegexOptions.IgnoreCase)) return page;
        var k = J.Str(it, "key") + " " + J.Str(it, "label");
        foreach (var (re, p) in DevPages) if (re.IsMatch(k)) return p;
        return "ms-settings:windowsdefender";
    }

    async void OpenSettings(string page)
    {
        var r = await S.Call("open_settings", page);
        if (J.IsErr(r)) S.Notice("medium", "Could not open Windows Settings: " + ErrOf(r));
    }

    void RenderDevice()
    {
        _devBtn.IsEnabled = !_devBusy;
        _devBtn.Content = _devBusy ? "Checking…" : "Check again";
        _devList.Children.Clear();
        if (_devItems == null && _devErr == null) { _devList.Children.Add(NoneRow(_devBusy ? "Reading Windows security settings…" : "Not checked yet.")); return; }
        if (_devItems == null) { _devList.Children.Add(NoneRow("Could not read device security: " + _devErr)); return; }
        if (_devWarn != "") _devList.Children.Add(NoneRow(_devWarn));
        if (_devItems.Count == 0) { _devList.Children.Add(NoneRow("Nothing to show.")); return; }
        foreach (var it in _devItems)
        {
            var label = J.Str(it, "label") is { Length: > 0 } l ? l : J.Str(it, "key");
            var page = DevPage(it);
            var b = Ui.Link("Open settings", () => OpenSettings(page));
            System.Windows.Automation.AutomationProperties.SetName(b, "Open settings for " + label);
            _devList.Children.Add(DevRow(ChipEl(J.Str(it, "state", "unknown").ToLowerInvariant()), What(label, J.Str(it, "detail")), b));
        }
    }

    // ================================================================ Wi-Fi

    async Task LoadWifi()
    {
        if (_wifiBusy) return;
        _wifiBusy = true;
        RenderWifi();
        var r = await S.Call("wifi_check");
        _wifiBusy = false;
        _wifi = J.IsOk(r) && r is JsonObject o ? o : new JsonObject { ["ok"] = false, ["error"] = ErrOf(r) };
        RenderWifi();
    }

    void RenderWifi()
    {
        var w = _wifi;
        _wifiBtn.IsEnabled = !_wifiBusy;
        _wifiBtn.Content = _wifiBusy ? "Checking…" : w != null ? "Check again" : "Check Wi-Fi";
        if (w == null) { Fill(_wifiOut, Sub(_wifiBusy ? "Checking…" : "Not checked yet.")); return; }
        if (J.IsErr(w)) { Fill(_wifiOut, Sub("Could not check Wi-Fi: " + J.Str(w, "error"))); return; }
        if (!J.Bool(w, "connected"))
        {
            bool unread = J.Str(w, "state") is "unknown" or "needs_location";      // Ellis could not tell, so it doesn't say "not on Wi-Fi"
            Fill(_wifiOut, ChipEl("unknown", unread ? "Unknown" : "Not on Wi-Fi"), Sub(J.Str(w, "detail") is { Length: > 0 } d ? d : "This PC is not connected to a Wi-Fi network. It may be on a cable."));
            return;
        }
        var s0 = J.Str(w, "level");
        var s = s0 is "ok" or "warn" or "bad" ? s0 : "unknown";
        var word = s switch { "ok" => "Encrypted", "warn" => "Weak", "bad" => "Unsafe", _ => "Unknown" };
        var ssid = J.Str(w, "ssid");
        var parts = new[] { J.Str(w, "auth"), J.Str(w, "cipher") }.Where(x => x != "").ToList();
        Fill(_wifiOut, ChipEl(s, word), Val(ssid != "" ? ssid : "Hidden network"), Sub(string.Join(" · ", parts)),
            J.Str(w, "detail") is { Length: > 0 } dt ? Sub(dt) : null);
    }

    // ================================================================ temporary files

    async Task LoadTemp()
    {
        if (_tempBusy || _cleaning) return;
        _tempBusy = true;
        RenderTemp();
        var r = await S.Call("temp_size");
        _tempBusy = false;
        _temp = J.IsOk(r) && r is JsonObject o && J.Num(o, "bytes") != null ? o : new JsonObject { ["ok"] = false, ["error"] = ErrOf(r) };
        RenderTemp();
    }

    void RenderTemp()
    {
        var t = _temp;
        double bytes = J.Num(t, "bytes") ?? 0;
        _tmpBtn.IsEnabled = !(_tempBusy || _cleaning || t == null || J.IsErr(t) || bytes == 0);
        _tmpBtn.Content = _cleaning ? "Cleaning…" : "Clean";
        if (_cleaning) { Fill(_tmpOut, Val(t != null ? Fmt.Human(bytes) : ""), Sub("Deleting temporary files…")); return; }
        if (t == null) { Fill(_tmpOut, Sub(_tempBusy ? "Measuring your Temp folder…" : "Not measured yet.")); return; }
        if (J.IsErr(t)) { Fill(_tmpOut, Sub("Could not measure the Temp folder: " + J.Str(t, "error"))); return; }
        Fill(_tmpOut, Val(bytes > 0 ? Fmt.Human(bytes) : "Empty"), Sub(Fmt.Plural(J.Long(t, "files"), "file") + " in your Temp folder"));
    }

    async Task TempCleanFlow()
    {
        var t = _temp;
        double bytes = J.Num(t, "bytes") ?? 0;
        if (t == null || bytes == 0 || _cleaning) return;
        var size = Fmt.Human(bytes);
        var ok = await Ui.Confirm("Delete up to " + size + " of temporary files?",
            new object[]
            {
                SheetP("This can’t be undone.", "Critical", true),
                "There " + (J.Long(t, "files") == 1 ? "is " : "are ") + Fmt.Plural(J.Long(t, "files"), "file") + " (" + size + ") in your Temp folder. Ellis deletes those that are at least a day old and not in use. Documents, pictures and other personal files stay for 30 days, and nothing outside %TEMP% is touched.",
                SheetP("Finish any installer that is still running first.", "Ink2"),
            },
            "Delete up to " + size, danger: true, focusCancel: true);
        if (!ok) return;
        _cleaning = true;
        RenderTemp();
        var r = await S.Call("temp_clean");
        _cleaning = false;
        if (J.IsOk(r))
        {
            long sk = r is JsonObject ro && ro["skipped"] is JsonArray sa ? sa.Count : J.Long(r, "skipped");
            S.Notice("low", "Freed " + Fmt.Human(J.Num(r, "freed") ?? 0) + "." + (sk > 0 ? " " + Fmt.Plural(sk, "item") + (sk == 1 ? " was" : " were") + " left: recent, personal or in use." : ""));
        }
        else S.Notice("high", "Could not clean temporary files: " + ErrOf(r));
        await LoadTemp();
    }

    // ================================================================ restore point

    async Task RestorePointFlow()
    {
        if (_rpBusy) return;
        var ok = await Ui.Confirm("Create a restore point?",
            new object[]
            {
                "Windows asks for administrator permission, then saves a restore point called “Ellis restore point”. This can take a minute or two.",
                "Windows makes at most one restore point every 24 hours. If one was made recently, Windows may skip this one.",
                SheetP("If System Protection is off for drive C:, Windows cannot make restore points. Turn it on under System Properties > System Protection.", "Ink2"),
            },
            "Continue");
        if (!ok) return;
        _rpBusy = true;
        RenderRp();
        var r = await S.Call("restore_point");
        if (J.IsOk(r)) return;                           // the real result arrives as the restore_point event
        OnRestorePoint(new JsonObject { ["ok"] = false, ["state"] = J.Str(r, "error") == "cancelled" ? "cancelled" : "failed", ["message"] = ErrOf(r) });
    }

    void OnRestorePoint(JsonObject ev)
    {
        _rpBusy = false;
        var st = J.Str(ev, "state") is { Length: > 0 } s ? s : (J.Bool(ev, "ok") ? "created" : "failed");
        var msg = J.Str(ev, "message");
        if (st is "created" or "limited") _rp = (true, st == "limited", DateTime.Now, msg, "");
        else _rp = (false, false, DateTime.Now, "", st == "cancelled" ? "Cancelled at the Windows prompt." : (msg != "" ? msg : "Windows did not make one."));
        RenderRp();
        if (st == "failed") S.Notice("high", "Could not create a restore point: " + (msg != "" ? msg : "unknown error"));
    }

    void RenderRp()
    {
        _rpBtn.IsEnabled = !_rpBusy;
        _rpBtn.Content = _rpBusy ? "Waiting for Windows…" : "Create restore point";
        if (_rpBusy) Fill(_rpOut, Sub("Approve the Windows prompt to continue."));
        else if (_rp == null) Fill(_rpOut, Sub("Worth doing before new drivers or a big update."));
        else
        {
            var p = _rp.Value;
            if (p.ok) Fill(_rpOut, ChipEl("ok", p.limited ? "Recent one kept" : "Created"), Sub(p.text != "" ? p.text : "Asked Windows " + Fmt.When(p.when.ToString("s")) + " to save “Ellis restore point”."));
            else Fill(_rpOut, ChipEl("bad", "Not made"), Sub(p.error));
        }
    }

    // ================================================================ Defender Offline scan

    async Task OfflineScanFlow()
    {
        var ok = await Ui.Confirm("Restart into the Defender Offline scan?",
            new object[]
            {
                "Windows asks for administrator permission, then restarts this PC within about a minute. Save your work and close your apps first.",
                "The scan runs before Windows starts and takes about 15 minutes. Afterwards, results are in Windows Security > Virus & threat protection > Protection history.",
                SheetP("Needs Microsoft Defender. If another antivirus is your main one, Windows may refuse.", "Ink2"),
            },
            "Restart and scan", danger: true, focusCancel: true);
        if (!ok) return;
        _wdoBusy = true;
        RenderWdo();
        var r = await S.Call("offline_scan");
        if (J.IsOk(r)) return;                           // the real result arrives as the offline_scan event
        OnOfflineScan(new JsonObject { ["ok"] = false, ["state"] = "failed", ["message"] = ErrOf(r) });
    }

    void OnOfflineScan(JsonObject ev)
    {
        _wdoBusy = false;
        _wdo = (JsonObject)ev.DeepClone();
        RenderWdo();
        if (J.Str(ev, "state") == "failed") S.Notice("high", "Could not start the offline scan: " + (J.Str(ev, "message") is { Length: > 0 } m ? m : "unknown error"));
    }

    void RenderWdo()
    {
        _wdoBtn.IsEnabled = !_wdoBusy;
        _wdoBtn.Content = _wdoBusy ? "Waiting for Windows…" : "Restart and scan…";
        var w = _wdo;
        if (_wdoBusy) Fill(_wdoOut, Sub("Approve the Windows prompt to continue."));
        else if (w == null) Fill(_wdoOut, Sub("Use it if something keeps coming back, or a scan found malware that could not be removed."));
        else if (J.Str(w, "state") == "started") Fill(_wdoOut, ChipEl("ok", "Starting"), Sub(J.Str(w, "message") is { Length: > 0 } m ? m : "Windows will restart shortly."));
        else Fill(_wdoOut, ChipEl("bad", "Not started"), Sub(J.Str(w, "state") == "cancelled" ? "Cancelled at the Windows prompt." : J.Str(w, "message")));
    }
}
