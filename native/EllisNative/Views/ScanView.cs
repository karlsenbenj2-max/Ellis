// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Collections;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>
/// The Scan page (index.html #view-scan; app.js setupScan, renderScan, renderScanProgress, scanDetail and the scan
/// half of handleEvent). The threat-scan screen (scanview.js) is <see cref="ScanAnimation"/>, shown in place of the
/// progress line and the results while a threat scan runs (svShow/svRoute).
/// </summary>
public sealed class ScanView : ViewBase
{
    public override string Key => "scan";

    readonly Button _stop;
    readonly UniformGrid _pick;
    readonly List<Button> _pickBtns = new();
    readonly ScanAnimation _sv;
    readonly StackPanel _prog;
    readonly TextBlock _status;
    readonly ProgressBar _bar;
    readonly DockPanel _path;
    readonly TextBlock _pathCnt;
    readonly TextBlock _pathText;
    readonly Grid _split;
    readonly WrapPanel _tally;
    readonly TextBox _filter;
    readonly CheckBox _clean;
    readonly Button _quar;
    readonly ScGrid _grid;
    readonly ScrollViewer _detailScroll;
    readonly StackPanel _detail;
    readonly StackPanel _top;
    readonly Grid _page;
    readonly ScrollViewer _outer;
    string _filterText = "";
    bool _svOn;
    bool _settingClean;
    readonly DispatcherTimer _filterT = new() { Interval = TimeSpan.FromMilliseconds(120) };

    public ScanView()
    {
        // ---- heading with Stop scan
        _stop = new Button { Content = "Stop scan", Style = Ui.S("Btn"), IsEnabled = false, Visibility = Visibility.Collapsed };
        _stop.Click += async (_, _) =>
        {
            _stop.IsEnabled = false;
            var r = await S.Call("stop_scan");
            if (J.IsErr(r)) S.Notice("high", "Could not stop the scan: " + J.ErrText(r));
        };
        var head = Header("Scan", null, _stop);

        // ---- the four scan choices (.scan-pick)
        _pick = new UniformGrid { Columns = 4, Margin = new Thickness(24, 0, 12, 8) };
        _pick.Children.Add(PickCard("threat", "Threat scan", "Running programs and start-up items first, then Downloads, Desktop and start-up folders.", true));
        _pick.Children.Add(PickCard("quick", "Quick scan", "Only Downloads, Desktop and start-up folders, where most malware lands.", false));
        _pick.Children.Add(PickCard("full", "Full scan", "Every internal and USB drive of this PC, checking the file types malware uses. Can take a while.", false,
            "Not discs, mounted ISO images or network drives. Checked are programs, scripts, shortcuts, archives, documents and web pages, and any program or shortcut saved under another ending."));
        _pick.Children.Add(CustomCard());
        _pick.SizeChanged += (_, e) => { int c = e.NewSize.Width < 720 ? 2 : 4; if (_pick.Columns != c) _pick.Columns = c; };

        // ---- the threat scan screen
        _sv = new ScanAnimation(n => S.Call(n)) { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 0, 8) };
        _sv.ViewResults += () => SvShow(false);
        _sv.Closed += () => SvShow(false);

        // ---- progress (.progress)
        _status = Ui.T("Pick a scan above. Only files that need a look are listed.", size: 13, brush: "Ink2");
        Ui.Live(_status);
        _bar = new ProgressBar { Style = Ui.S("Bar"), Minimum = 0, Maximum = 100, Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
        _pathCnt = new TextBlock { FontSize = 12.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 8, 0) };
        _pathCnt.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
        DockPanel.SetDock(_pathCnt, Dock.Left);
        _pathText = Ui.Mid("", true);
        _pathText.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        _path = new DockPanel { Margin = new Thickness(0, 6, 0, 0), Visibility = Visibility.Collapsed };
        _path.Children.Add(_pathCnt);
        _path.Children.Add(_pathText);
        _prog = new StackPanel { Margin = new Thickness(24, 0, 24, 14) };
        _prog.Children.Add(_status);
        _prog.Children.Add(_bar);
        _prog.Children.Add(_path);

        // ---- toolbar
        _tally = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, MinWidth = 140 };
        _filter = new TextBox { Tag = "Filter by name or folder", Width = 220, Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center, ToolTip = "Filter results" };
        System.Windows.Automation.AutomationProperties.SetName(_filter, "Filter results by name or folder");
        _filter.TextChanged += (_, _) => { _filterT.Stop(); _filterT.Start(); };
        _filterT.Tick += (_, _) => { _filterT.Stop(); _filterText = _filter.Text.Trim(); _grid!.Refilter(); S.Mark("scan"); };
        _clean = new CheckBox { Content = "Show low-risk files", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
        _clean.Checked += (_, _) => CleanChanged();
        _clean.Unchecked += (_, _) => CleanChanged();
        _quar = Ui.Btn("Quarantine selected", () => _ = Actions.QuarantineFlow(_grid!.Selected()));
        _quar.IsEnabled = false;
        var tools = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
        tools.Children.Add(_filter); tools.Children.Add(_clean); tools.Children.Add(_quar);
        var toolbar = new DockPanel { Margin = new Thickness(24, 10, 12, 8), LastChildFill = false };
        DockPanel.SetDock(tools, Dock.Right);
        toolbar.Children.Add(_tally);
        toolbar.Children.Add(tools);
        DockPanel.SetDock(_tally, Dock.Left);
        // In a narrow window the count line goes on its own row above the tools instead of being squeezed.
        toolbar.SizeChanged += (_, e) =>
        {
            tools.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            bool narrow = e.NewSize.Width < tools.DesiredSize.Width + 260;
            var want = narrow ? Dock.Top : Dock.Left;
            if (DockPanel.GetDock(_tally) != want) DockPanel.SetDock(_tally, want);
            if (DockPanel.GetDock(tools) != (narrow ? Dock.Left : Dock.Right)) DockPanel.SetDock(tools, narrow ? Dock.Left : Dock.Right);
            _tally.Margin = narrow ? new Thickness(0, 0, 0, 6) : new Thickness(0);
        };
        toolbar.SetResourceReference(Panel.BackgroundProperty, "Bare");

        // ---- results grid
        _grid = new ScGrid("Scan results", "result",
            "No results yet. Start a scan above; only risky files and files that could not be fully checked are listed.",
            "Ctrl/Shift+click selects several · Enter opens · Delete quarantines",
            new[]
            {
                new ScCol("risk", "Risk", 92) { Dir = -1, Sort = r => (double)(Fmt.Rank(J.Str(r, "level")) * 1000 + (J.Num(r, "score") ?? 0)), Render = r => Ui.Risk(J.Str(r, "level")) },
                new ScCol("score", "Score", 60) { Dir = -1, Num = true, Sort = r => J.Num(r, "score") ?? 0, Render = r => Ui.Even(ScCell.Text(Fmt.Num(J.Num(r, "score") ?? 0))) },
                new ScCol("verdict", "Verdict", star: 22) { Sort = r => J.Str(r, "verdict"), Render = r => ScCell.Text(J.Bool(r, "quarantined") ? "Quarantined" : J.Str(r, "verdict"), tip: J.Str(r, "verdict")) },
                new ScCol("name", "File", star: 40) { Sort = r => J.Str(r, "name"), Render = r => ScCell.Text(J.Str(r, "name"), tip: J.Str(r, "name")) },
                new ScCol("folder", "Folder", star: 28) { Sort = r => J.Str(r, "folder"), Render = r => ScCell.Text(J.Str(r, "folder"), tip: J.Str(r, "folder"), brush: "Ink2") },
            },
            "risk", -1);
        _grid.RowGone = r => J.Bool(r, "quarantined");
        _grid.Filter = r =>
        {
            if (!S.ShowClean && J.Str(r, "level") == "low" && string.IsNullOrEmpty(J.Str(r, "error")) && !J.Bool(r, "incomplete")) return false;
            if (_filterText.Length > 0)
            {
                var f = _filterText.ToLowerInvariant();
                if (!J.Str(r, "name").ToLowerInvariant().Contains(f) && !J.Str(r, "folder").ToLowerInvariant().Contains(f)) return false;
            }
            return true;
        };
        _grid.Note = () =>
        {
            long low = J.Long(J.Obj(S.ScanDone, "counts"), "low");
            return S.Results.Count > 0 && !S.ShowClean && S.ScanDone != null && low > 0 ? Fmt.Num(low) + " low-risk files hidden" : "";
        };
        Ease.Changed += () => ScanDetail(_grid.Selected());
        _grid.Selected_ += sel => { ScanDetail(sel); _quar.IsEnabled = sel.Any(r => !J.Bool(r, "quarantined")); };
        _grid.Open += () => ScHelp.FocusDetail(_detail!, _detailScroll!);
        _grid.Delete += sel => _ = Actions.QuarantineFlow(sel);

        var main = new DockPanel();
        DockPanel.SetDock(toolbar, Dock.Top);
        main.Children.Add(toolbar);
        main.Children.Add(_grid);

        // ---- detail pane
        _detail = new StackPanel { Margin = new Thickness(18, 16, 18, 18) };
        _detailScroll = ScHelp.DetailPane(_detail);
        ListKeys.EscapeTo(_detailScroll, () => _grid.Row());

        _split = ScHelp.Split(main, _detailScroll);

        _top = new StackPanel();
        _top.Children.Add(head);
        _top.Children.Add(_pick);
        _top.Children.Add(_sv);
        _top.Children.Add(_prog);

        _page = new Grid();
        _page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        _page.Children.Add(_top);
        Grid.SetRow(_split, 1);
        _page.Children.Add(_split);
        _outer = new ScrollViewer { Content = _page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        _outer.SizeChanged += (_, _) => Fit();
        _top.SizeChanged += (_, _) => Fit();
        Content = _outer;

        // ---- events
        S.EventArrived += OnEvent;
        Actions.ItemsChanged += () => { _grid.RepaintAll(); _grid.Reselect(); };
        Actions.ScanStarting += kind =>
        {
            if (kind != "threat") { SvShow(false); return; }
            // Shown at once for a threat scan started here; the scan_start event fills it in. If the scan never
            // starts (an error), it is put away again.
            _sv.Prime();
            SvShow(true);
            var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(6) };
            t.Tick += (_, _) => { t.Stop(); if (_svOn && !S.Scanning && !_sv.HeardEvent) { _sv.Reset(); SvShow(false); } };
            t.Start();
        };
        ScanDetail(new List<JsonObject>());
    }

    // ------------------------------------------------------------------ building blocks

    static TextBlock Sign(string icon)
    {
        var t = Ui.Icon(icon, 17, "Rust");
        t.Margin = new Thickness(0, 1, 9, 0);
        t.VerticalAlignment = VerticalAlignment.Center;
        return t;
    }

    Button PickCard(string kind, string title, string text, bool rec, string? more = null)
    {
        var sp = new StackPanel();
        var head = new WrapPanel();
        head.Children.Add(Sign(kind switch { "threat" => "\uEA18", "quick" => "\uE945", _ => "\uEDA2" }));
        var name = Ui.T(title, size: 14, wrap: false, weight: FontWeights.SemiBold);
        name.Margin = new Thickness(0, 0, 8, 0);
        name.VerticalAlignment = VerticalAlignment.Center;
        head.Children.Add(name);
        sp.Children.Add(head);
        var t = Ui.T(text, size: 12.5, brush: "Ink2", weight: FontWeights.Normal);
        t.Margin = new Thickness(0, 6, 0, 0);
        t.LineHeight = 18;
        sp.Children.Add(t);
        if (rec)
        {
            var pill = Ui.Pill("Recommended", "Rust");
            pill.HorizontalAlignment = HorizontalAlignment.Left;
            pill.Margin = new Thickness(0, 9, 0, 0);
            sp.Children.Add(pill);
        }
        var b = ScHelp.CardButton(sp, rec);
        System.Windows.Automation.AutomationProperties.SetName(b, title);
        System.Windows.Automation.AutomationProperties.SetHelpText(b, (rec ? "Recommended. " : "") + text + (more == null ? "" : " " + more));
        b.ToolTip = more;
        b.Click += (_, _) => Actions.AskScan(kind);
        _pickBtns.Add(b);
        return b;
    }

    FrameworkElement CustomCard()
    {
        var sp = new DockPanel { LastChildFill = false };
        var top = new StackPanel();
        var name = Ui.T("Choose what to scan", size: 14, weight: FontWeights.SemiBold);
        name.VerticalAlignment = VerticalAlignment.Center;
        var head = new DockPanel();
        head.Children.Add(Sign("\uE8B7")); head.Children.Add(name);
        top.Children.Add(head);
        var t = Ui.T("Pick files or a folder. Or right-click anything in File Explorer and choose Scan with Ellis.", size: 12.5, brush: "Ink2");
        t.Margin = new Thickness(0, 6, 0, 0);
        t.LineHeight = 18;
        top.Children.Add(t);
        DockPanel.SetDock(top, Dock.Top);
        sp.Children.Add(top);
        var files = Ui.Btn("Files…", () => Actions.AskScan("files"), "BtnSmall");
        var folder = Ui.Btn("Folder…", () => Actions.AskScan("folder"), "BtnSmall");
        files.Margin = new Thickness(0, 0, 6, 0);
        _pickBtns.Add(files); _pickBtns.Add(folder);
        var btns = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        btns.Children.Add(files); btns.Children.Add(folder);
        DockPanel.SetDock(btns, Dock.Bottom);
        sp.Children.Add(btns);
        return Ui.Card(sp, new Thickness(16, 14, 16, 14), new Thickness(0, 0, 12, 12));
    }

    async void CleanChanged()
    {
        if (_settingClean) return;
        S.ShowClean = _clean.IsChecked == true;
        _grid.Refilter();
        S.Mark("scan");
        // the engine reads this setting to decide whether to send clean results
        await S.Call("set_setting", "show_clean", S.ShowClean);
    }

    /// <summary>The page scrolls as a whole in a small window, but the results area always gets a real height so the
    /// grid stays virtualised.</summary>
    void Fit()
    {
        if (_svOn) { _page.Height = double.NaN; return; }
        var h = Math.Max(_outer.ViewportHeight > 0 ? _outer.ViewportHeight : _outer.ActualHeight, _top.ActualHeight + 300);
        if (double.IsNaN(_page.Height) || Math.Abs(_page.Height - h) > 0.5) _page.Height = h;
    }

    void SvShow(bool on)
    {
        _svOn = on;
        _sv.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        _stop.Visibility = on || !S.Scanning ? Visibility.Collapsed : Visibility.Visible;
        _prog.Visibility = on ? Visibility.Collapsed : Visibility.Visible;
        _split.Visibility = on ? Visibility.Collapsed : Visibility.Visible;
        if (on) _sv.ShowView(); else _sv.HideView();
        Fit();
    }

    void SvRoute(JsonObject ev, string type)
    {
        if (type is not ("scan_start" or "scan_stage" or "scan_progress" or "scan_paused" or "scan_done")) return;
        if (type == "scan_start") SvShow(J.Str(ev, "kind") == "threat");
        else if (type == "scan_stage" && !_svOn) SvShow(true);
        if (_svOn) _sv.OnEvent(ev);
    }

    void OnEvent(JsonObject ev)
    {
        var type = J.Str(ev, "type");
        SvRoute(ev, type);
        switch (type)
        {
            case "scan_start":
            {
                _grid.Clear();
                ScanDetail(new List<JsonObject>());
                long total = J.Long(ev, "total");
                Ui.Say(_status, S.ScanLabel + " started" + (total > 0 ? ": " + Fmt.Plural(total, "file") + " to check." : "."));
                break;
            }
            case "scan_done":
                Ui.Say(_status, Fmt.ScanDoneText(S.ScanLabel ?? "", ev));
                break;
        }
    }

    // ------------------------------------------------------------------ rendering

    public override void Shown() => Fit();

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("scan")) RenderScan();
        if (dirty.Contains("scan") || dirty.Contains("scanprog")) RenderProgress();
    }

    void RenderScan()
    {
        _settingClean = true;
        _clean.IsChecked = S.ShowClean;
        _settingClean = false;
        var c = new Dictionary<string, long> { ["critical"] = 0, ["high"] = 0, ["medium"] = 0, ["low"] = 0 };
        long q = 0, err = 0;
        foreach (var r in S.Results.Values)
        {
            if (J.Bool(r, "quarantined")) { q++; continue; }
            var l = J.Str(r, "level");
            if (c.ContainsKey(l)) c[l]++;
            if (!string.IsNullOrEmpty(J.Str(r, "error"))) err++;
        }
        _tally.Children.Clear();
        if (S.Results.Count > 0 || S.ScanDone != null)
        {
            foreach (var k in new[] { "critical", "high", "medium" })
                if (c[k] > 0) _tally.Children.Add(TallyItem(Ui.Risk(k, Fmt.Num(c[k]) + " " + k)));
            bool failed = !S.Scanning && S.ScanDone != null && J.Bool(S.ScanDone, "failed");
            if (c["critical"] == 0 && c["high"] == 0 && c["medium"] == 0)
                _tally.Children.Add(TallyItem(Ui.T(S.Scanning ? "Nothing risky so far" : Fmt.ScanNothing(S.ScanDone), size: 13, brush: "Ink2", wrap: false)));
            if (failed) _tally.Children.Add(TallyItem(Ui.Risk("high", "scan did not finish")));
            long errN = Math.Max(err, !S.Scanning && S.ScanDone != null ? J.Long(S.ScanDone, "errors") : 0);
            if (errN > 0) _tally.Children.Add(TallyItem(Ui.T(Fmt.Num(errN) + " could not be scanned", size: 13, brush: "Ink2", wrap: false)));
            long closed = !S.Scanning ? J.Long(S.ScanDone, "folders_unread") : 0;
            if (closed > 0) _tally.Children.Add(TallyItem(Ui.T(Fmt.Plural(closed, "folder") + " could not be opened", size: 13, brush: "Ink2", wrap: false)));
            if (q > 0) _tally.Children.Add(TallyItem(Ui.T(Fmt.Num(q) + " quarantined", size: 13, brush: "Ink2", wrap: false)));
        }
        else _tally.Children.Add(TallyItem(Ui.T("Results", size: 13, brush: "Ink2", wrap: false)));
        _grid.Sync(S.Results);
    }

    static FrameworkElement TallyItem(FrameworkElement e)
    {
        e.Margin = new Thickness(0, 2, 12, 2);
        e.VerticalAlignment = VerticalAlignment.Center;
        return e;
    }

    void RenderProgress()
    {
        var p = S.ScanProg;
        bool busy = S.Scanning;
        foreach (var b in _pickBtns) b.IsEnabled = !busy;
        _stop.IsEnabled = busy;
        _stop.Visibility = !busy || _svOn ? Visibility.Collapsed : Visibility.Visible;
        _pick.Visibility = busy ? Visibility.Collapsed : Visibility.Visible;
        if (busy && p != null)
        {
            _bar.Visibility = Visibility.Visible;
            long done = J.Long(p, "done"), total = J.Long(p, "total");
            double? pct = total > 0 ? Math.Min(100, Math.Round(done * 100.0 / total)) : null;
            _bar.IsIndeterminate = pct == null;
            _bar.Value = pct ?? 0;
            _path.Visibility = Visibility.Visible;
            var path = J.Str(p, "path");
            bool listing = total == 0 && Regex.IsMatch(path, "^Listing files", RegexOptions.IgnoreCase);
            _pathCnt.Text = listing ? "Listing files…" : total > 0 ? Fmt.Num(done) + " of " + Fmt.Num(total) + " files" : "Starting…";
            var shown = listing ? Regex.Replace(path, @"^Listing files:\s*", "", RegexOptions.IgnoreCase) : path;
            _pathText.Text = shown;
            _pathText.ToolTip = string.IsNullOrEmpty(shown) ? null : shown;
        }
        else
        {
            _bar.Visibility = Visibility.Collapsed;
            _path.Visibility = Visibility.Collapsed;
        }
        if (_svOn && !busy) _stop.Visibility = Visibility.Collapsed;
    }

    // ------------------------------------------------------------------ detail pane (scanDetail)

    void ScanDetail(List<JsonObject> sel)
    {
        var pane = _detail;
        using var keep = Ui.KeepKeyboard(pane, () => _grid.Row());
        pane.Children.Clear();
        if (sel.Count == 0)
        {
            pane.Children.Add(ScHelp.Empty(S.Results.Count > 0 ? "Select a result to see why it was flagged." : "Details of the selected file appear here."));
            return;
        }
        if (sel.Count > 1)
        {
            var open = sel.Where(r => !J.Bool(r, "quarantined")).ToList();
            var c = new Dictionary<string, long>();
            foreach (var r in sel) { var l = J.Str(r, "level"); c[l] = (c.TryGetValue(l, out var n) ? n : 0) + 1; }
            pane.Children.Add(ScHelp.Title(Fmt.Plural(sel.Count, "file") + " selected"));
            var verdict = new WrapPanel { Margin = new Thickness(0, 0, 0, 12) };
            foreach (var k in new[] { "critical", "high", "medium", "low" })
                if (c.TryGetValue(k, out var n) && n > 0) { var e = Ui.Risk(k, Fmt.Num(n) + " " + k); e.Margin = new Thickness(0, 0, 12, 4); verdict.Children.Add(e); }
            pane.Children.Add(verdict);
            var qb = Ui.Btn("Quarantine " + Fmt.Num(open.Count), () => _ = Actions.QuarantineFlow(open), "BtnPrimary");
            qb.IsEnabled = open.Count > 0;
            pane.Children.Add(ScHelp.Btns(qb));
            pane.Children.Add(ScHelp.MultiList(sel.Take(40).Select(r => (J.Str(r, "level"), J.Str(r, "name"), J.Str(r, "path")))));
            if (sel.Count > 40) pane.Children.Add(ScHelp.Empty("and " + Fmt.Num(sel.Count - 40) + " more"));
            return;
        }
        var it = sel[0];
        var sha = J.Str(it, "sha256");
        bool quar = J.Bool(it, "quarantined"), allowed = J.Bool(it, "allowed");
        int rank = Fmt.Rank(J.Str(it, "level"));
        pane.Children.Add(ScHelp.Title(J.Str(it, "name")));
        pane.Children.Add(ScHelp.PathText(J.Str(it, "path")));
        var vrow = new WrapPanel { Margin = new Thickness(0, 0, 0, 12) };
        var risk = Ui.Risk(J.Str(it, "level")); risk.Margin = new Thickness(0, 0, 12, 4); vrow.Children.Add(risk);
        var score = new TextBlock { Text = Fmt.Num(J.Num(it, "score") ?? 0) + " / 100", FontSize = 13, Margin = new Thickness(0, 0, 12, 4), VerticalAlignment = VerticalAlignment.Center };
        score.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        if (!Ease.Simple) vrow.Children.Add(score);
        var vt = Ui.T(J.Str(it, "verdict"), size: 13); vt.VerticalAlignment = VerticalAlignment.Center; vt.Margin = new Thickness(0, 0, 0, 4);
        vrow.Children.Add(vt);
        pane.Children.Add(vrow);

        pane.Children.Add(ScHelp.Todo(Advice.ForFile(it)));

        var qBtn = Ui.Btn(quar ? "Quarantined" : "Quarantine", () => _ = Actions.QuarantineFlow(new[] { it }), rank >= 3 && !quar ? "BtnPrimary" : "Btn");
        qBtn.IsEnabled = !quar;
        var btns = new List<UIElement> { qBtn };
        if (!quar && !allowed && rank >= 3) btns.Add(Ui.Btn("Allow", () => _ = Actions.AllowFlow(it), tip: "Trust this exact file from now on"));
        pane.Children.Add(ScHelp.Btns(btns.ToArray()));
        btns = new List<UIElement>();                   // the ones for a closer look come after the reasons
        var sif = Ui.Btn("Show in folder", () => Actions.ShowInFolder(J.Str(it, "path"))); sif.IsEnabled = !quar; btns.Add(sif);
        if (!Ease.Simple)
        {
            btns.Add(Actions.CopyButton("Copy SHA-256", sha));
            var lk = Ui.Btn("Look up hash", () => Actions.LookupHash(sha)); lk.IsEnabled = sha != ""; btns.Add(lk);
        }
        var rw = Ui.Btn("Report wrong rating", () => Actions.ReportWrong(it), tip: "Opens the public \"Wrong detection\" form on GitHub with this file’s fingerprint and reasons. You check it before posting.");
        rw.IsEnabled = sha != ""; btns.Add(rw);

        var reasons = J.Arr(it, "reasons");
        if (reasons.Count > 0)
        {
            var sec = ScHelp.Section("Why");
            sec.Children.Add(Actions.ReasonList(reasons));
            if (rank >= 2 && !allowed)
                sec.Children.Add(ScHelp.Note("This rating is Ellis’s automated opinion, based on the reasons above. It is not proof that the file or its maker is malicious, and it can be wrong. If you trust this file, choose Allow."));
            pane.Children.Add(sec);
        }
        var error = J.Str(it, "error");
        if (error != "")
        {
            var sec = ScHelp.Section("Could not fully scan");
            sec.Children.Add(ScHelp.DText(error));
            pane.Children.Add(sec);
        }
        var facts = new List<(string, object)>();
        void Fact(string k, string? v, bool mono = false)
        {
            if (string.IsNullOrEmpty(v)) return;
            if (mono)
            {
                var t = new TextBlock { Text = v, FontFamily = Ui.Mono, FontSize = 12, TextWrapping = TextWrapping.Wrap };
                t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
                facts.Add((k, t));
            }
            else facts.Add((k, v));
        }
        Fact("Size", Fmt.Human(J.Num(it, "size")));
        Fact("Type", Fmt.KindLabel(J.Str(it, "kind")));
        var signer = J.Str(it, "signer");
        Fact("Signed by", signer != "" ? signer + (J.Bool(it, "signed_valid") ? "" : " (signature not valid)") : "Not signed");
        Fact("From internet", J.Bool(it, "downloaded") ? "Yes, marked as downloaded" : "No mark");
        if (J.Bool(it, "known_malware")) Fact("Reported as malware", "Yes: the reasons say by which list or scanner. It can be a false alarm.");
        if (J.Bool(it, "pup") && !J.Bool(it, "known_malware")) Fact("Potentially unwanted", "It may do things you did not ask for (see the reasons). Many people choose to remove such programs; it is your call.");
        if (allowed) Fact("Allowed", "Yes, by you" + (J.Str(it, "allowed_level") is { Length: > 0 } al ? " (was rated " + al + ")" : ""));
        if (J.Bool(it, "bomb")) Fact("Archive", "Zip bomb. Do not extract.");
        if (!Ease.Simple) Fact("SHA-256", sha != "" ? sha : "Not computed", true);
        var fsec = ScHelp.Section("File");
        fsec.Children.Add(Ui.Facts(facts, 120));
        fsec.Children.Add(ScHelp.Btns(btns.ToArray()));
        pane.Children.Add(fsec);
        pane.Children.Add(Actions.ReportBlock(it["id"], true));
    }
}

// ====================================================================== shared helpers for the Scan and Check pages

/// <summary>Bits of the detail pane and page layout shared by the Scan and System check pages.</summary>
internal static class ScHelp
{
    /// <summary>A row in words, for screen readers: the file or the event, then its risk. (Without this they read out the
    /// name of the class.)</summary>
    public static string RowName(JsonObject o)
    {
        var what = new[] { J.Str(o, "title"), J.Str(o, "name"), Fmt.BaseOf(J.Str(o, "path")) }.FirstOrDefault(x => x.Length > 0) ?? "Unnamed";
        // a file that could not be checked is rated low, like a clean one: its verdict says what it is
        bool unread = J.Str(o, "level") == "low" && (J.Str(o, "error") != "" || J.Bool(o, "incomplete"));
        var risk = !unread ? Fmt.Label(J.Str(o, "level")) : J.Str(o, "verdict") is { Length: > 0 } v ? v : "Could not fully scan";
        return what + ", " + risk + (J.Bool(o, "quarantined") ? ", quarantined" : "");
    }

    /// <summary>.split: the list on the left, a 340 px detail pane on the right, with a splitter between.</summary>
    public static Grid Split(UIElement main, UIElement detail)
    {
        var g = new Grid { MinHeight = 260 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 300 });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(340), MinWidth = 240 });
        g.Children.Add(main);
        var bar = Ui.Splitter();
        Grid.SetColumn(bar, 1); g.Children.Add(bar);
        Grid.SetColumn(detail, 2); g.Children.Add(detail);
        return g;
    }

    public static ScrollViewer DetailPane(StackPanel content)
    {
        var sv = new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        sv.SetResourceReference(Control.BackgroundProperty, "Surface");
        AutomationName(sv, "Details");
        return sv;
    }

    static void AutomationName(DependencyObject d, string n) => System.Windows.Automation.AutomationProperties.SetName(d, n);

    /// <summary>focusDetail(): the first usable button in the pane, else the pane.</summary>
    public static void FocusDetail(StackPanel pane, ScrollViewer host)
    {
        var b = FindFirst(pane);
        if (b != null) b.Focus();
        else { host.Focusable = true; host.Focus(); host.Focusable = false; }
    }

    static Control? FindFirst(DependencyObject d)
    {
        foreach (var c in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>())
        {
            if (c is Button b && b.IsEnabled && b.IsVisible) return b;
            if (c is Expander ex) return ex;
            var f = FindFirst(c);
            if (f != null) return f;
        }
        return null;
    }

    public static TextBlock Empty(string text)
    {
        var t = Ui.T(text, size: 13, brush: "Ink2");
        t.Margin = new Thickness(0, 4, 0, 4);
        return t;
    }

    public static TextBlock Title(string text)
    {
        var t = Ui.T(text, "H2");
        t.Margin = new Thickness(0, 0, 0, 4);
        return t;
    }

    public static TextBlock PathText(string path)
    {
        var t = new TextBlock { Text = path, FontFamily = Ui.Mono, FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12), ToolTip = string.IsNullOrEmpty(path) ? null : path };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        return t;
    }

    public static WrapPanel Btns(params UIElement[] btns)
    {
        var w = new WrapPanel { Margin = new Thickness(0, 0, 0, 4) };
        foreach (var b in btns)
        {
            if (b is FrameworkElement fe) fe.Margin = new Thickness(0, 0, 6, 6);
            w.Children.Add(b);
        }
        return w;
    }

    /// <summary>What to do, in one or two plain sentences, before the reasons and the numbers.</summary>
    public static FrameworkElement Todo(string text)
    {
        var t = Ui.T(text, size: 14, weight: FontWeights.SemiBold);
        t.Margin = new Thickness(0, 0, 0, 12);
        return t;
    }

    /// <summary>.d-sec with its h3 heading.</summary>
    public static StackPanel Section(string heading)
    {
        var s = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        s.Children.Add(Ui.HSec(heading, new Thickness(0, 12, 0, 8)));
        return s;
    }

    public static TextBlock DText(string text)
    {
        var t = Ui.T(text, size: 13);
        t.TextWrapping = TextWrapping.Wrap;
        return t;
    }

    public static TextBlock Note(string text)
    {
        var t = Ui.T(text, size: 12, brush: "Ink2");
        t.Margin = new Thickness(0, 8, 0, 0);
        return t;
    }

    /// <summary>.d-fix: the "What to do" text with a rust rule on its left.</summary>
    public static FrameworkElement Fix(string text)
    {
        var b = new Border { BorderThickness = new Thickness(2, 0, 0, 0), Padding = new Thickness(10, 2, 0, 2), Child = DText(text) };
        b.SetResourceReference(Border.BorderBrushProperty, "Rust");
        return b;
    }

    public static FrameworkElement MultiList(IEnumerable<(string level, string name, string tip)> items)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 8, 0, 0) };
        foreach (var (level, name, tip) in items)
        {
            var row = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
            var r = Ui.Risk(level); r.Margin = new Thickness(0, 0, 8, 0); r.Width = 84;
            DockPanel.SetDock(r, Dock.Left);
            row.Children.Add(r);
            var t = Ui.Mid(name); t.ToolTip = string.IsNullOrEmpty(tip) ? name : tip; t.FontSize = 13;
            row.Children.Add(t);
            sp.Children.Add(row);
        }
        return sp;
    }

    /// <summary>A .sp scan choice: a big button with a title and a line of text.</summary>
    public static Button CardButton(UIElement content, bool rec, Thickness? pad = null, VerticalAlignment stands = VerticalAlignment.Top)
    {
        var tpl = new ControlTemplate(typeof(Button));
        var p = pad ?? new Thickness(16, 14, 16, 14);
        var bd = new FrameworkElementFactory(typeof(Ellis.Controls.GlowCard));
        bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        bd.SetResourceReference(Border.CornerRadiusProperty, "RCard");
        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        cp.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Stretch);
        cp.SetValue(FrameworkElement.VerticalAlignmentProperty, stands);
        bd.AppendChild(cp);
        tpl.VisualTree = bd;
        var b = new Button
        {
            Template = tpl, Content = content, Padding = p, Height = double.NaN, BorderThickness = new Thickness(1),
            Margin = new Thickness(0, 0, 12, 12), HorizontalContentAlignment = HorizontalAlignment.Stretch, Cursor = Cursors.Hand,
            FocusVisualStyle = null,
        };
        string idleLine = rec ? "Rust" : "Rim";
        b.SetResourceReference(Control.BackgroundProperty, rec ? "RustSoft" : "Surface");
        b.SetResourceReference(Control.BorderBrushProperty, idleLine);
        void Look()
        {
            bool hot = b.IsEnabled && (b.IsMouseOver || b.IsKeyboardFocused);
            b.SetResourceReference(Control.BorderBrushProperty, hot && !rec ? "Ink3" : idleLine);
            b.BorderThickness = new Thickness(b.IsKeyboardFocused ? 2 : 1);
            b.Padding = b.IsKeyboardFocused ? new Thickness(p.Left - 1, p.Top - 1, p.Right - 1, p.Bottom - 1) : p;
            b.Opacity = b.IsEnabled ? 1 : 0.5;
        }
        b.MouseEnter += (_, _) => Look();
        b.MouseLeave += (_, _) => Look();
        b.GotKeyboardFocus += (_, _) => Look();
        b.LostKeyboardFocus += (_, _) => Look();
        b.IsEnabledChanged += (_, _) => Look();
        return b;
    }
}

// ====================================================================== the grid (app.js class Grid)

/// <summary>What the keyboard and a screen reader need in every list. The Tab key goes to a list and on to what comes after it: WPF sends
/// it through every cell of every row, and nobody gets to the end of a full event log that way. The arrow keys move inside.</summary>
internal static class ListKeys
{
    static T? Above<T>(DependencyObject? d) where T : DependencyObject
    {
        while (d is not (null or T)) d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        return (T?)d;
    }

    /// <summary>The Tab key in a list: out of it, from the last cell of the row forwards or from the first one back.</summary>
    public static void Leave(DataGrid g, KeyEventArgs e)
    {
        if ((Keyboard.Modifiers & ~ModifierKeys.Shift) != 0) return;
        bool back = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;
        if (Above<DataGridRow>(e.OriginalSource as DependencyObject) is not { } row) return;
        var cols = g.Columns.Where(c => c.Visibility == Visibility.Visible).OrderBy(c => c.DisplayIndex).ToList();
        if (cols.Count == 0 || Above<DataGridCell>((back ? cols[0] : cols[^1]).GetCellContent(row)) is not { } cell) return;
        e.Handled = true;
        cell.MoveFocus(new TraversalRequest(back ? FocusNavigationDirection.Previous : FocusNavigationDirection.Next));
    }

    /// <summary>The cell that had the keyboard last, or the first one of the selected row; the list itself can't have it.</summary>
    public static UIElement? Row(DataGrid g)
    {
        if (g.Items.Count == 0 || g.Columns.Count == 0) return null;
        var item = g.SelectedItem ?? g.CurrentItem;
        return Cell(g, item != null && g.Items.Contains(item) ? item : g.Items[0]);
    }

    static UIElement? Cell(DataGrid g, object item)
    {
        g.ScrollIntoView(item);
        g.UpdateLayout();
        var col = g.CurrentCell.IsValid && g.CurrentCell.Item == item ? g.CurrentCell.Column : g.Columns.First(c => c.Visibility == Visibility.Visible);
        return g.ItemContainerGenerator.ContainerFromItem(item) is DataGridRow row ? Above<DataGridCell>(col.GetCellContent(row)) : null;
    }

    /// <summary>The Tab key comes back to the row where it left the list, not to the first one.</summary>
    public static void Return(DataGrid g)
    {
        object? last = null;
        g.PreviewLostKeyboardFocus += (_, e) => { if (Above<DataGridRow>(e.OldFocus as DependencyObject) is { } row) last = row.Item; };
        g.PreviewGotKeyboardFocus += (_, e) =>
        {
            if (e.NewFocus is not DataGridCell to || e.OldFocus is not DependencyObject from || Above<DataGrid>(from) == g || !Keyboard.IsKeyDown(Key.Tab)) return;
            var item = last != null && g.Items.Contains(last) ? last : g.SelectedItem;
            last = null;
            if (item == null || Above<DataGridRow>(to)?.Item == item || Cell(g, item) is not { } cell) return;
            e.Handled = true;
            cell.Focus();
        };
    }

    /// <summary>Escape in the details goes back to the list (Enter in the list goes to the details).</summary>
    public static void EscapeTo(ScrollViewer pane, Func<UIElement?> row) =>
        pane.KeyDown += (_, e) => { if (e.Key == Key.Escape && row() is { } cell) { e.Handled = true; cell.Focus(); } };

    /// <summary>A cell is called by the words in it. (Otherwise a screen reader says "Item: ..., Column Display Index: 1".)</summary>
    public static void Name(DataGridCell cell, FrameworkElement content) => System.Windows.Automation.AutomationProperties.SetName(cell, Words(content) is { Length: > 0 } w ? w : "Empty");

    public static string Words(DependencyObject d) => d switch
    {
        Sign => "",
        TextBlock t => Ui.Words(t),
        _ => string.Join(" ", LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>().Select(Words).Where(x => x != "")),
    };
}

/// <summary>A column of an <see cref="ScGrid"/>: its label, width, how it sorts and how a cell looks.</summary>
internal sealed class ScCol
{
    public ScCol(string key, string label, double px = 0, double star = 0) { Key = key; Label = label; Px = px; Star = star; }
    public string Key, Label;
    public double Px, Star;
    public int Dir = 1;
    public bool Num;
    public Func<JsonObject, object?> Sort = _ => null;
    public Func<JsonObject, FrameworkElement> Render = _ => new TextBlock();
}

/// <summary>One row: the engine's item and a version number that cells watch to redraw themselves.</summary>
internal sealed class ScRow : INotifyPropertyChanged
{
    public ScRow(string id, JsonObject o, long ord) { Id = id; O = o; Ord = ord; }
    public string Id;
    public JsonObject O;
    public long Ord;
    public int Ver { get; private set; }
    public event PropertyChangedEventHandler? PropertyChanged;
    public void Bump() { Ver++; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Ver))); }
    /// <summary>What a screen reader calls the row.</summary>
    public override string ToString() => ScHelp.RowName(O);
}

/// <summary>An ObservableCollection that can take many rows with one Reset (a scan can add thousands).</summary>
internal sealed class ScList : ObservableCollection<ScRow>
{
    public void ResetTo(IEnumerable<ScRow> rows)
    {
        Items.Clear();
        foreach (var r in rows) Items.Add(r);
        OnPropertyChanged(new PropertyChangedEventArgs("Count"));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}

/// <summary>A cell made by code from the row's item; it redraws when the row's version changes.</summary>
internal sealed class ScCell : Border
{
    readonly ScRow _row;
    readonly ScCol _col;
    readonly Func<JsonObject, bool>? _gone;
    int _ver = -1;

    readonly DataGridCell _cell;

    public ScCell(DataGridCell cell, ScRow row, ScCol col, Func<JsonObject, bool>? gone)
    {
        _cell = cell; _row = row; _col = col; _gone = gone;
        Background = Brushes.Transparent;
        Build();
        Loaded += (_, _) => { _row.PropertyChanged += OnRow; if (_ver != _row.Ver) Build(); };
        Unloaded += (_, _) => _row.PropertyChanged -= OnRow;
    }

    void OnRow(object? s, PropertyChangedEventArgs e) => Build();

    void Build()
    {
        _ver = _row.Ver;
        FrameworkElement el;
        try { el = _col.Render(_row.O); } catch { el = new TextBlock(); }
        if (_gone != null && _gone(_row.O)) Gone(el);
        Child = el;
        ListKeys.Name(_cell, el);
    }

    /// <summary>tr.gone: quarantined rows read as greyed italics.</summary>
    static void Gone(DependencyObject el)
    {
        if (el is TextBlock t) { t.FontStyle = FontStyles.Italic; t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2"); t.FontWeight = FontWeights.Normal; return; }
        if (el is Panel p) foreach (UIElement c in p.Children) Gone(c);
    }

    public static TextBlock Text(string text, string? tip = null, bool mono = false, string brush = "Ink")
    {
        var t = new TextBlock { Text = text ?? "", TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap, VerticalAlignment = VerticalAlignment.Center };
        if (!string.IsNullOrEmpty(tip)) t.ToolTip = tip;
        if (mono) { t.FontFamily = Ui.Mono; t.FontSize = 12; }
        t.SetResourceReference(TextBlock.ForegroundProperty, brush);
        return t;
    }
}

internal sealed class ScColumn : DataGridColumn
{
    public readonly ScCol Def;
    readonly Func<Func<JsonObject, bool>?> _gone;
    public ScColumn(ScCol def, Func<Func<JsonObject, bool>?> gone)
    {
        Def = def; _gone = gone;
        Header = def.Label;
        SortMemberPath = def.Key;
        CanUserSort = true;
        Width = def.Px > 0 ? new DataGridLength(def.Px) : new DataGridLength(def.Star > 0 ? def.Star : 1, DataGridLengthUnitType.Star);
        if (def.Px > 0) MinWidth = Math.Min(def.Px, 50);
        else MinWidth = 60;
    }
    protected override FrameworkElement GenerateElement(DataGridCell cell, object dataItem)
        => dataItem is ScRow r ? new ScCell(cell, r, Def, _gone()) : new TextBlock();
    protected override FrameworkElement GenerateEditingElement(DataGridCell cell, object dataItem) => GenerateElement(cell, dataItem);
}

/// <summary>"collator": case-insensitive, numbers inside text compared as numbers; numbers before text.</summary>
internal sealed class ScSort : IComparer
{
    readonly Func<JsonObject, object?> _val;
    readonly int _dir;
    public ScSort(Func<JsonObject, object?> val, int dir) { _val = val; _dir = dir; }
    public int Compare(object? a, object? b)
    {
        if (a is not ScRow x || b is not ScRow y) return 0;
        var vx = _val(x.O); var vy = _val(y.O);
        int d;
        if (vx is double dx && vy is double dy) d = dx.CompareTo(dy);
        else d = Natural(vx?.ToString() ?? "", vy?.ToString() ?? "");
        return d != 0 ? d * _dir : x.Ord.CompareTo(y.Ord);
    }

    public static int Natural(string a, string b)
    {
        int i = 0, j = 0;
        while (i < a.Length && j < b.Length)
        {
            if (char.IsDigit(a[i]) && char.IsDigit(b[j]))
            {
                int si = i, sj = j;
                while (i < a.Length && char.IsDigit(a[i])) i++;
                while (j < b.Length && char.IsDigit(b[j])) j++;
                var na = a[si..i].TrimStart('0'); var nb = b[sj..j].TrimStart('0');
                if (na.Length != nb.Length) return na.Length.CompareTo(nb.Length);
                int c = string.CompareOrdinal(na, nb);
                if (c != 0) return c;
            }
            else
            {
                int c = string.Compare(a, i, b, j, 1, CultureInfo.GetCultureInfo("en-GB"), CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace);
                if (c != 0) return c;
                i++; j++;
            }
        }
        return (a.Length - i).CompareTo(b.Length - j);
    }
}

/// <summary>
/// The page's Grid as a WPF DataGrid: sortable columns (click a heading; again to reverse), Ctrl/Shift multi-select,
/// keyboard (arrows, Page Up/Down, Home/End, Space toggles, Ctrl+A, Enter opens, Delete quarantines, Esc clears),
/// a footer with the counts and a note, and an empty message. Rows are kept by id and added in batches.
/// </summary>
internal sealed class ScGrid : DockPanel
{
    public readonly DataGrid G;
    readonly ScList _items = new();
    readonly ListCollectionView _view;
    readonly Dictionary<string, ScRow> _byId = new();
    readonly ScColumn[] _cols;
    readonly TextBlock _footN = Foot(), _footSel = Foot(), _footNote = Foot();
    readonly TextBlock _empty;
    readonly string _noun;
    string _sortKey;
    int _sortDir;
    long _ord;
    bool _selQueued;

    public Func<JsonObject, bool>? Filter;
    public Func<JsonObject, bool>? RowGone;
    public Func<string>? Note;
    public event Action<List<JsonObject>>? Selected_;
    public event Action? Open;
    public event Action<List<JsonObject>>? Delete;

    public ScGrid(string label, string noun, string empty, string keys, ScCol[] cols, string sortKey, int sortDir)
    {
        _noun = noun;
        _sortKey = sortKey; _sortDir = sortDir;
        _view = new ListCollectionView(_items);
        _view.Filter = o => o is ScRow r && (Filter == null || Filter(r.O));
        G = new DataGrid
        {
            ItemsSource = _view, CanUserSortColumns = true, IsReadOnly = true, SelectionMode = DataGridSelectionMode.Extended,
            SelectionUnit = DataGridSelectionUnit.FullRow, HeadersVisibility = DataGridHeadersVisibility.Column,
            AutoGenerateColumns = false, CanUserResizeColumns = true, EnableRowVirtualization = true, EnableColumnVirtualization = false,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        };
        VirtualizingPanel.SetIsVirtualizing(G, true);
        VirtualizingPanel.SetVirtualizationMode(G, VirtualizationMode.Standard);   // cells are made per item, so no recycling
        VirtualizingPanel.SetScrollUnit(G, ScrollUnit.Item);
        System.Windows.Automation.AutomationProperties.SetName(G, label);
        _cols = cols.Select(c => new ScColumn(c, () => RowGone)).ToArray();
        foreach (var c in _cols) G.Columns.Add(c);
        void Fewer()
        {
            foreach (var c in _cols) if (c.Def.Key == "score") c.Visibility = Ease.Simple ? Visibility.Collapsed : Visibility.Visible;
        }
        Ease.Changed += Fewer;
        Fewer();
        G.Sorting += OnSorting;
        G.SelectionChanged += (_, _) => QueueSelect();
        G.PreviewKeyDown += OnKey;
        ListKeys.Return(G);
        G.MouseDoubleClick += (_, e) =>
        {
            if (e.OriginalSource is DependencyObject d && FindRow(d) != null) Open?.Invoke();
        };
        ApplySort();

        var foot = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(24, 7, 16, 8), ToolTip = keys };
        foot.SetResourceReference(Border.BorderBrushProperty, "Line2");
        var fp = new StackPanel { Orientation = Orientation.Horizontal };
        fp.Children.Add(_footN); fp.Children.Add(_footSel); fp.Children.Add(_footNote);
        foot.Child = fp;
        SetDock(foot, Dock.Bottom);
        Children.Add(foot);

        _empty = Ui.T(empty, size: 13, brush: "Ink2");
        _empty.Margin = new Thickness(24, 48, 24, 0);
        _empty.HorizontalAlignment = HorizontalAlignment.Center;
        _empty.TextAlignment = TextAlignment.Center;
        _empty.VerticalAlignment = VerticalAlignment.Top;
        _empty.IsHitTestVisible = false;
        var host = new Grid();
        host.Children.Add(G);
        host.Children.Add(_empty);
        Children.Add(host);
        UpdateFoot();
    }

    static TextBlock Foot()
    {
        var t = new TextBlock { FontSize = 12, Margin = new Thickness(0, 0, 16, 0), TextTrimming = TextTrimming.CharacterEllipsis };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        return t;
    }

    static DataGridRow? FindRow(DependencyObject? d)
    {
        while (d != null && d is not DataGridRow)
        {
            if (d is DataGridColumnHeader) return null;
            d = d is Visual || d is System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        }
        return d as DataGridRow;
    }

    // ------------------------------------------------------------------ rows

    /// <summary>setRows(): brings the rows in line with the store's items (adds, replaces and drops by id).</summary>
    public void Sync(IReadOnlyDictionary<string, JsonObject> src)
    {
        bool removed = false, changed = false;
        if (_byId.Count > 0)
        {
            foreach (var id in _byId.Keys.ToList())
                if (!src.ContainsKey(id)) { _byId.Remove(id); removed = true; }
        }
        var added = new List<ScRow>();
        foreach (var (id, o) in src)
        {
            if (_byId.TryGetValue(id, out var row))
            {
                if (!ReferenceEquals(row.O, o)) { row.O = o; row.Bump(); changed = true; }
            }
            else
            {
                var r = new ScRow(id, o, ++_ord);
                _byId[id] = r;
                added.Add(r);
            }
        }
        if (removed || added.Count > 40)
        {
            var all = removed ? _items.Where(r => _byId.ContainsKey(r.Id)).Concat(added).ToList() : _items.Concat(added).ToList();
            _items.ResetTo(all);
        }
        else
        {
            foreach (var r in added) _items.Add(r);
            if (changed) _view.Refresh();
        }
        if (removed || changed) QueueSelect();
        UpdateFoot();
    }

    public void Clear()
    {
        if (_byId.Count == 0) return;
        _byId.Clear();
        _items.ResetTo(Array.Empty<ScRow>());
        UpdateFoot();
    }

    public void Refilter()
    {
        _view.Refresh();
        UpdateFoot();
        QueueSelect();
    }

    /// <summary>Redraws every visible cell (after quarantine or allow changed the items in place).</summary>
    public void RepaintAll()
    {
        foreach (var r in _byId.Values) r.Bump();
        UpdateFoot();
    }

    /// <summary>changed(): tells the page about the selection again (the detail pane redraws).</summary>
    public void Reselect() => QueueSelect();

    public int Count => _view.Count;

    public List<JsonObject> Selected()
    {
        var set = new HashSet<ScRow>(G.SelectedItems.OfType<ScRow>());
        if (set.Count == 0) return new List<JsonObject>();
        if (set.Count == 1) return new List<JsonObject> { set.First().O };
        var list = new List<JsonObject>(set.Count);
        foreach (var o in _view) if (o is ScRow r && set.Contains(r)) list.Add(r.O);
        return list;
    }

    public void ClearSelection() { G.UnselectAll(); G.CurrentItem = null; }

    void QueueSelect()
    {
        if (_selQueued) return;
        _selQueued = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
        {
            _selQueued = false;
            UpdateFoot();
            Selected_?.Invoke(Selected());
        }));
    }

    public void UpdateFoot()
    {
        int n = _view.Count;
        _empty.Visibility = n > 0 ? Visibility.Collapsed : Visibility.Visible;
        _footN.Text = Fmt.Plural(n, _noun);
        int s = G.SelectedItems.Count;
        _footSel.Text = s > 0 ? Fmt.Num(s) + " selected" : "";
        _footNote.Text = Note?.Invoke() ?? "";
    }

    // ------------------------------------------------------------------ sorting

    void OnSorting(object? sender, DataGridSortingEventArgs e)
    {
        e.Handled = true;
        if (e.Column is not ScColumn c) return;
        if (_sortKey == c.Def.Key) _sortDir = -_sortDir;
        else { _sortKey = c.Def.Key; _sortDir = c.Def.Dir; }
        ApplySort();
    }

    void ApplySort()
    {
        var col = _cols.FirstOrDefault(x => x.Def.Key == _sortKey) ?? _cols[0];
        foreach (var c in _cols) c.SortDirection = c == col ? (_sortDir > 0 ? ListSortDirection.Ascending : ListSortDirection.Descending) : null;
        _view.CustomSort = new ScSort(col.Def.Sort, _sortDir);
        if (G.SelectedItem != null) G.ScrollIntoView(G.SelectedItem);
    }

    // ------------------------------------------------------------------ keyboard

    void FocusItem(object item)
    {
        G.CurrentCell = new DataGridCellInfo(item, G.Columns[0]);
        G.ScrollIntoView(item);
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            if (G.ItemContainerGenerator.ContainerFromItem(item) is DataGridRow row && G.Columns[0].GetCellContent(row)?.Parent is DataGridCell cell) cell.Focus();
        }));
    }

    /// <summary>The cell to go back to from the details.</summary>
    public UIElement? Row() => ListKeys.Row(G);

    void OnKey(object sender, KeyEventArgs e)
    {
        if (e.OriginalSource is TextBox) return;
        switch (e.Key)
        {
            case Key.Tab: ListKeys.Leave(G, e); return;
            case Key.Enter:
            {
                var cur = G.CurrentItem as ScRow ?? G.SelectedItem as ScRow;
                if (cur == null) return;
                e.Handled = true;
                if (!G.SelectedItems.Contains(cur)) { G.SelectedItems.Clear(); G.SelectedItems.Add(cur); }
                Open?.Invoke();
                return;
            }
            case Key.Delete:
                if (G.SelectedItems.Count > 0 && Delete != null) { e.Handled = true; Delete(Selected()); }
                return;
            case Key.Escape:
                if (G.SelectedItems.Count > 0) { G.UnselectAll(); e.Handled = true; }
                return;
            case Key.Home:
            case Key.End:
            {
                // Home/End go to the first/last row (DataGrid's own Home/End move along the row)
                if (_view.Count == 0) return;
                e.Handled = true;
                int to = e.Key == Key.Home ? 0 : _view.Count - 1;
                var target = _view.GetItemAt(to);
                if ((Keyboard.Modifiers & ModifierKeys.Shift) != 0)
                {
                    int from = G.CurrentItem != null ? _view.IndexOf(G.CurrentItem) : to;
                    if (from < 0) from = to;
                    int lo = Math.Min(from, to), hi = Math.Max(from, to);
                    if (lo == 0 && hi == _view.Count - 1) G.SelectAll();
                    else
                    {
                        G.UnselectAll();
                        for (int i = lo; i <= hi; i++) G.SelectedItems.Add(_view.GetItemAt(i));
                    }
                }
                else if ((Keyboard.Modifiers & ModifierKeys.Control) == 0) G.SelectedItem = target;
                FocusItem(target);
                return;
            }
            case Key.Space:
            {
                var cur = G.CurrentItem as ScRow;
                if (cur != null)
                {
                    if (G.SelectedItems.Contains(cur)) G.SelectedItems.Remove(cur); else G.SelectedItems.Add(cur);
                }
                e.Handled = true;
                return;
            }
        }
    }
}
