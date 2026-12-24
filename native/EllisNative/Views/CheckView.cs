// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;

namespace Ellis.Views;

/// <summary>
/// The System check page (index.html #view-check; app.js CHECK_AREAS, setupCheck, beginCheck/endCheck's page part,
/// renderCheck, renderCheckProgress, checkDetail and the check_progress status line). The findings themselves are
/// kept by the store (S.Findings).
/// </summary>
public sealed class CheckView : ViewBase
{
    public override string Key => "check";

    static readonly (string key, string label)[] Areas =
    {
        ("all", "Everything"),
        ("posture", "Security settings"),
        ("persistence", "Start-up items"),
        ("processes", "Running programs"),
        ("network", "Network"),
        ("extensions", "Browser extensions"),
        ("browsers", "Browser settings"),
        ("drivers", "Drivers"),
        ("clickfix", "ClickFix traces"),
    };

    readonly Button _run;
    readonly List<RadioButton> _radios = new();
    readonly TextBlock _status;
    readonly ProgressBar _bar;
    readonly WrapPanel _tally;
    readonly CheckBox _ok;
    readonly ScGrid _grid;
    readonly StackPanel _detail;
    readonly ScrollViewer _detailScroll;
    readonly StackPanel _top;
    readonly Grid _page;
    readonly ScrollViewer _outer;
    bool _showOk;

    public CheckView()
    {
        _run = Ui.Btn("Run check", () => Actions.RunCheck(S.CheckWhich), "BtnPrimary");
        var head = Header("System check", null, _run);

        // ---- what to check (fieldset.seg)
        var seg = new WrapPanel { Margin = new Thickness(24, 0, 24, 14) };
        System.Windows.Automation.AutomationProperties.SetName(seg, "What to check");
        foreach (var (k, label) in Areas)
        {
            var rb = SegButton(label, k == "all");
            rb.Tag = k;
            rb.Checked += (_, _) => { S.CheckWhich = k; Look(); };
            rb.Unchecked += (_, _) => Look();
            _radios.Add(rb);
            seg.Children.Add(rb);
        }

        // ---- progress
        _status = Ui.T("Looks for weak Windows settings and for suspicious things that start with Windows or run in the background. Nothing is changed.", size: 13, brush: "Ink2");
        Ui.Live(_status);
        _bar = new ProgressBar { Style = Ui.S("Bar"), Minimum = 0, Maximum = 100, Margin = new Thickness(0, 8, 0, 0), Visibility = Visibility.Collapsed };
        var prog = new StackPanel { Margin = new Thickness(24, 0, 24, 12) };
        prog.Children.Add(_status);
        prog.Children.Add(_bar);

        // ---- toolbar
        _tally = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        _ok = new CheckBox { Content = "Show passed and info items", VerticalAlignment = VerticalAlignment.Center };
        _ok.Checked += (_, _) => { _showOk = true; _grid!.Refilter(); S.Mark("check"); };
        _ok.Unchecked += (_, _) => { _showOk = false; _grid!.Refilter(); S.Mark("check"); };
        var toolbar = new DockPanel { Margin = new Thickness(16, 8, 12, 8) };
        DockPanel.SetDock(_ok, Dock.Right);
        toolbar.Children.Add(_ok);
        toolbar.Children.Add(_tally);

        // ---- findings grid
        _grid = new ScGrid("System check findings", "finding",
            "No findings yet. Pick what to check and press Run check.",
            "Ctrl/Shift+click selects several · Enter opens · Delete quarantines the file",
            new[]
            {
                new ScCol("risk", "Risk", 100) { Dir = -1, Sort = f => (double)(Fmt.Rank(J.Str(f, "level")) * 100000L - J.Long(f, "_seq")), Render = f => Ui.Risk(J.Str(f, "level")) },
                new ScCol("area", "Area", 190) { Sort = f => J.Str(f, "area"), Render = f => ScCell.Text(J.Str(f, "area"), brush: "Ink2") },
                new ScCol("title", "Finding", star: 1) { Sort = f => J.Str(f, "title"), Render = f => ScCell.Text(J.Str(f, "title"), tip: J.Str(f, "title")) },
            },
            "risk", -1);
        _grid.RowGone = f => J.Bool(f, "quarantined");
        _grid.Filter = f => _showOk || Fmt.Rank(J.Str(f, "level")) >= 2;
        _grid.Note = () =>
        {
            if (_showOk) return "";
            int n = S.Findings.Values.Count(f => Fmt.Rank(J.Str(f, "level")) < 2);
            return n > 0 ? Fmt.Num(n) + " passed or info items hidden" : "";
        };
        _grid.Selected_ += CheckDetail;
        _grid.Open += () => ScHelp.FocusDetail(_detail!, _detailScroll!);
        _grid.Delete += sel => _ = Actions.QuarantineFlow(sel.Where(f => Fmt.IsFilePath(J.Str(f, "path"))));

        var main = new DockPanel();
        DockPanel.SetDock(toolbar, Dock.Top);
        main.Children.Add(toolbar);
        main.Children.Add(_grid);

        _detail = new StackPanel { Margin = new Thickness(18, 16, 18, 18) };
        _detailScroll = ScHelp.DetailPane(_detail);
        var split = ScHelp.Split(main, _detailScroll);

        _top = new StackPanel();
        _top.Children.Add(head);
        _top.Children.Add(seg);
        _top.Children.Add(prog);
        _page = new Grid();
        _page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        _page.Children.Add(_top);
        Grid.SetRow(split, 1);
        _page.Children.Add(split);
        _outer = new ScrollViewer { Content = _page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        _outer.SizeChanged += (_, _) => Fit();
        _top.SizeChanged += (_, _) => Fit();
        Content = _outer;

        // ---- events
        Actions.CheckWhichChanged += () => { foreach (var r in _radios) r.IsChecked = (string)r.Tag == S.CheckWhich; };
        Actions.ItemsChanged += () => { _grid.RepaintAll(); _grid.Reselect(); };
        S.CheckBegan += _ => OnBegin();
        S.CheckEnded += OnEnd;
        S.EventArrived += ev =>
        {
            if (J.Str(ev, "type") != "check_progress") return;
            long step = J.Long(ev, "step"), steps = J.Long(ev, "steps");
            var name = J.Str(ev, "name");
            _status.Text = (steps > 1 ? "Step " + Fmt.Num(step) + " of " + Fmt.Num(steps) + ": " : "Checking ") + name + "…";
        };
        CheckDetail(new List<JsonObject>());
        Look();
    }

    void Fit()
    {
        var h = Math.Max(_outer.ViewportHeight > 0 ? _outer.ViewportHeight : _outer.ActualHeight, _top.ActualHeight + 300);
        if (double.IsNaN(_page.Height) || Math.Abs(_page.Height - h) > 0.5) _page.Height = h;
    }

    // ------------------------------------------------------------------ the segmented area picker

    static RadioButton SegButton(string label, bool isChecked)
    {
        var tpl = new ControlTemplate(typeof(RadioButton));
        var bd = new FrameworkElementFactory(typeof(Border));
        bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        cp.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        bd.AppendChild(cp);
        tpl.VisualTree = bd;
        var rb = new RadioButton
        {
            Template = tpl, GroupName = "check-which", IsChecked = isChecked, Padding = new Thickness(12, 5, 12, 5),
            BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, -1, 6), Cursor = Cursors.Hand, FontSize = 13,
            Content = new TextBlock { Text = label },
        };
        return rb;
    }

    void Look()
    {
        foreach (var rb in _radios)
        {
            bool on = rb.IsChecked == true;
            bool hot = rb.IsEnabled && (rb.IsMouseOver || rb.IsKeyboardFocused);
            rb.SetResourceReference(Control.BackgroundProperty, on || hot ? "Raised" : "Surface");
            rb.SetResourceReference(Control.BorderBrushProperty, on || rb.IsKeyboardFocused ? "Line3" : "Line");
            if (rb.Content is TextBlock t) t.SetResourceReference(TextBlock.ForegroundProperty, on ? "Ink" : "Ink2");
            if (on) Panel.SetZIndex(rb, 1); else Panel.SetZIndex(rb, 0);
            rb.Opacity = rb.IsEnabled ? 1 : 0.5;
            if (!_hooked.Contains(rb))
            {
                _hooked.Add(rb);
                rb.MouseEnter += (_, _) => Look();
                rb.MouseLeave += (_, _) => Look();
                rb.GotKeyboardFocus += (_, _) => Look();
                rb.LostKeyboardFocus += (_, _) => Look();
                rb.IsEnabledChanged += (_, _) => Look();
            }
        }
    }
    readonly HashSet<RadioButton> _hooked = new();

    // ------------------------------------------------------------------ start and end (beginCheck/endCheck)

    void OnBegin()
    {
        var label = Areas.FirstOrDefault(a => a.key == S.CheckWhich).label ?? "System";
        Ui.Say(_status, (S.CheckWhich == "all" ? "Full system check" : label + " check") + " started.");
        _grid.Clear();
        _grid.ClearSelection();
        CheckDetail(new List<JsonObject>());
    }

    void OnEnd(bool finished)
    {
        if (!finished)
        {
            Ui.Say(_status, "The check did not finish, so it says nothing about this PC. Start it again.");
            _ = S.RefreshState();
            return;
        }
        var c = new Dictionary<string, long>();
        foreach (var f in S.Findings.Values) { var l = J.Str(f, "level"); c[l] = (c.TryGetValue(l, out var n) ? n : 0) + 1; }
        var counts = new JsonObject();
        foreach (var (k, v) in c) counts[k] = v;
        var parts = Fmt.CountLine(counts, new[] { "critical", "high", "medium", "low" });
        // a check that could not run found nothing because it did not look: say so next to "No problems found"
        int blind = S.Findings.Values.Count(f => J.Str(f, "level") == "info" && Regex.IsMatch(J.Str(f, "title"), "could not check|check failed"));
        Ui.Say(_status, "Check finished. " + (parts.Count > 0 ? string.Join(", ", parts) + "." : "No problems found.")
            + (blind > 0 ? " " + blind + (blind == 1 ? " check" : " checks") + " could not run; see the list." : ""));
        _ = S.RefreshState();
    }

    // ------------------------------------------------------------------ rendering

    public override void Shown() => Fit();

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("check")) RenderCheck();
        if (dirty.Contains("check") || dirty.Contains("checkprog")) RenderProgress();
    }

    void RenderCheck()
    {
        if ((_ok.IsChecked == true) != _showOk) _ok.IsChecked = _showOk;
        var c = new Dictionary<string, long>();
        int total = 0, q = 0;
        foreach (var f in S.Findings.Values) { if (J.Bool(f, "quarantined")) { q++; total++; continue; } var l = J.Str(f, "level"); c[l] = (c.TryGetValue(l, out var n) ? n : 0) + 1; total++; }
        _tally.Children.Clear();
        long Get(string k) => c.TryGetValue(k, out var n) ? n : 0;
        if (total > 0)
        {
            foreach (var k in new[] { "critical", "high", "medium", "low" })
                if (Get(k) > 0) _tally.Children.Add(TallyItem(Ui.Risk(k, Fmt.Num(Get(k)) + " " + k)));
            if (q > 0) _tally.Children.Add(TallyItem(Ui.T(Fmt.Num(q) + " quarantined", size: 13, brush: "Ink2", wrap: false)));
            if (Get("ok") + Get("info") > 0) _tally.Children.Add(TallyItem(Ui.T(Fmt.Num(Get("ok") + Get("info")) + " passed or info", size: 13, brush: "Ink2", wrap: false)));
        }
        else _tally.Children.Add(TallyItem(Ui.T(S.Checking ? "Checking…" : "Findings", size: 13, brush: "Ink2", wrap: false)));
        _grid.Sync(S.Findings);
        _run.IsEnabled = !S.Checking;
        foreach (var r in _radios) r.IsEnabled = !S.Checking;
    }

    static FrameworkElement TallyItem(FrameworkElement e)
    {
        e.Margin = new Thickness(0, 2, 12, 2);
        e.VerticalAlignment = VerticalAlignment.Center;
        return e;
    }

    void RenderProgress()
    {
        if (!S.Checking) { _bar.Visibility = Visibility.Collapsed; return; }
        _bar.Visibility = Visibility.Visible;
        var p = S.CheckProg;
        long step = J.Long(p, "step"), steps = J.Long(p, "steps");
        double? pct = p != null && steps > 0 ? Math.Round(Math.Min(step, steps) * 100.0 / steps) : null;
        _bar.IsIndeterminate = pct == null;
        _bar.Value = pct ?? 0;
        _bar.ToolTip = p != null ? "Step " + step + " of " + steps + ": " + J.Str(p, "name") : null;
        _run.IsEnabled = !S.Checking;
        foreach (var r in _radios) r.IsEnabled = !S.Checking;
    }

    // ------------------------------------------------------------------ detail pane (checkDetail)

    void CheckDetail(List<JsonObject> sel)
    {
        var pane = _detail;
        pane.Children.Clear();
        if (sel.Count == 0)
        {
            pane.Children.Add(ScHelp.Empty("Select a finding to see what it means and what to do."));
            return;
        }
        if (sel.Count > 1)
        {
            var files = sel.Where(f => !J.Bool(f, "quarantined") && Fmt.IsFilePath(J.Str(f, "path"))).ToList();
            pane.Children.Add(ScHelp.Title(Fmt.Plural(sel.Count, "finding") + " selected"));
            var qb = Ui.Btn("Quarantine " + Fmt.Plural(files.Count, "file"), () => _ = Actions.QuarantineFlow(files));
            qb.IsEnabled = files.Count > 0;
            var bp = ScHelp.Btns(qb); bp.Margin = new Thickness(0, 8, 0, 4);
            pane.Children.Add(bp);
            pane.Children.Add(ScHelp.MultiList(sel.Take(40).Select(f => (J.Str(f, "level"), J.Str(f, "title"), J.Str(f, "title")))));
            return;
        }
        var it = sel[0];
        pane.Children.Add(ScHelp.Title(J.Str(it, "title")));
        var vrow = new WrapPanel { Margin = new Thickness(0, 4, 0, 8) };
        var risk = Ui.Risk(J.Str(it, "level")); risk.Margin = new Thickness(0, 0, 12, 4); vrow.Children.Add(risk);
        var area = new TextBlock { Text = J.Str(it, "area"), FontFamily = Ui.Mono, FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 0, 4) };
        area.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        vrow.Children.Add(area);
        pane.Children.Add(vrow);
        var detail = J.Str(it, "detail");
        if (detail != "")
        {
            var sec = ScHelp.Section("Detail");
            sec.Children.Add(ScHelp.DText(detail));
            pane.Children.Add(sec);
        }
        var fix = J.Str(it, "fix");
        if (fix != "")
        {
            var sec = ScHelp.Section("What to do");
            sec.Children.Add(ScHelp.Fix(fix));
            pane.Children.Add(sec);
        }
        var path = J.Str(it, "path");
        if (path != "")
        {
            bool file = Fmt.IsFilePath(path), quar = J.Bool(it, "quarantined");
            var sec = ScHelp.Section("Location");
            sec.Children.Add(ScHelp.PathText(path));
            var btns = new List<UIElement>();
            if (file && !quar) btns.Add(Ui.Btn("Show in folder", () => Actions.ShowInFolder(path)));
            btns.Add(Actions.CopyButton("Copy", path));
            if (file && Fmt.Rank(J.Str(it, "level")) >= 3)
            {
                var qb = Ui.Btn(quar ? "Quarantined" : "Quarantine the file", () => _ = Actions.QuarantineFlow(new[] { it }));
                qb.IsEnabled = !quar;
                btns.Add(qb);
            }
            sec.Children.Add(ScHelp.Btns(btns.ToArray()));
            pane.Children.Add(sec);
        }
        pane.Children.Add(Actions.ReportBlock(it["id"], false));
    }
}
