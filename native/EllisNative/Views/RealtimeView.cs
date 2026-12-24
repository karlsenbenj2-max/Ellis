// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Collections;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;

namespace Ellis.Views;

/// <summary>
/// Real-time protection (index.html #view-realtime; app.js setupRealtime, renderRealtime, renderLayers, loadHistory,
/// exportHistory, renderRtLog, rtDetail). The switch, the protection layers, the "Watch for" options (staged until
/// Apply changes), the event log with its detail pane, and the shared apply bar at the bottom.
/// </summary>
public sealed class RealtimeView : ViewBase
{
    public override string Key => "realtime";

    readonly ToggleButton _switch;
    readonly TextBlock _switchLabel;
    readonly TextBlock _sub;
    readonly StackPanel _layers;
    readonly Dictionary<string, CheckBox> _opts = new();
    readonly WrapPanel _tally;
    readonly ListGridA _grid;
    readonly StackPanel _detail;
    readonly ScrollViewer _detailScroll;
    bool _syncing;
    readonly RadioButton _tabProtect, _tabLog;
    readonly TextBlock _tabLogText;
    readonly FrameworkElement _protectPane, _logPane;

    /// <summary>Set before going to this page to land on the Event log tab (the Home page's "Open log").</summary>
    public static bool WantLog;

    public RealtimeView()
    {
        // ---- heading with the switch
        _switchLabel = Ui.T("Off", "Body", wrap: false);
        _switchLabel.VerticalAlignment = VerticalAlignment.Center;
        _switchLabel.Margin = new Thickness(0, 0, 10, 0);
        _switch = new ToggleButton { Style = Ui.S("Switch"), VerticalAlignment = VerticalAlignment.Center, ToolTip = "Real-time protection" };
        AutomationProps(_switch, "Real-time protection");
        _switch.Click += (_, _) =>
        {
            bool on = J.Bool(S.State, "realtime_on");
            _switch.IsChecked = on;                       // the page only shows the engine's state
            _ = Actions.SetRealtime(!on);
        };
        Actions.RealtimeBusy += busy => _switch.IsEnabled = !busy;
        var swRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        swRow.Children.Add(_switchLabel);
        swRow.Children.Add(_switch);
        var header = Header("Real-time protection", null, swRow);

        // ---- top part: sub line, layers, options
        var top = new StackPanel { Margin = new Thickness(24, 0, 24, 8) };
        _sub = Ui.T("", "Body");
        _sub.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        _sub.Margin = new Thickness(0, 0, 0, 6);
        top.Children.Add(_sub);
        top.Children.Add(Ui.HSec("Protection layers"));
        _layers = new StackPanel();
        top.Children.Add(_layers);
        top.Children.Add(Ui.HSec("Watch for"));
        var opts = new Grid { MaxWidth = 1040, HorizontalAlignment = HorizontalAlignment.Left };
        opts.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        opts.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
        opts.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        int i = 0;
        foreach (var (k, label) in Pending.RtOpts)
        {
            if (i % 2 == 0) opts.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var cb = new CheckBox { Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, FontSize = 13 }, Margin = new Thickness(0, 4, 0, 4) };
            string key = k;
            cb.Checked += (_, _) => { if (!_syncing) Pending.Stage(key, true); };
            cb.Unchecked += (_, _) => { if (!_syncing) Pending.Stage(key, false); };
            Grid.SetRow(cb, i / 2);
            Grid.SetColumn(cb, i % 2 == 0 ? 0 : 2);
            opts.Children.Add(cb);
            _opts[k] = cb;
            i++;
        }
        top.Children.Add(opts);
        var topScroll = new ScrollViewer { Content = top, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };

        // ---- the event log
        _grid = new ListGridA("event", "No events yet. They appear here as they happen.",
            "Ctrl/Shift+click selects several · Enter opens · Delete quarantines the file",
            e => J.Str(e, "_seq"),
            new[]
            {
                new ListGridA.Col("Time", 108, -1, e => J.Num(e, "_seq") ?? 0, e => { var t = Ui.T(Fmt.TimeOf(e["time"]), wrap: false, brush: "Ink2"); t.FontFamily = Ui.Mono; t.FontSize = 12; return t; }),
                new ListGridA.Col("Risk", 100, -1, e => Fmt.Rank(J.Str(e, "level")) * 1e7 + (J.Num(e, "_seq") ?? 0), e => Ui.Risk(J.Str(e, "level"))),
                new ListGridA.Col("Event", null, 1, e => J.Str(e, "title"), e =>
                {
                    var t = new TextBlock { TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
                    t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
                    t.Inlines.Add(new Run(J.Str(e, "title")));
                    if (!string.IsNullOrEmpty(J.Str(e, "detail")))
                    {
                        var tag = new Run("  " + J.Str(e, "detail")) { FontSize = 12 };
                        tag.SetResourceReference(TextElement.ForegroundProperty, "Ink2");
                        t.Inlines.Add(tag);
                    }
                    t.ToolTip = J.Str(e, "title") + (string.IsNullOrEmpty(J.Str(e, "detail")) ? "" : "\n" + J.Str(e, "detail"));
                    return t;
                }),
            }, sortCol: 0, sortDir: -1)
        {
            Gone = e => J.Bool(e, "quarantined"),
        };
        _grid.SelectionChanged += RtDetail;
        _grid.OnOpen = () => _detailScroll?.Focus();
        _grid.OnDelete = DeleteEvents;

        _tally = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        var exportCsv = Ui.Btn("Export CSV…", () => ExportHistory("csv"), "BtnSmall", "Save the last 30 days as a spreadsheet file");
        var exportHtml = Ui.Btn("Export HTML…", () => ExportHistory("html"), "BtnSmall", "Save the last 30 days as a web page");
        var clear = Ui.Btn("Clear list", () =>
        {
            S.Events.Clear();
            _grid.SetRows(Array.Empty<JsonObject>());
            RtDetail(new List<JsonObject>());
            S.Mark("rtlog", "overview");
        }, "BtnSmall", "Clears this list. The saved 30-day history is kept.");
        var tbBtns = Ui.Row(exportCsv, exportHtml, clear);
        tbBtns.HorizontalAlignment = HorizontalAlignment.Right;
        var toolbar = new DockPanel { Margin = new Thickness(24, 6, 12, 6) };
        DockPanel.SetDock(tbBtns, Dock.Right);
        toolbar.Children.Add(tbBtns);
        toolbar.Children.Add(_tally);

        var main = new DockPanel();
        DockPanel.SetDock(toolbar, Dock.Top);
        main.Children.Add(toolbar);
        main.Children.Add(_grid);

        (_detailScroll, _detail) = DetailA.Pane("Details");
        var split = DetailA.Split(main, _detailScroll);

        // ---- the page: heading, two tabs (Protection, Event log), the chosen tab's part, the apply bar.
        // The settings and the log used to share the page, one above the other, and neither had room.
        _protectPane = topScroll;
        _logPane = split;
        _tabProtect = Tab("Protection", true);
        _tabLog = Tab("Event log", false);
        _tabLogText = (TextBlock)_tabLog.Content;
        var tabs = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(24, 0, 24, 8) };
        tabs.Children.Add(_tabProtect);
        tabs.Children.Add(_tabLog);
        var tabLine = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Child = tabs };
        tabLine.SetResourceReference(Border.BorderBrushProperty, "Line");
        _tabProtect.Checked += (_, _) => ShowTab();
        _tabLog.Checked += (_, _) => ShowTab();

        var page = new Grid();
        page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        page.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        page.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(header, 0); page.Children.Add(header);
        Grid.SetRow(tabLine, 1); page.Children.Add(tabLine);
        top.Margin = new Thickness(24, 10, 24, 8);
        Grid.SetRow(topScroll, 2); page.Children.Add(topScroll);
        Grid.SetRow(split, 2); page.Children.Add(split);
        var bar = Pending.ApplyBar();
        Grid.SetRow(bar, 3); page.Children.Add(bar);
        Content = page;
        ShowTab();

        Pending.Reset += SyncOpts;
        Pending.Changed += SyncOpts;
        Actions.ItemsChanged += () => { _grid.Repaint(); RtDetail(_grid.Selected()); };
        RtDetail(new List<JsonObject>());
        RenderTally();
        _ = LoadHistory();
    }

    // ------------------------------------------------------------------ the two tabs

    RadioButton Tab(string label, bool on)
    {
        var tpl = new ControlTemplate(typeof(RadioButton));
        var bd = new FrameworkElementFactory(typeof(Border));
        bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        var cp = new FrameworkElementFactory(typeof(ContentPresenter));
        cp.SetValue(VerticalAlignmentProperty, VerticalAlignment.Center);
        bd.AppendChild(cp);
        tpl.VisualTree = bd;
        var rb = new RadioButton
        {
            Template = tpl, GroupName = "realtime-tab", IsChecked = on, Padding = new Thickness(14, 6, 14, 6),
            BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, -1, 0), Cursor = Cursors.Hand, FontSize = 13,
            Content = new TextBlock { Text = label },
        };
        AutomationProps(rb, label);
        rb.MouseEnter += (_, _) => TabLook();
        rb.MouseLeave += (_, _) => TabLook();
        rb.GotKeyboardFocus += (_, _) => TabLook();
        rb.LostKeyboardFocus += (_, _) => TabLook();
        return rb;
    }

    void TabLook()
    {
        foreach (var rb in new[] { _tabProtect, _tabLog })
        {
            if (rb == null) continue;
            bool on = rb.IsChecked == true, hot = rb.IsMouseOver || rb.IsKeyboardFocused;
            rb.SetResourceReference(BackgroundProperty, on || hot ? "Raised" : "Surface");
            rb.SetResourceReference(BorderBrushProperty, on || rb.IsKeyboardFocused ? "Line3" : "Line");
            if (rb.Content is TextBlock t)
            {
                t.SetResourceReference(TextBlock.ForegroundProperty, on ? "Ink" : "Ink2");
                t.FontWeight = on ? FontWeights.SemiBold : FontWeights.Normal;
            }
            Panel.SetZIndex(rb, on ? 1 : 0);
        }
    }

    void ShowTab()
    {
        if (_tabLog == null || _logPane == null) return;
        bool log = _tabLog.IsChecked == true;
        _protectPane.Visibility = log ? Visibility.Collapsed : Visibility.Visible;
        _logPane.Visibility = log ? Visibility.Visible : Visibility.Collapsed;
        TabLook();
        S.LogOpen = log;
        if (log) RenderRtLog();
        if (log && Visible) S.AlertsSeen();
    }

    static void AutomationProps(UIElement e, string name) => System.Windows.Automation.AutomationProperties.SetName(e, name);

    static JsonObject WithName(JsonObject e)
    {
        var c = (JsonObject)e.DeepClone();
        c["name"] = Fmt.BaseOf(J.Str(e, "path"));
        return c;
    }

    /// <summary>Delete in the event log. The engine has no item for an event from before this start, so it can't quarantine that one.</summary>
    void DeleteEvents(List<JsonObject> sel)
    {
        var (now, old) = CanQuarantine(sel);
        if (old > 0) S.Notice("info", Fmt.Plural(old, "entry was", "entries were") + " left out, from before Ellis was last started. Scan " + (old == 1 ? "that file" : "those files") + " again first: select one entry and choose Scan this file.");
        _ = Actions.QuarantineFlow(now.Select(WithName));
    }

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("realtime")) RenderRealtime();
        if (dirty.Contains("rtlog") && Visible) RenderRtLog();
    }

    public override void Shown()
    {
        if (WantLog) { WantLog = false; _tabLog.IsChecked = true; }
        RenderRealtime();
        RenderRtLog();
    }

    // ================================================================= renderRealtime

    void RenderRealtime()
    {
        var st = S.State;
        if (st == null) return;
        bool on = J.Bool(st, "realtime_on");
        _switch.IsChecked = on;
        bool lost = S.Lost && !S.EngineGone;
        _switchLabel.Text = lost ? "Unknown" : on ? "On" : "Off";
        _sub.Text = S.EngineGone ? Store.GoneText
            : lost ? S.Protection().problems[0]
            : on
            ? "Watching with the options ticked below. Changes take effect when you press Apply changes."
            : "Off. Nothing is being watched. The options below apply when you switch it on.";
        SyncOpts();
        RenderLayers();
    }

    void SyncOpts()
    {
        _syncing = true;
        try { foreach (var (k, cb) in _opts) cb.IsChecked = Pending.CurBool(k); }
        finally { _syncing = false; }
    }

    static readonly Dictionary<string, string> LayerCan = new()
    {
        ["detects"] = "Detects after the fact", ["pauses"] = "Pauses just after the start", ["blocks"] = "Blocks before it runs",
        ["restores"] = "Restores files", ["planned"] = "Not built yet",
    };
    static readonly Dictionary<string, (string cls, string word)> LayerState = new()
    {
        ["on"] = ("ok", "On"), ["watching"] = ("", "Watching only"), ["off"] = ("", "Off"), ["offline"] = ("warn", "Offline"), ["planned"] = ("", "Planned"), ["unknown"] = ("warn", "Unknown"),
    };

    void RenderLayers()
    {
        _layers.Children.Clear();
        var layers = J.Arr(S.State, "layers").OfType<JsonObject>().ToList();
        if (layers.Count == 0) return;
        var top = new Border { BorderThickness = new Thickness(0, 1, 0, 0) };
        top.SetResourceReference(Border.BorderBrushProperty, "Line");
        _layers.Children.Add(top);
        foreach (var l in layers)
        {
            var state = J.Str(l, "state");
            if (S.Lost && !S.EngineGone && state != "planned") state = "unknown";
            var (cls, word) = LayerState.TryGetValue(state, out var ls) ? ls : ("", state);
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.4, GridUnitType.Star), MinWidth = 170 });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var name = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center };
            name.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            name.Inlines.Add(new Run(J.Str(l, "name")) { FontWeight = FontWeights.SemiBold });
            var role = new Run(" " + J.Str(l, "role"));
            role.SetResourceReference(TextElement.ForegroundProperty, "Ink2");
            name.Inlines.Add(role);
            g.Children.Add(name);
            var chip = Ui.T(word, wrap: false, size: 12, brush: cls == "ok" ? "Ok" : cls == "warn" ? "Medium" : "Ink", weight: FontWeights.SemiBold);
            chip.Margin = new Thickness(14, 0, 14, 0);
            chip.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(chip, 1); g.Children.Add(chip);
            var can = Ui.T(LayerCan.TryGetValue(J.Str(l, "can"), out var c) ? c : J.Str(l, "can"), size: 12.5, brush: "Ink2");
            can.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(can, 2); g.Children.Add(can);
            var what = Ui.T(J.Str(l, "what"), "Hint");
            Grid.SetRow(what, 1); Grid.SetColumnSpan(what, 3); g.Children.Add(what);
            var row = new Border { Child = g, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(2, 10, 2, 10) };
            row.SetResourceReference(Border.BorderBrushProperty, "Line2");
            if (state == "planned") row.Opacity = 0.7;
            _layers.Children.Add(row);
        }
    }

    // ================================================================= history and exports

    async Task LoadHistory()
    {
        var hs = await S.Call("history_recent");
        if (hs is not JsonArray arr || arr.Count == 0) return;
        var list = arr.OfType<JsonObject>().Select(x => (JsonObject)x.DeepClone()).ToList();
        for (int i = 0; i < list.Count; i++)
        {
            list[i]["level"] = J.Str(list[i], "level", "info").ToLowerInvariant();
            list[i]["_seq"] = i - list.Count;
        }
        S.Events.InsertRange(0, list);
        S.Mark("rtlog", "overview");
    }

    async void ExportHistory(string fmt)
    {
        var r = await S.Call("history_export", fmt);
        if (J.IsOk(r)) S.Notice("info", "Saved " + Fmt.Plural(J.Long(r, "rows"), "entry", "entries") + " to " + J.Str(r, "path"));
        else if (J.Str(r, "error") != "cancelled") S.Notice("medium", J.ErrText(r));
    }

    // ================================================================= the log

    void RenderRtLog()
    {
        _grid.SetRows(S.Events);
        RenderTally();
    }

    void RenderTally()
    {
        _tally.Children.Clear();
        if (_tabLogText != null) _tabLogText.Text = S.Events.Count == 0 ? "Event log" : "Event log (" + Fmt.Num(S.Events.Count) + ")";
        var t = Ui.T("Event log", "Body", wrap: false);
        t.FontWeight = FontWeights.SemiBold;
        t.Margin = new Thickness(0, 0, 16, 0);
        t.VerticalAlignment = VerticalAlignment.Center;
        _tally.Children.Add(t);
        if (S.Events.Count == 0) return;
        var c = new Dictionary<string, int>();
        foreach (var e in S.Events) { var l = J.Str(e, "level"); c[l] = c.TryGetValue(l, out var n) ? n + 1 : 1; }
        foreach (var k in new[] { "critical", "high", "medium" })
        {
            if (!c.TryGetValue(k, out var n) || n == 0) continue;
            var r = Ui.Risk(k, Fmt.Num(n) + " " + k);
            r.Margin = new Thickness(0, 0, 16, 0);
            _tally.Children.Add(r);
        }
    }

    /// <summary>The event is about a file: the engine scanned one for it, or the path looks like one.</summary>
    static bool HasFile(JsonObject e) => J.Str(e, "path") != "" && (J.Bool(e, "result_id") || Fmt.IsFilePath(J.Str(e, "path")));

    /// <summary>The selected events the engine can quarantine the file of, and how many are only a line in the history:
    /// for an entry from before this start the engine has no item, so asking it always failed ("unknown item").</summary>
    static (List<JsonObject> now, int old) CanQuarantine(IEnumerable<JsonObject> sel)
    {
        var files = sel.Where(e => HasFile(e) && !J.Bool(e, "quarantined")).ToList();
        return (files.Where(e => !J.Bool(e, "past")).ToList(), files.Count(e => J.Bool(e, "past")));
    }

    void RtDetail(List<JsonObject> sel)
    {
        var pane = _detail;
        pane.Children.Clear();
        if (sel.Count == 0) { pane.Children.Add(DetailA.Empty("Select an event to see the details.")); return; }
        if (sel.Count > 1)
        {
            pane.Children.Add(DetailA.Title(Fmt.Plural(sel.Count, "event") + " selected"));
            pane.Children.Add(DetailA.MultiList(sel.Take(40).Select(e => (J.Str(e, "level"), J.Str(e, "title"), J.Str(e, "title")))));
            return;
        }
        var ev = sel[0];
        pane.Children.Add(DetailA.Title(J.Str(ev, "title")));
        var when = Fmt.When(ev["time"]);
        pane.Children.Add(DetailA.Verdict(Ui.Risk(J.Str(ev, "level")), string.IsNullOrEmpty(when) ? J.Str(ev, "time") : when));
        if (!string.IsNullOrEmpty(J.Str(ev, "detail")))
            pane.Children.Add(DetailA.Sec("Detail", Ui.T(J.Str(ev, "detail"), "Body")));
        var path = J.Str(ev, "path");
        if (!string.IsNullOrEmpty(path))
        {
            bool file = HasFile(ev);
            var btns = new List<UIElement>();
            if (file) btns.Add(Ui.Btn("Show in folder", () => Actions.ShowInFolder(path), "BtnSmall"));
            btns.Add(Actions.CopyButton("Copy path", path, "BtnSmall"));
            bool risky = Fmt.Rank(J.Str(ev, "level")) >= 3 && !J.Bool(ev, "quarantined");
            // an entry from before this start is only a line in the history: the engine has no item to quarantine for it
            if (file && risky && J.Bool(ev, "past")) btns.Add(Ui.Btn("Scan this file", () => _ = Actions.ScanPaths(new[] { path }), "BtnSmall"));
            else if (file && risky) btns.Add(Ui.Btn("Quarantine the file", () => _ = Actions.QuarantineFlow(new[] { WithName(ev) }), "BtnSmall"));
            if (file && ev["result_id"] is JsonValue && J.Bool(ev, "result_id") && risky && !J.Bool(ev, "allowed"))
                btns.Add(Ui.Btn("Allow", () => { ev["name"] = Fmt.BaseOf(path); _ = Actions.AllowFlow(ev); }, "BtnSmall"));
            pane.Children.Add(DetailA.Sec("Location", DetailA.Path(path), DetailA.Btns(btns.ToArray())));
        }
        bool hasResult = ev["result_id"] is JsonValue rv && J.Bool(ev, "result_id");
        pane.Children.Add(Actions.ReportBlock(hasResult ? ev["result_id"] : ev["id"], hasResult));
    }
}

// =====================================================================================================================
// Helpers shared by this builder's pages (Real-time protection, Quarantine): the page's Grid as a WPF DataGrid with
// sortable columns, multi-select, keyboard, footer and empty message; and the detail pane's building blocks.
// =====================================================================================================================

/// <summary>One row: the engine's object and its key.</summary>
internal sealed class RowA
{
    public RowA(JsonObject o, string k) { O = o; K = k; }
    public JsonObject O { get; }
    public string K { get; }
    /// <summary>What a screen reader calls the row.</summary>
    public override string ToString() => ScHelp.RowName(O);
}

/// <summary>The grid's rows; many can be swapped in with one Reset.</summary>
internal sealed class RowListA : ObservableCollection<RowA>
{
    public void ResetTo(IEnumerable<RowA> rows)
    {
        var next = rows.ToList();
        Items.Clear();
        foreach (var r in next) Items.Add(r);
        OnPropertyChanged(new PropertyChangedEventArgs("Count"));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new System.Collections.Specialized.NotifyCollectionChangedEventArgs(System.Collections.Specialized.NotifyCollectionChangedAction.Reset));
    }
}

/// <summary>A column whose cells are built in code from the row's JsonObject.</summary>
internal sealed class FnColumnA : DataGridColumn
{
    public Func<JsonObject, FrameworkElement> Make = _ => new TextBlock();
    public Func<JsonObject, IComparable> SortKey = _ => "";
    public int DefDir = 1;
    public Func<JsonObject, bool>? Gone;

    protected override FrameworkElement GenerateElement(DataGridCell cell, object dataItem)
    {
        if (dataItem is not RowA r) return new TextBlock();
        FrameworkElement e;
        try { e = Make(r.O); } catch { e = new TextBlock(); }
        if (Gone != null && Gone(r.O)) Fade(e);
        return e;
    }
    protected override FrameworkElement GenerateEditingElement(DataGridCell cell, object dataItem) => GenerateElement(cell, dataItem);

    /// <summary>.grid tr.gone: italic, secondary ink.</summary>
    static void Fade(DependencyObject d)
    {
        if (d is TextBlock t) { t.FontStyle = FontStyles.Italic; t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2"); t.FontWeight = FontWeights.Normal; }
        if (d is Panel p) foreach (UIElement c in p.Children) Fade(c);
        if (d is Border b && b.Child != null) Fade(b.Child);
    }
}

/// <summary>Port of the page's Grid class (app.js 365–660) for this builder's pages.</summary>
internal sealed class ListGridA : Grid
{
    public sealed record Col(string Label, double? Width, int Dir, Func<JsonObject, IComparable> Sort, Func<JsonObject, FrameworkElement> Render, double Star = 1);

    readonly DataGrid _dg;
    readonly RowListA _rows = new();
    readonly ListCollectionView _view;
    readonly Dictionary<string, RowA> _byKey = new();
    readonly Func<JsonObject, string> _key;
    readonly string _noun;
    readonly TextBlock _empty, _footN, _footSel;
    bool _quiet;
    FnColumnA _sortCol;
    int _sortDir;

    public event Action<List<JsonObject>>? SelectionChanged;
    public Action? OnOpen;
    public Action<List<JsonObject>>? OnDelete;
    public Func<JsonObject, bool>? Gone { get => _gone; set { _gone = value; foreach (var c in _dg.Columns.OfType<FnColumnA>()) c.Gone = value; } }
    Func<JsonObject, bool>? _gone;

    public ListGridA(string noun, string empty, string keys, Func<JsonObject, string> key, Col[] cols, int sortCol, int sortDir)
    {
        _noun = noun;
        _key = key;
        RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _view = (ListCollectionView)CollectionViewSource.GetDefaultView(_rows);
        _dg = new DataGrid { ItemsSource = _view, CanUserSortColumns = true, CanUserResizeColumns = true };
        VirtualizingPanel.SetVirtualizationMode(_dg, VirtualizationMode.Standard);   // cells are built per row in code
        VirtualizingPanel.SetIsVirtualizing(_dg, true);
        System.Windows.Automation.AutomationProperties.SetName(_dg, noun);
        foreach (var c in cols)
        {
            var col = new FnColumnA
            {
                Header = c.Label.ToUpperInvariant(), Make = c.Render, SortKey = c.Sort, DefDir = c.Dir, SortMemberPath = "K", CanUserSort = true,
                Width = c.Width is double w ? new DataGridLength(w) : new DataGridLength(c.Star, DataGridLengthUnitType.Star),
            };
            _dg.Columns.Add(col);
        }
        _sortCol = (FnColumnA)_dg.Columns[Math.Clamp(sortCol, 0, _dg.Columns.Count - 1)];
        _sortDir = sortDir;
        ApplySort();
        _dg.Sorting += (_, e) =>
        {
            e.Handled = true;
            if (e.Column is not FnColumnA c) return;
            if (c == _sortCol) _sortDir = -_sortDir; else { _sortCol = c; _sortDir = c.DefDir; }
            ApplySort();
        };
        _dg.SelectionChanged += (_, _) => { if (!_quiet) Changed(); };
        _dg.PreviewKeyDown += OnKey;
        _dg.MouseDoubleClick += (_, e) =>
        {
            if (e.OriginalSource is DependencyObject d && FindRow(d) != null) OnOpen?.Invoke();
        };
        Children.Add(_dg);

        _empty = Ui.T(empty, "Body", brush: "Ink2");
        _empty.Margin = new Thickness(24, 48, 24, 0);
        _empty.HorizontalAlignment = HorizontalAlignment.Center;
        _empty.TextAlignment = TextAlignment.Center;
        _empty.IsHitTestVisible = false;
        Children.Add(_empty);
        // The "nothing here" line follows the rows themselves, whatever added or removed them. Before, it was only
        // updated at the end of SetRows, and stayed on top of the first row when that was not reached.
        _rows.CollectionChanged += (_, _) => _empty.Visibility = _rows.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
        _dg.LoadingRow += (_, _) => _empty.Visibility = Visibility.Collapsed;

        var foot = new DockPanel { Margin = new Thickness(0) };
        var fb = new Border { Child = foot, BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(12, 5, 12, 5) };
        fb.SetResourceReference(Border.BorderBrushProperty, "Line");
        fb.SetResourceReference(Border.BackgroundProperty, "Surface");
        // the counts keep their room; the key hint fills what is left and trims with "…" (full text as a tooltip)
        _footN = Ui.T("", wrap: false, size: 12, brush: "Ink2");
        _footSel = Ui.T("", wrap: false, size: 12, brush: "Ink2");
        _footSel.Margin = new Thickness(16, 0, 0, 0);
        var left = new StackPanel { Orientation = Orientation.Horizontal };
        left.Children.Add(_footN); left.Children.Add(_footSel);
        DockPanel.SetDock(left, Dock.Left);
        foot.Children.Add(left);
        var k = Ui.T(keys, wrap: false, size: 11.5, brush: "Ink3");
        k.Margin = new Thickness(16, 0, 0, 0);
        k.TextAlignment = TextAlignment.Right;
        k.ToolTip = keys;
        foot.Children.Add(k);
        SetRow(fb, 1);
        Children.Add(fb);
        UpdateFoot();
    }

    static DataGridRow? FindRow(DependencyObject d)
    {
        while (d != null && d is not DataGridRow) d = d is Visual || d is System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        return d as DataGridRow;
    }

    void ApplySort()
    {
        foreach (var c in _dg.Columns) c.SortDirection = null;
        _sortCol.SortDirection = _sortDir < 0 ? ListSortDirection.Descending : ListSortDirection.Ascending;
        var keep = SelectedKeys();
        _quiet = true;
        try { _view.CustomSort = new Cmp(_sortCol.SortKey, _sortDir); Reselect(keep); }
        finally { _quiet = false; }
    }

    sealed class Cmp : IComparer
    {
        readonly Func<JsonObject, IComparable> _f; readonly int _dir;
        public Cmp(Func<JsonObject, IComparable> f, int dir) { _f = f; _dir = dir; }
        public int Compare(object? x, object? y)
        {
            if (x is not RowA a || y is not RowA b) return 0;
            var va = _f(a.O); var vb = _f(b.O);
            int c = va is string sa && vb is string sb ? string.Compare(sa, sb, StringComparison.CurrentCultureIgnoreCase)
                : va == null ? (vb == null ? 0 : -1) : vb == null ? 1 : va.CompareTo(vb);
            if (c == 0) c = string.CompareOrdinal(a.K, b.K);
            return c * _dir;
        }
    }

    void OnKey(object sender, KeyEventArgs e)
    {
        switch (e.Key)
        {
            case Key.Enter:
                if (_dg.CurrentItem is RowA r)
                {
                    e.Handled = true;
                    if (!_dg.SelectedItems.Contains(r)) _dg.SelectedItem = r;
                    OnOpen?.Invoke();
                }
                else if (_dg.SelectedItems.Count > 0) { e.Handled = true; OnOpen?.Invoke(); }
                break;
            case Key.Delete:
                if (OnDelete != null && _dg.SelectedItems.Count > 0) { e.Handled = true; OnDelete(Selected()); }
                break;
            case Key.Escape:
                if (_dg.SelectedItems.Count > 0) { e.Handled = true; _dg.UnselectAll(); }
                break;
        }
    }

    HashSet<string> SelectedKeys() => _dg.SelectedItems.OfType<RowA>().Select(r => r.K).ToHashSet();

    void Reselect(HashSet<string> keys)
    {
        _dg.SelectedItems.Clear();
        if (keys.Count == 0) return;
        foreach (var k in keys) if (_byKey.TryGetValue(k, out var r)) _dg.SelectedItems.Add(r);
    }

    /// <summary>setRows(): adds new rows, drops missing ones, replaces changed objects; keeps the selection.</summary>
    public void SetRows(IEnumerable<JsonObject> rows)
    {
        var keep = SelectedKeys();
        var before = keep.ToHashSet();
        var incoming = new Dictionary<string, JsonObject>();
        foreach (var o in rows) incoming[_key(o)] = o;
        var remove = _rows.Where(r => !incoming.TryGetValue(r.K, out var o) || !ReferenceEquals(o, r.O)).ToList();
        var add = incoming.Where(kv => !_byKey.TryGetValue(kv.Key, out var r) || !ReferenceEquals(r.O, kv.Value)).ToList();
        if (remove.Count == 0 && add.Count == 0) { UpdateFoot(); return; }
        _quiet = true;
        try
        {
            // Many rows at once (the saved history at start-up, a cleared list) go in as one change. Until 1.7.5 this
            // was done inside the view's DeferRefresh, but a list view refuses any change to its rows while a
            // refresh is deferred: every such update threw, so the log kept its first few rows and showed nothing new.
            if (remove.Count + add.Count > 60)
            {
                var gone = remove.ToHashSet();
                var next = _rows.Where(r => !gone.Contains(r)).ToList();
                foreach (var r in remove) _byKey.Remove(r.K);
                foreach (var (k, o) in add) { var r = new RowA(o, k); _byKey[k] = r; next.Add(r); }
                _rows.ResetTo(next);
            }
            else
            {
                foreach (var r in remove) { _rows.Remove(r); _byKey.Remove(r.K); }
                foreach (var (k, o) in add) { var r = new RowA(o, k); _byKey[k] = r; _rows.Add(r); }
            }
            Reselect(keep);
        }
        finally { _quiet = false; }
        UpdateFoot();
        var after = SelectedKeys();
        if (!after.SetEquals(before) || remove.Any(r => before.Contains(r.K))) Changed();
    }

    /// <summary>Rebuilds every visible cell (after rows changed in place, e.g. quarantined).</summary>
    public void Repaint()
    {
        var keep = SelectedKeys();
        _quiet = true;
        try { _view.Refresh(); Reselect(keep); }
        finally { _quiet = false; }
    }

    /// <summary>selected(): in the order shown.</summary>
    public List<JsonObject> Selected()
    {
        var keys = SelectedKeys();
        if (keys.Count == 0) return new List<JsonObject>();
        return _view.OfType<RowA>().Where(r => keys.Contains(r.K)).Select(r => r.O).ToList();
    }

    public void Clear()
    {
        if (_dg.SelectedItems.Count == 0) return;
        _dg.UnselectAll();
    }

    void Changed()
    {
        UpdateFoot();
        SelectionChanged?.Invoke(Selected());
    }

    void UpdateFoot()
    {
        int n = Math.Max(_rows.Count, _dg.Items.Count);
        _empty.Visibility = n > 0 ? Visibility.Collapsed : Visibility.Visible;
        _footN.Text = Fmt.Plural(n, _noun);
        int s = _dg.SelectedItems.Count;
        _footSel.Text = s > 0 ? Fmt.Num(s) + " selected" : "";
    }
}

/// <summary>The detail pane's parts (.detail, .d-title, .d-verdict, .d-sec, .d-path, .d-btns, .multi-list).</summary>
internal static class DetailA
{
    public static (ScrollViewer scroll, StackPanel panel) Pane(string name)
    {
        var sp = new StackPanel { Margin = new Thickness(18, 16, 18, 18) };
        var sv = new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = true, FocusVisualStyle = null };
        sv.SetResourceReference(Control.BackgroundProperty, "Surface");
        System.Windows.Automation.AutomationProperties.SetName(sv, name);
        return (sv, sp);
    }

    /// <summary>.split: the main pane, a splitter and the 340 px detail pane.</summary>
    public static Grid Split(UIElement main, UIElement detail)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 320 });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(340), MinWidth = 240 });
        Grid.SetColumn(main, 0); g.Children.Add(main);
        var s = new GridSplitter { Width = 5, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch, ResizeBehavior = GridResizeBehavior.PreviousAndNext, Focusable = false };
        s.SetResourceReference(Control.BackgroundProperty, "Line");
        Grid.SetColumn(s, 1); g.Children.Add(s);
        Grid.SetColumn(detail, 2); g.Children.Add(detail);
        return g;
    }

    public static TextBlock Empty(string text)
    {
        var t = Ui.T(text, "Body", brush: "Ink2");
        t.Margin = new Thickness(0, 8, 0, 0);
        return t;
    }

    public static TextBlock Title(string text)
    {
        var t = Ui.T(text, "H2");
        t.TextWrapping = TextWrapping.Wrap;
        t.Margin = new Thickness(0, 0, 0, 8);
        return t;
    }

    public static WrapPanel Verdict(params object?[] parts)
    {
        var w = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        foreach (var p in parts)
        {
            if (p == null) continue;
            FrameworkElement e = p as FrameworkElement ?? Ui.T(p.ToString() ?? "", "Body", wrap: false);
            if (p is string) { ((TextBlock)e).SetResourceReference(TextBlock.ForegroundProperty, "Ink2"); ((TextBlock)e).FontSize = 13; }
            e.Margin = new Thickness(0, 0, 14, 2);
            e.VerticalAlignment = VerticalAlignment.Center;
            w.Children.Add(e);
        }
        return w;
    }

    public static StackPanel Sec(string title, params UIElement[] kids)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 4, 0, 6) };
        sp.Children.Add(Ui.HSec(title, new Thickness(0, 10, 0, 8)));
        foreach (var k in kids) if (k != null) sp.Children.Add(k);
        return sp;
    }

    public static TextBlock Path(string text)
    {
        var t = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, FontFamily = Ui.Mono, FontSize = 12, ToolTip = text, Margin = new Thickness(0, 0, 0, 8) };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return t;
    }

    public static WrapPanel Btns(params UIElement[] btns)
    {
        var w = new WrapPanel { Margin = new Thickness(0, 4, 0, 6) };
        foreach (var b in btns)
        {
            if (b == null) continue;
            if (b is FrameworkElement fe) fe.Margin = new Thickness(0, 0, 8, 6);
            w.Children.Add(b);
        }
        return w;
    }

    /// <summary>.multi-list: a risk and a name per line.</summary>
    public static StackPanel MultiList(IEnumerable<(string level, string name, string tip)> items)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        foreach (var (level, name, tip) in items)
        {
            var dp = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
            var r = Ui.Risk(level);
            r.Margin = new Thickness(0, 0, 10, 0);
            r.MinWidth = 86;
            DockPanel.SetDock(r, Dock.Left);
            dp.Children.Add(r);
            var t = Ui.Mid(name);
            t.ToolTip = tip;
            dp.Children.Add(t);
            sp.Children.Add(dp);
        }
        return sp;
    }

    /// <summary>A facts list that skips empty values; mono values in the mono face.</summary>
    public static Grid Facts(IEnumerable<(string label, string value, bool mono)> rows)
    {
        var list = new List<(string, object)>();
        foreach (var (label, value, mono) in rows)
        {
            if (string.IsNullOrEmpty(value)) continue;
            var t = new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap, FontSize = mono ? 12 : 13 };
            if (mono) t.FontFamily = Ui.Mono;
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            list.Add((label, t));
        }
        return Ui.Facts(list, 120);
    }
}
