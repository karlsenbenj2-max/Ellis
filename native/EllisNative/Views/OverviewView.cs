// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using Ellis.Controls;
using WPath = System.Windows.Shapes.Path;

namespace Ellis.Views;

/// <summary>
/// Home / Overview (index.html #view-overview; app.js avLine, attentionItems, renderOverview, renderStreak,
/// syncRoutineButtons). The shield with the state of the protection and the main buttons, three tiles (security score, last scan,
/// quarantine), the daily streak card, "Needs attention", recent activity and "This PC".
/// Drawn only while it is the open page, as in app.js.
/// </summary>
public sealed class OverviewView : ViewBase
{
    public override string Key => "overview";

    // hero
    readonly Orb _orb = new();
    readonly TextBlock _readout, _status, _sub, _scoreN, _scoreWord, _scoreWhen;
    readonly Ring _ring = new() { Width = 58, Height = 58, Thickness = 6 };
    // streak
    readonly Border _streak;
    readonly FrameworkElement _flame;
    readonly WPath _flO, _flI;
    readonly ScaleTransform _flameScale = new(1, 1);
    readonly TextBlock _streakText, _streakWarn;
    readonly DropShadowEffect _glow = new() { ShadowDepth = 0, BlurRadius = 22, Opacity = 0.55 };
    string _tierShown = "\0";
    // the rest
    readonly StackPanel _attn;
    readonly TextBlock _lastWhen, _last, _quarN, _quarText;
    readonly FrameworkElement[] _parts;
    readonly Button _lastTile, _quarTile;
    readonly Button _actOn, _actPc, _actMore, _actScan, _actCheck, _actDaily, _actWeekly, _actRt;
    readonly WrapPanel _more;
    readonly Button _why;
    readonly StackPanel _whyRows, _whyBox;
    bool _whyOpen;
    readonly StackPanel _ledger;
    readonly StackPanel _events;
    readonly Grid _layout;
    readonly FrameworkElement _top, _main, _side;

    public OverviewView()
    {
        // ================================================================ protection and actions
        _readout = Ui.T("Checking…", "H1", size: 30);
        Ui.Live(_readout, urgent: true);                    // (protection that goes off is worth an interruption)
        _status = Ui.T("", "Body", size: 14);
        _status.Margin = new Thickness(0, 6, 0, 0);
        _sub = Ui.T("Loading…", "Body", brush: "Ink2");
        _sub.Margin = new Thickness(0, 4, 0, 0);
        var words = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        words.Children.Add(_readout); words.Children.Add(_status); words.Children.Add(_sub);

        // ================================================================ the tiles: score, last scan, quarantine
        _scoreN = Ui.Even(Ui.T("–", "H1", size: 19, wrap: false));
        _scoreN.HorizontalAlignment = HorizontalAlignment.Center;
        _scoreN.VerticalAlignment = VerticalAlignment.Center;
        _ring.SetResourceReference(Ring.TrackProperty, "Raised2");
        var dial = new Grid { Width = 58, Height = 58, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center };
        dial.Children.Add(_ring); dial.Children.Add(_scoreN);
        _scoreWord = Ui.T("Security score", size: 13.5, wrap: false, weight: FontWeights.SemiBold);
        _scoreWhen = Ui.T("No system check yet", size: 12.5, brush: "Ink2");
        _why = Ui.Link("What lowers it?", () => { _whyOpen = !_whyOpen; RenderWhy(); if (_whyOpen) Feel.Enter(_whyBox!, 0, -10); });
        _why.HorizontalAlignment = HorizontalAlignment.Left;
        _why.Margin = new Thickness(0, 2, 0, 0);
        var score = Ui.Card(Side(dial, Ui.Stack(_scoreWord, _scoreWhen, _why)), TilePad);

        _lastWhen = Ui.T("No scan yet", size: 13.5, wrap: false, weight: FontWeights.SemiBold);
        _last = Ui.T("", size: 12.5, brush: "Ink2");
        _last.MaxHeight = 36; _last.TextTrimming = TextTrimming.CharacterEllipsis;
        var lastTile = _lastTile = Tile("\uE721", "Last scan", "Opens the Scan page", Ui.Stack(Ui.T("Last scan", size: 12.5, brush: "Ink2", wrap: false), _lastWhen, _last), () => S.Go("scan"));
        _quarN = Ui.Even(Ui.T("0", size: 13.5, wrap: false, weight: FontWeights.SemiBold));
        _quarText = Ui.T("", size: 12.5, brush: "Ink2");
        var quarTile = _quarTile = Tile("\uE7B8", "Quarantine", "Opens the Quarantine page", Ui.Stack(Ui.T("Quarantine", size: 12.5, brush: "Ink2", wrap: false), _quarN, _quarText), () => S.Go("quarantine"));
        var tiles = new UniformGrid { Columns = 3, Margin = new Thickness(0, 16, -12, -12) };
        foreach (var x in new FrameworkElement[] { score, lastTile, quarTile }) { x.Margin = new Thickness(0, 0, 12, 12); tiles.Children.Add(x); }
        tiles.SizeChanged += (_, e) => { int c = e.NewSize.Width < 620 ? 1 : 3; if (tiles.Columns != c) tiles.Columns = c; };      // (small window, large text)

        _actOn = Act("Turn on protection", () => _ = Actions.SetRealtime(true), "BtnPrimary");
        _actPc = Act(CheckPc, () => _ = Actions.CheckMyPc(), "BtnPrimary");
        _actMore = Act("More checks", () => ShowMore(_more!.Visibility != Visibility.Visible));
        _actScan = Act("Threat scan", () => Actions.AskScan("threat"));
        _actCheck = Act("System check", () => { S.Go("check"); Actions.RunCheck("all"); });
        _actDaily = Act("Daily check", () => OpenRoutine("daily"));
        _actWeekly = Act("Weekly check", () => OpenRoutine("weekly"));
        _actRt = Act("Real-time settings", () => S.Go("realtime"));
        var actions = new WrapPanel { Margin = new Thickness(0, 18, -8, -8) };
        System.Windows.Automation.AutomationProperties.SetName(actions, "Actions");
        foreach (var b in new[] { _actOn, _actPc, _actMore, _actRt }) { b.Margin = new Thickness(0, 0, 8, 8); actions.Children.Add(b); }
        _more = new WrapPanel { Margin = new Thickness(0, 8, -8, -8) };
        System.Windows.Automation.AutomationProperties.SetName(_more, "More checks");
        foreach (var b in new[] { _actScan, _actCheck, _actDaily, _actWeekly }) { b.Margin = new Thickness(0, 0, 8, 8); _more.Children.Add(b); }
        ShowMore(false);
        var buttons = new StackPanel();
        buttons.Children.Add(actions); buttons.Children.Add(_more);

        var beside = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(30, 0, 0, 0) };
        beside.Children.Add(words); beside.Children.Add(buttons);
        var hero = new DockPanel();
        DockPanel.SetDock(_orb, Dock.Left);
        _orb.Margin = new Thickness(8, 6, 0, 6);
        hero.Children.Add(_orb); hero.Children.Add(beside);

        // ================================================================ streak
        _flO = new WPath { Data = Geometry.Parse("M8 .8C9.2 4 13.6 6.4 14.2 11.2C14.8 15.9 11.8 19.2 8 19.2C4.2 19.2 1.2 16.4 1.6 12.4C1.9 9.6 3.6 8 4.6 6.6C4.9 8.6 5.8 9.6 6.8 9.9C6.2 6.6 6.6 3.4 8 .8Z") };
        _flI = new WPath { Data = Geometry.Parse("M8.2 9.4C9.4 11.4 11 12.6 11 15C11 17 9.6 18.2 8 18.2C6.4 18.2 5 17 5 15.2C5 13.6 6 12.6 6.8 12C7 13 7.4 13.6 8 13.8C7.8 12.2 7.8 10.8 8.2 9.4Z") };
        var canvas = new Canvas { Width = 16, Height = 20 };
        canvas.Children.Add(_flO); canvas.Children.Add(_flI);
        _flame = new Viewbox { Child = canvas, Width = 24, Height = 30, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center, RenderTransformOrigin = new Point(0.5, 1), RenderTransform = _flameScale };
        _streakText = new TextBlock { FontSize = 14, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
        _streakText.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        _streakWarn = Ui.T("", size: 13, brush: "High");
        _streakWarn.Margin = new Thickness(0, 2, 0, 0);
        var stText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        stText.Children.Add(_streakText); stText.Children.Add(_streakWarn);
        var stRow = new DockPanel();
        DockPanel.SetDock(_flame, Dock.Left);
        stRow.Children.Add(_flame); stRow.Children.Add(stText);
        _streak = new Border { Child = stRow, BorderThickness = new Thickness(1), Padding = new Thickness(18, 12, 18, 12), Margin = new Thickness(0, 16, 0, 0), Visibility = Visibility.Collapsed };
        _streak.SetResourceReference(Border.BackgroundProperty, "Surface");
        _streak.SetResourceReference(Border.CornerRadiusProperty, "RCard");
        _streak.SetResourceReference(Border.BorderBrushProperty, "Rim");

        // ================================================================ attention, last scan
        _attn = new StackPanel();

        _whyRows = new StackPanel();
        _whyBox = new StackPanel { Visibility = Visibility.Collapsed };
        _whyBox.Children.Add(Ui.HSec("What lowers your score", new Thickness(0, 24, 0, 10)));
        _whyBox.Children.Add(Ui.Card(_whyRows, new Thickness(0)));
        var shield = Ui.Card(hero, new Thickness(22, 20, 22, 20));
        var top = new StackPanel();
        foreach (var x in new FrameworkElement[] { shield, tiles, _whyBox, _streak }) top.Children.Add(x);
        _top = top;
        var main = new StackPanel();
        main.Children.Add(Ui.HSec("Needs attention", new Thickness(0, 24, 0, 10)));
        main.Children.Add(Ui.Card(_attn, new Thickness(0)));
        _main = main;

        // ================================================================ this PC, recent activity
        _ledger = new StackPanel();
        _events = new StackPanel();
        var pc = new StackPanel();
        pc.Children.Add(Ui.HSec("This PC", new Thickness(0, 0, 0, 8)));
        pc.Children.Add(_ledger);
        var recent = new StackPanel();
        recent.Children.Add(Ui.HSec("Recent activity", new Thickness(0, 24, 0, 10)));
        recent.Children.Add(Ui.Card(_events, new Thickness(18, 9, 18, 9)));
        var side = new StackPanel { VerticalAlignment = VerticalAlignment.Top };
        side.Children.Add(recent);
        side.Children.Add(Ui.Card(pc, margin: new Thickness(0, 16, 0, 0)));
        _side = side;
        _parts = new FrameworkElement[] { shield, score, lastTile, quarTile, _main, _side };

        _layout = new Grid { Margin = new Thickness(24, 24, 24, 24), MaxWidth = 1180, HorizontalAlignment = HorizontalAlignment.Left };
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(288) });
        for (int i = 0; i < 3; i++) _layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetColumnSpan(_top, 3);
        Grid.SetRow(_main, 1);
        _layout.Children.Add(_top);
        _layout.Children.Add(_main);
        _layout.Children.Add(_side);
        Layout(true);
        var scroller = Scroller(_layout);
        scroller.SizeChanged += (_, e) => Layout(e.NewSize.Width >= 900);
        Content = scroller;

        S.EventArrived += ev =>
        {
            // the daily / weekly runs and the threat lists change what Home shows (Settings handles the events)
            var t = J.Str(ev, "type");
            if (t is "daily" or "weekly" or "intel_state") S.Mark("overview");
        };
        Actions.ItemsChanged += () => S.Mark("overview");
    }

    bool? _wide;
    void Layout(bool wide)
    {
        if (_wide == wide) return;
        _wide = wide;
        if (wide)
        {
            _layout.ColumnDefinitions[1].Width = new GridLength(16);
            _layout.ColumnDefinitions[2].Width = new GridLength(288);
            Grid.SetRow(_side, 1); Grid.SetColumn(_side, 2); Grid.SetColumnSpan(_side, 1);
        }
        else
        {
            _layout.ColumnDefinitions[1].Width = new GridLength(0);
            _layout.ColumnDefinitions[2].Width = new GridLength(0);
            Grid.SetRow(_side, 2); Grid.SetColumn(_side, 0); Grid.SetColumnSpan(_side, 3);
        }
    }

    static Button Act(string text, Action click, string style = "Btn")
    {
        var b = Ui.Btn(text, click, style);
        ToolTipService.SetShowOnDisabled(b, true);
        return b;
    }

    static readonly Thickness TilePad = new(18, 14, 16, 14);

    static DockPanel Side(FrameworkElement left, FrameworkElement right)
    {
        var d = new DockPanel();
        DockPanel.SetDock(left, Dock.Left);
        right.VerticalAlignment = VerticalAlignment.Center;
        d.Children.Add(left); d.Children.Add(right);
        return d;
    }

    /// <summary>A tile that leads to a page.</summary>
    static Button Tile(string sign, string name, string help, FrameworkElement words, Action open)
    {
        var icon = Ui.Icon(sign, 20, "Rust");
        icon.HorizontalAlignment = HorizontalAlignment.Center;
        var round = new Border { Width = 44, Height = 44, CornerRadius = new CornerRadius(22), Child = icon, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center };
        round.SetResourceReference(Border.BackgroundProperty, "RustSoft");
        var b = ScHelp.CardButton(Side(round, words), false, TilePad, VerticalAlignment.Center);
        System.Windows.Automation.AutomationProperties.SetName(b, name);
        System.Windows.Automation.AutomationProperties.SetHelpText(b, help);
        b.FontWeight = FontWeights.Normal;
        b.Click += (_, _) => open();
        return b;
    }

    const string CheckPc = "Check my PC";
    string _whyShown = "";

#if DEBUG
    /// <summary>For the pictures.</summary>
    public void OpenWhy() { _whyOpen = true; RenderWhy(); }
#endif

    /// <summary>What the score lost points for in the last system check, each with the way to put it right.</summary>
    void RenderWhy()
    {
        var lowers = J.Arr(J.Obj(S.State, "last_check"), "lowers").OfType<JsonObject>().ToList();
        _why.Visibility = lowers.Count > 0 && J.Num(S.State, "score") != null ? Visibility.Visible : Visibility.Collapsed;
        bool open = _whyOpen && _why.Visibility == Visibility.Visible;
        _why.Content = open ? "Hide the reasons" : "What lowers it?";
        _whyBox.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        var now = open ? J.Arr(J.Obj(S.State, "last_check"), "lowers").ToJsonString() : "";
        if (now == _whyShown) return;                       // Home is drawn often, and a button that is made anew loses the focus
        _whyShown = now;
        _whyRows.Children.Clear();
        if (!open) return;
        foreach (var x in lowers)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(88) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var pts = Ui.Even(Ui.T("−" + Fmt.Plural(J.Long(x, "points"), "point"), size: 13, wrap: false, weight: FontWeights.SemiBold));
            pts.VerticalAlignment = VerticalAlignment.Top;
            g.Children.Add(pts);
            var text = new StackPanel();
            text.Children.Add(Ui.T(J.Str(x, "title"), size: 13.5, weight: FontWeights.SemiBold));
            if (J.Str(x, "fix") is { Length: > 0 } fix) text.Children.Add(Ui.T(fix, size: 13, brush: "Ink2"));
            Grid.SetColumn(text, 1);
            g.Children.Add(text);
            if (Actions.PageButton(x, "BtnSmall") is { } b)
            {
                b.Margin = new Thickness(12, 0, 0, 0);
                b.VerticalAlignment = VerticalAlignment.Center;
                System.Windows.Automation.AutomationProperties.SetHelpText(b, J.Str(x, "title"));
                Grid.SetColumn(b, 2);
                g.Children.Add(b);
            }
            _whyRows.Children.Add(Ui.CardRow(g, _whyRows.Children.Count == 0));
        }
        var end = Ui.T("The score counts Windows' security settings, not the files on this PC. It is worked out anew by each system check, so check again after a change.", size: 13, brush: "Ink2");
        _whyRows.Children.Add(Ui.CardRow(end, false));
    }

    /// <summary>The single checks, for who wants just one of them.</summary>
    void ShowMore(bool on)
    {
        _more.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        _actMore.Content = on ? "Fewer checks" : "More checks";
        if (on) Feel.Enter(_more, 0, -8);
    }

    void OpenRoutine(string kind)
    {
        if (Actions.OpenRoutine != null) Actions.OpenRoutine(kind);
        else S.Go("settings");
    }

    public override void Shown()
    {
        RenderOverview();
        Feel.EnterAll(_parts);
    }

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("overview") && Visible) RenderOverview();
    }

    // ================================================================= avLine / attentionItems

    static bool IsDefender(string av) => string.IsNullOrEmpty(av) || Regex.IsMatch(av, "defender", RegexOptions.IgnoreCase);

    static string AvLine(JsonObject st)
    {
        var mode = J.Str(st, "defender_mode");
        var av = J.Str(st, "av_name");
        bool isDef = IsDefender(av);
        if (mode == "active") return isDef ? "Microsoft Defender is active alongside Ellis." : av + " and Microsoft Defender are both reported active.";
        if (mode == "passive") return (isDef ? "Another antivirus" : av) + " is the main antivirus; Microsoft Defender is on standby.";
        if (mode == "off") return isDef ? "Microsoft Defender is switched off." : av + " is reported as the antivirus; Microsoft Defender is off.";
        return "Could not tell which antivirus is active.";
    }

    sealed record Attn(string Level, string Text, string Sub, string Act, Action Fn);

    List<Attn> AttentionItems(JsonObject st)
    {
        var o = new List<Attn>();
        if (J.Str(st, "defender_mode") == "off" && IsDefender(J.Str(st, "av_name")))
            o.Add(new("critical", "No antivirus is running in real time", "Microsoft Defender is off and Windows names no other antivirus that is on.", "Run system check", () => { S.Go("check"); Actions.RunCheck("posture"); }));
        var prot = S.Protection();
        if (prot.state == "partial")
        {
            foreach (var p in prot.problems)
            {
                if (p.StartsWith("No antivirus is active") && o.Count > 0 && o[0].Level == "critical") continue;   // already listed above
                o.Add(new("high", "Real-time protection needs attention", p, "Real-time settings", () => S.Go("realtime")));
            }
        }
        var intel = J.Obj(st, "intel");
        bool firstRun = J.Bool(st, "first_run");
        if (intel != null && J.Bool(J.Obj(st, "settings"), "has_mb_key") && !firstRun)
        {
            var upd = J.Str(intel, "updated");
            var d = Fmt.ToDate(upd);
            double days = d == null ? double.PositiveInfinity : (DateTime.Now - d.Value).TotalDays;
            if (!(days <= 7))
            {
                var err = J.Str(intel, "error");
                o.Add(new("medium", "Threat lists are out of date",
                    (d != null ? "Last updated " + Fmt.When(upd) + "." : "Not downloaded yet.") + (string.IsNullOrEmpty(err) ? "" : " Last try: " + err),
                    "Settings", () => Actions.OpenSetting?.Invoke("Threat lists")));
            }
        }
        var threats = S.Results.Values.Where(r => !J.Bool(r, "quarantined") && Fmt.Rank(J.Str(r, "level")) >= 3)
            .OrderByDescending(r => Fmt.Rank(J.Str(r, "level"))).ThenByDescending(r => J.Num(r, "score") ?? 0).ToList();
        if (threats.Count > 0)
        {
            o.Add(new(J.Str(threats[0], "level"), Fmt.Plural(threats.Count, "file") + " from the last scan " + (threats.Count == 1 ? "needs" : "need") + " a decision",
                string.Join(", ", threats.Take(2).Select(r => J.Str(r, "name"))) + (threats.Count > 2 ? ", …" : ""), "Review", () => S.Go("scan")));
        }
        var fs = S.Findings.Values.Where(f => !J.Bool(f, "quarantined") && Fmt.Rank(J.Str(f, "level")) >= 3).OrderByDescending(f => Fmt.Rank(J.Str(f, "level"))).ToList();
        if (fs.Count > 0)
            o.Add(new(J.Str(fs[0], "level"), Fmt.Plural(fs.Count, "system check finding"), J.Str(fs[0], "title"), "Review", () => S.Go("check")));
        if (S.UnseenAlerts > 0)
            o.Add(new("high", Fmt.Plural(S.UnseenAlerts, "real-time alert") + " since you last looked", "", "Open log", () => { RealtimeView.WantLog = true; S.Go("realtime"); }));
        // one line and one button for a PC that was never checked, in place of three
        bool never = J.Num(st, "score") == null && J.Obj(st, "last_scan") == null && !S.Checking && !S.Scanning && !J.Bool(S.Daily ?? J.Obj(st, "daily"), "running");
        if (never)
            o.Add(new("info", "This PC has not been checked yet", "Looks at running programs, your usual folders and Windows' settings. It takes a few minutes.", CheckPc, () => _ = Actions.CheckMyPc()));
        bool reminders = !(Pending.Saved("check_reminders") is JsonValue rv && rv.TryGetValue(out bool rb) && !rb);
        if (reminders && !firstRun)
        {
            var dd = S.Daily ?? J.Obj(st, "daily");
            var ww = S.Weekly ?? J.Obj(st, "weekly");
            bool busy = J.Bool(dd, "running") || J.Bool(ww, "running");
            long days = J.Long(S.Streak ?? J.Obj(st, "streak"), "days");
            if (!busy && !never && !J.Bool(dd, "locked"))
            {
                var last = J.Obj(dd, "last");
                o.Add(new("medium", "Do your daily check",
                    (days > 0 ? "Keep your " + days + "-day streak going. " : "") + (last != null ? "Last daily check: " + Actions.LastDate(J.Str(last, "when")) + "." : "No daily check yet."),
                    CheckPc, () => _ = Actions.CheckMyPc()));
            }
            if (!busy && J.Bool(ww, "due"))
            {
                var last = J.Obj(ww, "last");
                o.Add(new("medium", "Do your weekly check",
                    last != null ? "Last weekly check: " + Actions.LastDate(J.Str(last, "when")) + "." : "No weekly check yet. It adds a full scan, a restore point and a clean-up.",
                    "Run weekly check", () => OpenRoutine("weekly")));
            }
        }
        var tz = J.Obj(st, "tz");
        if (tz != null && !J.Bool(tz, "chosen") && !firstRun)
            o.Add(new("info", "Choose your time zone for the daily check",
                "Your day for the daily check and streak runs from 12:00 am to 11:59 pm in it. For now it follows Windows: " + J.Str(tz, "windows_display") + ".",
                "Choose", () => { if (Actions.OpenTimeZone != null) Actions.OpenTimeZone(); else S.Go("settings"); }));
        if (!never && J.Num(st, "score") == null && !S.Checking)
            o.Add(new("info", "No system check yet", "Takes about a minute and changes nothing.", "Run check", () => { S.Go("check"); Actions.RunCheck("all"); }));
        if (!never && J.Obj(st, "last_scan") == null && !S.Scanning)
            o.Add(new("info", "No scan yet", "A quick scan checks Downloads, Desktop and start-up folders.", "Quick scan", () => Actions.AskScan("quick")));
        return o;
    }

    // ================================================================= renderOverview

    void RenderOverview()
    {
        var st = S.State;
        if (st == null) return;
        bool on = J.Bool(st, "realtime_on");
        bool defOff = J.Str(st, "defender_mode") == "off";
        var prot = S.Protection();
        // the big words say the state; this line only what is to add to them
        _status.Text = prot.state is "protected" or "checking" ? ""
            : S.EngineGone ? Store.GoneText
            : !on ? "New downloads, start-up changes and pasted commands are not being checked."
            : defOff ? "No antivirus is active."
            : prot.problems.FirstOrDefault() is { Length: > 0 } p0 ? p0 : "Real-time protection needs attention.";
        _status.Visibility = _status.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        var run = S.Daily ?? J.Obj(st, "daily");
        bool routine = J.Bool(run, "running");
        _sub.Text = routine && J.Long(run, "step") > 0 && J.Str(run, "name") != "" ? "Checking this PC, step " + J.Long(run, "step") + " of " + J.Long(run, "steps") + ": " + J.Str(run, "name") + "." : S.Scanning ? "A scan is running. " + AvLine(st) : S.Checking ? "A system check is running. " + AvLine(st) : AvLine(st);

        double? sc = J.Num(st, "score");
        int? score = sc == null ? null : (int)Math.Round(sc.Value, MidpointRounding.AwayFromZero);
        if (score == null) _scoreN.Text = "–"; else Feel.Count(_scoreN, score.Value, 700);
        _scoreN.SetResourceReference(TextBlock.ForegroundProperty, score == null ? "Ink3" : "Ink");
        _scoreWord.Text = "Security score" + (score == null ? "" : score >= 80 ? ": good" : score >= 60 ? ": fair" : ": low");
        var lc = J.Obj(st, "last_check");
        var when = lc?["when"];
        _scoreWhen.Text = score == null ? "No system check yet" : when != null && !string.IsNullOrEmpty(J.Str(lc, "when")) ? "Checked " + Fmt.When(when) : "From the last system check";

        RenderWhy();

        var mode = S.ShieldMode();
        _orb.Set(mode, routine || S.Scanning || S.Checking);
        Ui.Say(_readout, Store.ShieldWords[mode]);
        _ring.To((score ?? 0) / 100.0);
        _ring.SetResourceReference(Ring.FillProperty, score >= 80 ? "Ok" : score >= 60 ? "Medium" : "Critical");

        // needs attention
        var items = _items = AttentionItems(st);
        var now = string.Join("\n", items.Select(x => x.Level + "\t" + x.Text + "\t" + x.Sub + "\t" + x.Act));
        if (now != _attnShown || _attn.Children.Count == 0) RenderAttention(items);
        _attnShown = now;

        RenderStreak();

        // last scan, quarantine
        var ls = J.Obj(st, "last_scan");
        var lbl = J.Str(ls, "label");
        var said = ls == null ? "Nothing on this PC has been scanned." : (string.IsNullOrEmpty(lbl) ? "" : lbl + ": ") + Fmt.LastScanText(ls);
        _lastWhen.Text = S.Scanning ? "Running now" : ls == null ? "No scan yet" : Sentence(Fmt.When(ls["when"]));
        _last.Text = said;
        _last.ToolTip = said;
        long kept = J.Long(st, "quarantine_count");
        _quarN.Text = Fmt.Plural(kept, "item");
        _quarText.Text = kept == 0 ? "Nothing is locked away." : "Locked away, they cannot run.";
        // a screen reader says the name of a button and not what stands in it
        System.Windows.Automation.AutomationProperties.SetName(_lastTile, "Last scan: " + _lastWhen.Text.TrimEnd('.') + ". " + said);
        System.Windows.Automation.AutomationProperties.SetName(_quarTile, "Quarantine: " + _quarN.Text + ". " + _quarText.Text);

        _actOn.Visibility = mode == "off" && !S.EngineGone ? Visibility.Visible : Visibility.Collapsed;
        _actRt.Visibility = mode == "off" ? Visibility.Collapsed : Visibility.Visible;
        _actPc.Style = Ui.S(_actOn.Visibility == Visibility.Visible ? "Btn" : "BtnPrimary");
        _actPc.Content = S.Scanning || S.Checking ? "See progress" : CheckPc;
        _actPc.IsEnabled = S.Scanning || S.Checking || !(routine || J.Bool(S.Weekly ?? J.Obj(st, "weekly"), "running")) && !S.EngineGone;
        _actScan.IsEnabled = !S.Scanning;
        _actCheck.IsEnabled = !S.Checking;

        // This PC
        _ledger.Children.Clear();
        var dm = J.Str(st, "defender_mode");
        var avn = J.Str(st, "av_name");
        string avText = dm == "passive" ? (string.IsNullOrEmpty(avn) ? "Another antivirus" : avn) + " (Defender on standby)"
            : dm == "active" ? (string.IsNullOrEmpty(avn) ? "Microsoft Defender" : avn)
            : dm == "off" ? "Defender off" : "Unknown";
        var appDir = J.Str(st, "app_dir");
        object dataFolder = string.IsNullOrEmpty(appDir) ? "" : Ui.Mid(appDir, mono: true);
        _ledger.Children.Add(Ui.Facts(new (string, object)[]
        {
            ("Antivirus", avText),
            ("Account", J.Bool(st, "is_admin") ? "Administrator" : "Standard user"),
            ("Data folder", dataFolder),
        }, 104));

        // recent activity
        _events.Children.Clear();
        var evs = S.Events.Skip(Math.Max(0, S.Events.Count - 5)).Reverse().ToList();
        if (evs.Count == 0)
            _events.Children.Add(Ui.T(on ? "Nothing yet. Events appear here as they happen." : "Nothing yet.", size: 13, brush: "Ink2"));
        bool first = true;
        foreach (var e in evs)
        {
            var full = Fmt.TimeOf(e["time"]);
            var shortT = Regex.IsMatch(full, @"^\d{1,2}:\d{2}") ? full[..Math.Min(5, full.Length)] : string.Join(" ", full.Split(' ').Take(2));
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(52) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var tt = Ui.Even(new TextBlock { Text = shortT, FontSize = 12, ToolTip = full, VerticalAlignment = VerticalAlignment.Center });
            tt.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            g.Children.Add(tt);
            var lv = Fmt.Lvl(J.Str(e, "level"));
            var sq = new Ellipse { Width = 8, Height = 8, Fill = Fmt.LevelBrush(lv), Margin = new Thickness(0, 1, 8, 0), VerticalAlignment = VerticalAlignment.Center, ToolTip = Fmt.LevelLabel[lv] };
            var title = new TextBlock { Text = J.Str(e, "title"), FontSize = 13, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap, ToolTip = J.Str(e, "title") };
            title.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            var t = new DockPanel();
            DockPanel.SetDock(sq, Dock.Left);
            t.Children.Add(sq); t.Children.Add(title);
            Grid.SetColumn(t, 2); g.Children.Add(t);
            var row = new Border { Child = g, Padding = new Thickness(0, 7, 0, 7), BorderThickness = new Thickness(0, first ? 0 : 1, 0, 0) };
            row.SetResourceReference(Border.BorderBrushProperty, "Line2");
            _events.Children.Add(row);
            first = false;
        }
    }

    List<Attn> _items = new();
    string _attnShown = "";

    /// <summary>Only when something in the list is different: Home is drawn often, and a button that is made anew loses the focus.</summary>
    void RenderAttention(List<Attn> items)
    {
        _attn.Children.Clear();
        if (items.Count == 0)
        {
            var none = Ui.T("Nothing needs attention.", size: 13.5, brush: "Ink2");
            var tick = Ui.Icon("\uE73E", 15, "Ok");
            tick.Margin = new Thickness(0, 1, 12, 0);
            _attn.Children.Add(Ui.CardRow(Side(tick, none), true));
        }
        for (int i = 0; i < items.Count; i++)
        {
            var (it, n) = (items[i], i);
            var what = new StackPanel();
            what.Children.Add(Ui.T(it.Text, size: 13.5, weight: FontWeights.SemiBold));
            if (!string.IsNullOrEmpty(it.Sub)) what.Children.Add(Ui.T(it.Sub, size: 13, brush: "Ink2"));
            var b = Ui.Btn(it.Act, () => { if (n < _items.Count) _items[n].Fn(); }, "BtnSmall");       // (what it does now, not what it did when it was made)
            System.Windows.Automation.AutomationProperties.SetHelpText(b, it.Text);
            _attn.Children.Add(Ui.CardRow(AttnRow(what, Ui.Risk(it.Level), b), i == 0));
        }
    }

    static string Sentence(string s) => s.Length == 0 ? s : char.ToUpper(s[0], CultureInfo.InvariantCulture) + s[1..];

    static FrameworkElement AttnRow(FrameworkElement what, FrameworkElement risk, FrameworkElement act)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(88) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        risk.VerticalAlignment = VerticalAlignment.Top;
        g.Children.Add(risk);
        what.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(what, 1); g.Children.Add(what);
        act.Margin = new Thickness(16, 0, 0, 0);
        act.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(act, 2); g.Children.Add(act);
        return g;
    }

    // ================================================================= renderStreak / syncRoutineButtons

    /// <summary>Tier colours from style.css (.ov-streak[data-tier]): glow, outer flame, inner flame.</summary>
    static readonly Dictionary<string, (string glow, string o, string i)> Tiers = new()
    {
        [""] = ("", "#ef6a2b", "#ffbf47"),
        ["orange"] = ("#ef6a2b", "#ef6a2b", "#ffbf47"),
        ["red"] = ("#e0352b", "#e0352b", "#ff9a62"),
        ["purple"] = ("#9b5cf6", "#8b4ff0", "#d6bdff"),
        ["ellis"] = ("#d06a4b", "#d06a4b", "#f6c2a8"),
    };

    static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);

    void RenderStreak()
    {
        var k = S.Streak ?? J.Obj(S.State, "streak");
        long n = J.Long(k, "days");
        var warn = new List<string>();
        if (k?["clock_ok"] is JsonValue co && co.TryGetValue(out bool cok) && !cok && !string.IsNullOrEmpty(J.Str(k, "clock_why"))) warn.Add(J.Str(k, "clock_why"));
        foreach (var x in J.Arr(k, "notes")) { var s = x?.ToString(); if (!string.IsNullOrEmpty(s)) warn.Add(s); }
        bool hidden = n == 0 && warn.Count == 0;
        _streak.Visibility = hidden ? Visibility.Collapsed : Visibility.Visible;
        SyncRoutineButtons();
        if (hidden) return;
        bool cold = !J.Bool(k, "done_today");
        var tier = J.Str(k, "tier");
        if (!Tiers.ContainsKey(tier)) tier = "";
        _flame.Opacity = cold ? 0.5 : 1;
        _streakText.Text = n > 0 ? "Daily check done " + n + (n == 1 ? " day" : " days") + " in a row" : "No streak right now";
        _streakWarn.Text = string.Join(" ", warn);
        _streakWarn.Visibility = warn.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        var key = tier + (cold ? ":cold" : "");
        if (key == _tierShown) return;
        _tierShown = key;
        ApplyTier(tier, cold);
    }

    void ApplyTier(string tier, bool cold)
    {
        var (glow, fo, fi) = Tiers[tier];
        _flO.Fill = new SolidColorBrush(C(fo));
        _flI.Fill = new SolidColorBrush(C(fi));
        _glow.BeginAnimation(DropShadowEffect.OpacityProperty, null);
        _flameScale.BeginAnimation(ScaleTransform.ScaleXProperty, null);
        _flameScale.BeginAnimation(ScaleTransform.ScaleYProperty, null);
        _streak.BorderThickness = new Thickness(1);
        if (glow == "")
        {
            _streak.Effect = null;
            _streak.SetResourceReference(Border.BorderBrushProperty, "Rim");
            return;
        }
        var gc = C(glow);
        _glow.Color = gc;
        _glow.Opacity = 0.55;
        _streak.Effect = _glow;
        bool motion = !Buddy.ReducedMotion;
        if (tier == "ellis")
        {
            // the 1-year tier: a turning ring (a rotating gradient border), a stronger glow and a flickering flame
            var ring = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 1) };
            ring.GradientStops.Add(new GradientStop(C("#6b2e1c"), 0));
            ring.GradientStops.Add(new GradientStop(C("#6b2e1c"), 0.35));
            ring.GradientStops.Add(new GradientStop(gc, 0.6));
            ring.GradientStops.Add(new GradientStop(C("#ffe2d2"), 0.74));
            ring.GradientStops.Add(new GradientStop(gc, 0.84));
            ring.GradientStops.Add(new GradientStop(C("#6b2e1c"), 1));
            var rot = new RotateTransform(0, 0.5, 0.5);
            ring.RelativeTransform = rot;
            _streak.BorderBrush = ring;
            _streak.BorderThickness = new Thickness(2);
            _glow.BlurRadius = 26;
            if (motion)
            {
                Motion.Loop(rot, RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(4.5)) { RepeatBehavior = RepeatBehavior.Forever }, _streak);
                var ease = new SineEase { EasingMode = EasingMode.EaseInOut };
                Motion.Loop(_flameScale, ScaleTransform.ScaleXProperty, new DoubleAnimation(1, 0.97, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease }, _streak);
                Motion.Loop(_flameScale, ScaleTransform.ScaleYProperty, new DoubleAnimation(1, 1.05, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease }, _streak);
            }
        }
        else
        {
            _glow.BlurRadius = 22;
            _streak.BorderBrush = new SolidColorBrush(gc);
            if (motion)
                Motion.Loop(_glow, DropShadowEffect.OpacityProperty, new DoubleAnimation(0.35, 0.85, TimeSpan.FromSeconds(3.6)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } }, _streak);
        }
    }

    /// <summary>The daily and weekly buttons: off while anything runs, or until the next day / week opens.</summary>
    void SyncRoutineButtons()
    {
        var d = S.Daily ?? J.Obj(S.State, "daily");
        var w = S.Weekly ?? J.Obj(S.State, "weekly");
        bool busy = J.Bool(d, "running") || J.Bool(w, "running") || S.Scanning || S.Checking;
        bool dl = J.Bool(d, "locked") && !J.Bool(d, "running");
        bool wl = J.Bool(w, "locked") && !J.Bool(w, "running");
        _actDaily.IsEnabled = !(busy || dl);
        _actDaily.ToolTip = dl ? "Today's daily check is done. It opens again at 12:00 am (" + InText(J.Str(d, "next_open")) + ")." : null;
        _actWeekly.IsEnabled = !(busy || wl);
        _actWeekly.ToolTip = wl ? "This week's weekly check is done. It opens again on Monday at 12:00 am (" + InText(J.Str(w, "next_open")) + ")." : null;
    }

    /// <summary>inText(): 'in 5 h 20 min', 'in 12 min', 'in 3 days'.</summary>
    static string InText(string iso)
    {
        var d = Fmt.ToDate(iso);
        if (d == null) return "now";
        var ms = (d.Value - DateTime.Now).TotalMilliseconds;
        if (!(ms > 0)) return "now";
        long m = (long)Math.Ceiling(ms / 60000);
        if (m < 60) return "in " + m + " min";
        if (m < 48 * 60) return "in " + (m / 60) + " h " + (m % 60) + " min";
        return "in " + (long)Math.Round(m / 1440.0, MidpointRounding.AwayFromZero) + " days";
    }
}
