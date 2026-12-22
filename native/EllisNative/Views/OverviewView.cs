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
using WPath = System.Windows.Shapes.Path;

namespace Ellis.Views;

/// <summary>
/// Home / Overview (index.html #view-overview; app.js avLine, attentionItems, renderOverview, renderStreak,
/// syncRoutineButtons). The Modern hero (status readout, score, the 20-segment gauge, corner brackets), the daily
/// streak card, "Needs attention", the last scan, the action buttons, and the "This PC" ledger with recent activity.
/// Drawn only while it is the open page, as in app.js.
/// </summary>
public sealed class OverviewView : ViewBase
{
    public override string Key => "overview";

    // hero
    readonly Border _heroCard;
    readonly Border _cornerTL, _cornerBR;
    readonly Ellipse _dot;
    readonly TextBlock _readout, _status, _sub, _scoreN, _scoreWhen;
    readonly Run _scoreWord;
    readonly Border[] _segs = new Border[20];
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
    readonly TextBlock _last;
    readonly Button _actScan, _actCheck, _actDaily, _actWeekly, _actRt;
    readonly StackPanel _ledger;
    readonly StackPanel _events;
    readonly Grid _layout;
    readonly FrameworkElement _main, _side;

    public OverviewView()
    {
        // ================================================================ hero
        var hero = new Grid();
        hero.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        hero.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        for (int r = 0; r < 4; r++) hero.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        _dot = new Ellipse { Width = 12, Height = 12, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center };
        _dot.SetResourceReference(Shape.FillProperty, "Ink3");
        _readout = new TextBlock { Text = "CHECKING…", FontFamily = Ui.Mono, FontSize = 32, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
        _readout.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        var readout = new DockPanel();
        DockPanel.SetDock(_dot, Dock.Left);
        readout.Children.Add(_dot);
        readout.Children.Add(_readout);
        hero.Children.Add(readout);

        _status = new TextBlock { Text = "Loading…", FontSize = 15, FontWeight = FontWeights.Medium, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 14, 0, 0) };
        _status.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        Grid.SetRow(_status, 1); hero.Children.Add(_status);
        _sub = Ui.T("", size: 13, brush: "Ink2");
        _sub.Margin = new Thickness(0, 2, 0, 0);
        Grid.SetRow(_sub, 2); hero.Children.Add(_sub);

        var score = new StackPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(32, 0, 0, 0) };
        var num = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        _scoreN = new TextBlock { Text = "–", FontFamily = Ui.Mono, FontSize = 64, FontWeight = FontWeights.SemiBold, LineHeight = 58, LineStackingStrategy = LineStackingStrategy.BlockLineHeight };
        _scoreN.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
        var of = new TextBlock { Text = "/ 100", FontFamily = Ui.Mono, FontSize = 12, VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(6, 0, 0, 6) };
        of.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        num.Children.Add(_scoreN); num.Children.Add(of);
        score.Children.Add(num);
        var label = new TextBlock { FontFamily = Ui.Mono, FontSize = 10.5, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
        label.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        label.Inlines.Add(new Run("SECURITY SCORE"));
        _scoreWord = new Run("") { FontWeight = FontWeights.Bold };
        label.Inlines.Add(new Run("  "));
        label.Inlines.Add(_scoreWord);
        score.Children.Add(label);
        _scoreWhen = Ui.T("No system check yet", size: 12, brush: "Ink2", wrap: false);
        _scoreWhen.HorizontalAlignment = HorizontalAlignment.Right;
        _scoreWhen.Margin = new Thickness(0, 2, 0, 0);
        score.Children.Add(_scoreWhen);
        Grid.SetColumn(score, 1); Grid.SetRowSpan(score, 3); hero.Children.Add(score);

        var gauge = new StackPanel { Margin = new Thickness(0, 22, 0, 0) };
        var segs = new UniformGrid { Columns = 20, Rows = 1, Height = 16 };
        for (int i = 0; i < 20; i++)
        {
            var s = new Border { Margin = new Thickness(0, 0, i < 19 ? 3 : 0, 0) };
            s.SetResourceReference(Border.BackgroundProperty, "Line2");
            _segs[i] = s;
            segs.Children.Add(s);
        }
        gauge.Children.Add(segs);
        var scale = new Grid { Margin = new Thickness(0, 7, 0, 0) };
        string[] marks = { "0", "25", "50", "75", "100" };
        for (int i = 0; i < 9; i++) scale.ColumnDefinitions.Add(new ColumnDefinition { Width = i % 2 == 0 ? GridLength.Auto : new GridLength(1, GridUnitType.Star) });
        for (int i = 0; i < marks.Length; i++)
        {
            var t = new TextBlock { Text = marks[i], FontFamily = Ui.Mono, FontSize = 10.5 };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Grid.SetColumn(t, i * 2);
            scale.Children.Add(t);
        }
        gauge.Children.Add(scale);
        Grid.SetRow(gauge, 3); Grid.SetColumnSpan(gauge, 2); hero.Children.Add(gauge);

        _heroCard = new Border { Child = hero, BorderThickness = new Thickness(1), Padding = new Thickness(26, 22, 26, 20) };
        _heroCard.SetResourceReference(Border.BackgroundProperty, "Surface");
        _heroCard.SetResourceReference(Border.BorderBrushProperty, "Line");
        _cornerTL = Corner(true);
        _cornerBR = Corner(false);
        var heroHost = new Grid { Margin = new Thickness(0, 0, 0, 30) };
        heroHost.Children.Add(_heroCard);
        heroHost.Children.Add(_cornerTL);
        heroHost.Children.Add(_cornerBR);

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
        _streak = new Border { Child = stRow, BorderThickness = new Thickness(1), Padding = new Thickness(16, 12, 16, 12), Margin = new Thickness(0, 0, 0, 28), Visibility = Visibility.Collapsed };
        _streak.SetResourceReference(Border.BackgroundProperty, "Surface");
        _streak.SetResourceReference(Border.BorderBrushProperty, "Line");

        // ================================================================ attention, last scan, actions
        _attn = new StackPanel();
        var attnBox = new Border { Child = _attn, BorderThickness = new Thickness(0, 1, 0, 0), Margin = new Thickness(0, 0, 0, 24) };
        attnBox.SetResourceReference(Border.BorderBrushProperty, "Line");
        _last = Ui.T("", size: 13, brush: "Ink2");
        _last.Margin = new Thickness(0, 0, 0, 20);

        _actScan = Act("Threat scan", () => Actions.AskScan("threat"), "BtnPrimary");
        _actCheck = Act("System check", () => { S.Go("check"); Actions.RunCheck("all"); });
        _actDaily = Act("Daily check", () => OpenRoutine("daily"));
        _actWeekly = Act("Weekly check", () => OpenRoutine("weekly"));
        _actRt = Act("Turn on real-time protection", () =>
        {
            if (J.Bool(S.State, "realtime_on")) S.Go("realtime"); else _ = Actions.SetRealtime(true);
        });
        var actions = new WrapPanel();
        System.Windows.Automation.AutomationProperties.SetName(actions, "Actions");
        foreach (var b in new[] { _actScan, _actCheck, _actDaily, _actWeekly, _actRt }) { b.Margin = new Thickness(0, 0, 8, 8); actions.Children.Add(b); }

        var main = new StackPanel { MaxWidth = 780 };
        main.Children.Add(heroHost);
        main.Children.Add(_streak);
        main.Children.Add(Ui.HSec("Needs attention", new Thickness(0, 0, 0, 10)));
        main.Children.Add(attnBox);
        main.Children.Add(_last);
        main.Children.Add(actions);
        _main = main;

        // ================================================================ ledger
        _ledger = new StackPanel { Margin = new Thickness(0, 0, 0, 28) };
        _events = new StackPanel();
        var side = new StackPanel();
        side.Children.Add(Ui.HSec("This PC", new Thickness(0, 0, 0, 10)));
        side.Children.Add(_ledger);
        side.Children.Add(Ui.HSec("Recent activity", new Thickness(0, 0, 0, 10)));
        side.Children.Add(_events);
        var sideBox = new Border { Child = side, BorderThickness = new Thickness(1), Padding = new Thickness(18, 18, 18, 10), VerticalAlignment = VerticalAlignment.Top };
        sideBox.SetResourceReference(Border.BackgroundProperty, "Surface");
        sideBox.SetResourceReference(Border.BorderBrushProperty, "Line");
        System.Windows.Automation.AutomationProperties.SetName(sideBox, "This PC");
        _side = sideBox;

        _layout = new Grid { Margin = new Thickness(24, 26, 24, 24) };
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
        _layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(288) });
        _layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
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
            _layout.ColumnDefinitions[1].Width = new GridLength(28);
            _layout.ColumnDefinitions[2].Width = new GridLength(288);
            Grid.SetRow(_side, 0); Grid.SetColumn(_side, 2); Grid.SetColumnSpan(_side, 1);
            _side.Margin = new Thickness(0);
        }
        else
        {
            _layout.ColumnDefinitions[1].Width = new GridLength(0);
            _layout.ColumnDefinitions[2].Width = new GridLength(0);
            Grid.SetRow(_side, 1); Grid.SetColumn(_side, 0); Grid.SetColumnSpan(_side, 3);
            _side.Margin = new Thickness(0, 28, 0, 0);
        }
    }

    static Button Act(string text, Action click, string style = "Btn")
    {
        var b = Ui.Btn(text, click, style);
        ToolTipService.SetShowOnDisabled(b, true);
        return b;
    }

    static Border Corner(bool topLeft)
    {
        var b = new Border
        {
            Width = 14, Height = 14, IsHitTestVisible = false, Margin = new Thickness(-1),
            HorizontalAlignment = topLeft ? HorizontalAlignment.Left : HorizontalAlignment.Right,
            VerticalAlignment = topLeft ? VerticalAlignment.Top : VerticalAlignment.Bottom,
            BorderThickness = topLeft ? new Thickness(2, 2, 0, 0) : new Thickness(0, 0, 2, 2),
        };
        b.SetResourceReference(Border.BorderBrushProperty, "Ok");
        return b;
    }

    void OpenRoutine(string kind)
    {
        if (Actions.OpenRoutine != null) Actions.OpenRoutine(kind);
        else S.Go("settings");
    }

    public override void Shown() => RenderOverview();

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
            o.Add(new("critical", "No antivirus is running in real time", "Microsoft Defender is off and no other antivirus was found.", "Run system check", () => { S.Go("check"); Actions.RunCheck("posture"); }));
        if (!J.Bool(st, "realtime_on"))
            o.Add(new("high", "Real-time protection is off", "New downloads, start-up changes and pasted commands are not being checked.", "Turn on", () => _ = Actions.SetRealtime(true)));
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
                    "Settings", () => S.Go("settings")));
            }
        }
        var threats = S.Results.Values.Where(r => !J.Bool(r, "quarantined") && Fmt.Rank(J.Str(r, "level")) >= 3)
            .OrderByDescending(r => Fmt.Rank(J.Str(r, "level"))).ThenByDescending(r => J.Num(r, "score") ?? 0).ToList();
        if (threats.Count > 0)
        {
            o.Add(new(J.Str(threats[0], "level"), Fmt.Plural(threats.Count, "file") + " from the last scan " + (threats.Count == 1 ? "needs" : "need") + " a decision",
                string.Join(", ", threats.Take(2).Select(r => J.Str(r, "name"))) + (threats.Count > 2 ? ", …" : ""), "Review", () => S.Go("scan")));
        }
        var fs = S.Findings.Values.Where(f => Fmt.Rank(J.Str(f, "level")) >= 3).OrderByDescending(f => Fmt.Rank(J.Str(f, "level"))).ToList();
        if (fs.Count > 0)
            o.Add(new(J.Str(fs[0], "level"), Fmt.Plural(fs.Count, "system check finding"), J.Str(fs[0], "title"), "Review", () => S.Go("check")));
        if (S.UnseenAlerts > 0)
            o.Add(new("high", Fmt.Plural(S.UnseenAlerts, "real-time alert") + " since you last looked", "", "Open log", () => { RealtimeView.WantLog = true; S.Go("realtime"); }));
        bool reminders = !(Pending.Saved("check_reminders") is JsonValue rv && rv.TryGetValue(out bool rb) && !rb);
        if (reminders && !firstRun)
        {
            var dd = S.Daily ?? J.Obj(st, "daily");
            var ww = S.Weekly ?? J.Obj(st, "weekly");
            bool busy = J.Bool(dd, "running") || J.Bool(ww, "running");
            long days = J.Long(S.Streak ?? J.Obj(st, "streak"), "days");
            if (!busy && !J.Bool(dd, "locked"))
            {
                var last = J.Obj(dd, "last");
                o.Add(new("medium", "Do your daily check",
                    (days > 0 ? "Keep your " + days + "-day streak going. " : "") + (last != null ? "Last daily check: " + Actions.LastDate(J.Str(last, "when")) + "." : "No daily check yet."),
                    "Run daily check", () => OpenRoutine("daily")));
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
        if (J.Num(st, "score") == null && !S.Checking)
            o.Add(new("info", "No system check yet", "Takes about a minute and changes nothing.", "Run check", () => { S.Go("check"); Actions.RunCheck("all"); }));
        if (J.Obj(st, "last_scan") == null && !S.Scanning)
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
        _status.Text = prot.state == "protected" ? "Real-time protection is on."
            : prot.state == "checking" ? "Checking which antivirus is active…"
            : !on ? "Real-time protection is off."
            : defOff ? "Real-time protection is on, but no antivirus is active."
            : prot.problems.FirstOrDefault() is { Length: > 0 } p0 ? p0 : "Real-time protection needs attention.";
        _sub.Text = S.Scanning ? "A scan is running. " + AvLine(st) : S.Checking ? "A system check is running. " + AvLine(st) : AvLine(st);

        double? sc = J.Num(st, "score");
        int? score = sc == null ? null : (int)Math.Round(sc.Value, MidpointRounding.AwayFromZero);
        _scoreN.Text = score == null ? "–" : score.Value.ToString(CultureInfo.InvariantCulture);
        _scoreN.FontWeight = score == null ? FontWeights.Light : FontWeights.SemiBold;
        _scoreN.SetResourceReference(TextBlock.ForegroundProperty, score == null ? "Ink3" : "Ink");
        _scoreWord.Text = score == null ? "" : (score >= 80 ? "good" : score >= 60 ? "fair" : "needs work").ToUpperInvariant();
        var lc = J.Obj(st, "last_check");
        var when = lc?["when"];
        _scoreWhen.Text = score == null ? "No system check yet" : when != null && !string.IsNullOrEmpty(J.Str(lc, "when")) ? "Checked " + Fmt.When(when) : "From the last system check";

        // Modern hero: the readout, the state colour and the gauge
        var mode = S.ShieldMode();
        string band = score == null ? "none" : score >= 80 ? "good" : score >= 60 ? "fair" : "poor";
        string bandKey = band switch { "fair" => "Medium", "poor" => "Critical", _ => "Ok" };
        string hc = mode switch { "partial" => "High", "off" => "Critical", _ => "Ok" };
        _cornerTL.SetResourceReference(Border.BorderBrushProperty, hc);
        _cornerBR.SetResourceReference(Border.BorderBrushProperty, hc);
        _dot.SetResourceReference(Shape.FillProperty, mode switch { "armed" => "Ok", "partial" => "High", "off" => "Critical", _ => "Ink3" });
        _readout.Text = Store.ShieldWords[mode].ToUpperInvariant();
        _readout.SetResourceReference(TextBlock.ForegroundProperty, mode == "off" ? "Critical" : "Ink");
        if (band == "none") _scoreWord.SetResourceReference(TextElement.ForegroundProperty, "Ink2");
        else _scoreWord.SetResourceReference(TextElement.ForegroundProperty, bandKey);
        int lit = score == null ? 0 : (int)Math.Round(Math.Max(0, Math.Min(100, score.Value)) / 5.0, MidpointRounding.AwayFromZero);
        for (int i = 0; i < 20; i++) _segs[i].SetResourceReference(Border.BackgroundProperty, i < lit ? bandKey : "Line2");

        // needs attention
        _attn.Children.Clear();
        var items = AttentionItems(st);
        if (items.Count == 0)
        {
            var none = Ui.T("Nothing needs attention.", size: 13.5, brush: "Ink2");
            _attn.Children.Add(AttnRow(none, null, null));
        }
        foreach (var it in items)
        {
            var what = new StackPanel();
            what.Children.Add(Ui.T(it.Text, size: 13.5));
            if (!string.IsNullOrEmpty(it.Sub)) what.Children.Add(Ui.T(it.Sub, size: 13, brush: "Ink2"));
            var fn = it.Fn;
            var link = Ui.Link(it.Act, () => fn());
            _attn.Children.Add(AttnRow(what, Ui.Risk(it.Level), link));
        }

        RenderStreak();

        // last scan
        var ls = J.Obj(st, "last_scan");
        _last.Inlines.Clear();
        if (ls != null)
        {
            var parts = Fmt.CountLine(ls["counts"]);
            var lbl = J.Str(ls, "label");
            _last.Inlines.Add(new Run("Last scan " + (string.IsNullOrEmpty(lbl) ? "" : "(" + lbl + ") ")));
            var w = new Run(Fmt.When(ls["when"])) { FontWeight = FontWeights.SemiBold };
            w.SetResourceReference(TextElement.ForegroundProperty, "Ink");
            _last.Inlines.Add(w);
            long errors = J.Long(ls, "errors");
            _last.Inlines.Add(new Run(" · " + Fmt.Plural(J.Long(ls, "files"), "file") + (J.Bool(ls, "stopped") ? " (stopped early)" : "") + (J.Bool(ls, "failed") ? " (did not finish: scanner error)" : "")
                + " · " + (parts.Count > 0 ? string.Join(", ", parts) : "nothing risky found") + (errors > 0 ? " · " + Fmt.Plural(errors, "file") + " could not be scanned" : "")));
        }
        _last.Visibility = ls != null ? Visibility.Visible : Visibility.Collapsed;

        _actRt.Content = on ? "Real-time settings" : "Turn on real-time protection";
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
            ("Quarantine", Fmt.Plural(J.Long(st, "quarantine_count"), "item")),
            ("Last check", lc != null ? Fmt.When(lc["when"]) : "Never"),
            ("Data folder", dataFolder),
        }, 104));

        // recent activity
        _events.Children.Clear();
        var evs = S.Events.Skip(Math.Max(0, S.Events.Count - 5)).Reverse().ToList();
        if (evs.Count == 0)
            _events.Children.Add(Ui.T(on ? "Nothing yet. Events appear here as they happen." : "Real-time protection is off.", size: 13, brush: "Ink2"));
        bool first = true;
        foreach (var e in evs)
        {
            var full = Fmt.TimeOf(e["time"]);
            var shortT = Regex.IsMatch(full, @"^\d{1,2}:\d{2}") ? full[..Math.Min(5, full.Length)] : string.Join(" ", full.Split(' ').Take(2));
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(52) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var tt = new TextBlock { Text = shortT, FontFamily = Ui.Mono, FontSize = 11, ToolTip = full, Margin = new Thickness(0, 1, 0, 0) };
            tt.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            g.Children.Add(tt);
            var lv = Fmt.Lvl(J.Str(e, "level"));
            var sq = new Rectangle { Width = 7, Height = 7, Fill = Fmt.LevelBrush(lv), Margin = new Thickness(0, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center, ToolTip = Fmt.LevelLabel[lv] };
            var title = new TextBlock { Text = J.Str(e, "title"), FontSize = 13, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap, ToolTip = J.Str(e, "title") };
            title.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            var t = new DockPanel();
            DockPanel.SetDock(sq, Dock.Left);
            t.Children.Add(sq); t.Children.Add(title);
            Grid.SetColumn(t, 2); g.Children.Add(t);
            var row = new Border { Child = g, Padding = new Thickness(0, 5, 0, 5), BorderThickness = new Thickness(0, first ? 0 : 1, 0, 0) };
            row.SetResourceReference(Border.BorderBrushProperty, "Line2");
            _events.Children.Add(row);
            first = false;
        }
    }

    static FrameworkElement AttnRow(FrameworkElement what, FrameworkElement? risk, FrameworkElement? act)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(risk == null ? 0 : 100) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        if (risk != null) { risk.VerticalAlignment = VerticalAlignment.Top; risk.Margin = new Thickness(0, 4, 12, 0); g.Children.Add(risk); }
        Grid.SetColumn(what, 1); g.Children.Add(what);
        if (act != null) { act.Margin = new Thickness(12, 2, 0, 0); act.VerticalAlignment = VerticalAlignment.Top; Grid.SetColumn(act, 2); g.Children.Add(act); }
        var b = new Border { Child = g, Padding = new Thickness(0, 10, 0, 10), BorderThickness = new Thickness(0, 0, 0, 1) };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        return b;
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
            _streak.SetResourceReference(Border.BorderBrushProperty, "Line");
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
                rot.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(4.5)) { RepeatBehavior = RepeatBehavior.Forever });
                var ease = new SineEase { EasingMode = EasingMode.EaseInOut };
                _flameScale.BeginAnimation(ScaleTransform.ScaleXProperty, new DoubleAnimation(1, 0.97, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
                _flameScale.BeginAnimation(ScaleTransform.ScaleYProperty, new DoubleAnimation(1, 1.05, TimeSpan.FromSeconds(1.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = ease });
            }
        }
        else
        {
            _glow.BlurRadius = 22;
            _streak.BorderBrush = new SolidColorBrush(gc);
            if (motion)
                _glow.BeginAnimation(DropShadowEffect.OpacityProperty, new DoubleAnimation(0.35, 0.85, TimeSpan.FromSeconds(3.6)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } });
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
