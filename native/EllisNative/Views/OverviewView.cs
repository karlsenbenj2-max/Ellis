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
/// Home: one card with the state of the protection and the main buttons, what needs attention, a list of how things stand (real-time
/// protection, last scan, security score, quarantine, daily check), each line leading to its page, and what happened last.
/// Drawn only while it is the open page, as in app.js.
/// </summary>
public sealed class OverviewView : ViewBase
{
    public override string Key => "overview";

    // the state
    readonly Orb _orb = new();
    readonly TextBlock _readout, _status, _sub;
    // the daily check
    readonly FrameworkElement _streak;
    readonly WPath _flO, _flI;
    readonly TextBlock _streakText, _streakWarn;
    // the other lines
    readonly TextBlock _rt, _rtN, _last, _lastWhen, _scoreN, _scoreWhen, _quarN, _quarText;
    readonly Button _rtTile, _lastTile, _quarTile;
    readonly StackPanel _attn, _attnPart;
    readonly Button _actOn, _actPc, _actMore, _actScan, _actCheck, _actDaily, _actWeekly;
    readonly WrapPanel _more;
    readonly Button _why;
    readonly StackPanel _whyRows, _whyBox;
    bool _whyOpen;
    readonly StackPanel _events;

    static TextBlock Small(string text = "") { var t = Ui.T(text, "Hint"); t.Margin = default; return t; }

    public OverviewView()
    {
        // ================================================================ the state and the actions
        _readout = Ui.T("Checking…", "H2");
        Ui.Live(_readout, urgent: true);                    // (protection that goes off is worth an interruption)
        _status = Ui.T("", "Body");
        _sub = Ui.T("Loading…", "Body", brush: "Ink2");
        var words = Ui.Stack(_readout, _status, _sub);
        words.VerticalAlignment = VerticalAlignment.Center;

        _actOn = Act("Turn on protection", () => _ = Actions.SetRealtime(true), "BtnPrimary");
        _actPc = Act(CheckPc, () => _ = Actions.CheckMyPc(), "BtnPrimary");
        _actMore = Act("More checks", () => ShowMore(_more!.Visibility != Visibility.Visible));
        _actScan = Act("Threat scan", () => Actions.AskScan("threat"));
        _actCheck = Act("System check", () => { S.Go("check"); Actions.RunCheck("all"); });
        _actDaily = Act("Daily check", () => OpenRoutine("daily"));
        _actWeekly = Act("Weekly check", () => OpenRoutine("weekly"));
        var actions = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetName(actions, "Actions");
        foreach (var b in new[] { _actOn, _actPc, _actMore }) { b.Margin = new Thickness(8, 4, 0, 4); actions.Children.Add(b); }
        _more = new WrapPanel { Margin = new Thickness(0, 12, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        System.Windows.Automation.AutomationProperties.SetName(_more, "More checks");
        foreach (var b in new[] { _actScan, _actCheck, _actDaily, _actWeekly }) { b.Margin = new Thickness(8, 4, 0, 4); _more.Children.Add(b); }
        ShowMore(false);
        var hero = new DockPanel();
        DockPanel.SetDock(_orb, Dock.Left);
        _orb.Margin = new Thickness(0, 0, 20, 0);
        DockPanel.SetDock(_more, Dock.Bottom);
        DockPanel.SetDock(actions, Dock.Right);
        hero.Children.Add(_more); hero.Children.Add(_orb); hero.Children.Add(actions); hero.Children.Add(words);
        // with little room (a small window, large text) the buttons go below the words
        hero.SizeChanged += (_, e) =>
        {
            bool narrow = e.NewSize.Width < 620;
            var side = narrow ? Dock.Bottom : Dock.Right;
            if (DockPanel.GetDock(actions) == side) return;
            hero.Children.Remove(actions);
            DockPanel.SetDock(actions, side);
            hero.Children.Insert(narrow ? 1 : 2, actions);
            actions.Margin = new Thickness(narrow ? -8 : 0, narrow ? 12 : 0, 0, 0);
            _more.HorizontalAlignment = narrow ? HorizontalAlignment.Left : HorizontalAlignment.Right;
            _more.Margin = new Thickness(narrow ? -8 : 0, narrow ? 0 : 12, 0, 0);
        };

        // ================================================================ what needs attention
        _attn = new StackPanel();
        _attnPart = Ui.Stack(Ui.HSec("Needs attention", new Thickness(0, 24, 0, 8)), Ui.Card(_attn, new Thickness(0)));

        // ================================================================ how things stand
        _rtN = Ui.T("", "Body", wrap: false); _rt = Small();
        _rtTile = Ui.LineButton("\uEA18", "Real-time protection", _rt, _rtN, () => S.Go("realtime"));
        _lastWhen = Ui.T("", "Body", wrap: false); _last = Small();
        _last.MaxHeight = 32; _last.TextTrimming = TextTrimming.CharacterEllipsis;
        _lastTile = Ui.LineButton("\uE721", "Last scan", _last, _lastWhen, () => S.Go("scan"));
        _quarN = Ui.Even(Ui.T("", "Body", wrap: false)); _quarText = Small();
        _quarTile = Ui.LineButton("\uE7B8", "Quarantine", _quarText, _quarN, () => S.Go("quarantine"));

        _scoreN = Ui.Even(Ui.T("", "Body", wrap: false));
        _scoreN.VerticalAlignment = VerticalAlignment.Center;
        _scoreWhen = Small();
        _why = Ui.Btn("What lowers it?", () => { _whyOpen = !_whyOpen; RenderWhy(); if (_whyOpen) Feel.Enter(_whyBox!, 0, -8); });
        _why.Margin = new Thickness(16, 0, 0, 0);
        var points = new StackPanel { Orientation = Orientation.Horizontal };
        points.Children.Add(_scoreN); points.Children.Add(_why);
        var score = new Border { Child = Ui.Line(Ui.Icon("\uE9D9", 20, "Ink"), "Security score", _scoreWhen, points), Padding = new Thickness(16, 12, 16, 12) };
        _whyRows = new StackPanel();
        _whyBox = Ui.Stack(_whyRows);
        _whyBox.Margin = new Thickness(36, 0, 0, 0);
        _whyBox.Visibility = Visibility.Collapsed;

        _flO = new WPath { Data = Geometry.Parse("M8 .8C9.2 4 13.6 6.4 14.2 11.2C14.8 15.9 11.8 19.2 8 19.2C4.2 19.2 1.2 16.4 1.6 12.4C1.9 9.6 3.6 8 4.6 6.6C4.9 8.6 5.8 9.6 6.8 9.9C6.2 6.6 6.6 3.4 8 .8Z") };
        _flI = new WPath { Data = Geometry.Parse("M8.2 9.4C9.4 11.4 11 12.6 11 15C11 17 9.6 18.2 8 18.2C6.4 18.2 5 17 5 15.2C5 13.6 6 12.6 6.8 12C7 13 7.4 13.6 8 13.8C7.8 12.2 7.8 10.8 8.2 9.4Z") };
        var canvas = new Canvas { Width = 16, Height = 20 };
        canvas.Children.Add(_flO); canvas.Children.Add(_flI);
        _streakText = Ui.T("", "Body", wrap: false);
        _streakWarn = Small();
        _streakWarn.SetResourceReference(TextBlock.ForegroundProperty, "High");
        _streak = new Border { Child = Ui.Line(new Viewbox { Child = canvas, Width = 16, Height = 20, Margin = new Thickness(2, 0, 0, 0) }, "Daily check", _streakWarn, _streakText), Padding = new Thickness(16, 12, 16, 12), Visibility = Visibility.Collapsed };
        var stand = Ui.Lines(_rtTile, _lastTile, Ui.Stack(score, _whyBox), _quarTile, _streak);

        // ================================================================ what happened last
        _events = new StackPanel();
        var log = Ui.Link("Open the event log", () => { RealtimeView.WantLog = true; S.Go("realtime"); });
        log.VerticalAlignment = VerticalAlignment.Bottom;
        var lastHead = new DockPanel { Margin = new Thickness(0, 24, 0, 8) };
        DockPanel.SetDock(log, Dock.Right);
        lastHead.Children.Add(log); lastHead.Children.Add(Ui.HSec("Recent activity", new Thickness(0)));

        var all = Ui.Stack(Ui.Card(hero, new Thickness(20, 16, 20, 16)), _attnPart, Ui.HSec("Security at a glance", new Thickness(0, 24, 0, 8)), stand, lastHead, Ui.Card(_events, new Thickness(0)));
        all.Margin = new Thickness(24, 0, 24, 24);
        var page = new StackPanel();
        page.Children.Add(Header("Home", null));
        page.Children.Add(Wide(all));
        Content = Scroller(page);

        S.EventArrived += ev =>
        {
            // the daily / weekly runs and the threat lists change what Home shows (Settings handles the events)
            var t = J.Str(ev, "type");
            if (t is "daily" or "weekly" or "intel_state") S.Mark("overview");
        };
        Actions.ItemsChanged += () => S.Mark("overview");
    }

    static Button Act(string text, Action click, string style = "Btn")
    {
        var b = Ui.Btn(text, click, style);
        ToolTipService.SetShowOnDisabled(b, true);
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
            var pts = Ui.Even(Ui.T("−" + Fmt.Plural(J.Long(x, "points"), "point"), "Body", brush: "Ink2", wrap: false));
            pts.VerticalAlignment = VerticalAlignment.Top;
            g.Children.Add(pts);
            var text = new StackPanel();
            text.Children.Add(Ui.T(J.Str(x, "title"), "Body"));
            if (J.Str(x, "fix") is { Length: > 0 } fix) text.Children.Add(Small(fix));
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
            var line = Ui.CardRow(g, false);
            line.Padding = new Thickness(0, 12, 16, 12);
            _whyRows.Children.Add(line);
        }
        var end = Ui.CardRow(Small("The score counts Windows' security settings, not the files on this PC. It is worked out anew by each system check, so check again after a change."), false);
        end.Padding = new Thickness(0, 12, 16, 12);
        _whyRows.Children.Add(end);
    }

    /// <summary>The single checks, for who wants just one of them.</summary>
    void ShowMore(bool on)
    {
        _more.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        _actMore.Content = on ? "Fewer checks" : "More checks";
        if (on) Feel.Enter(_more, 0, -4);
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
        bool lost = S.Lost && !S.EngineGone;            // then what was last heard is not known to be true any more
        // the big words say the state; this line only what is to add to them
        _status.Text = prot.state is "protected" or "checking" ? ""
            : S.EngineGone ? Store.GoneText
            : lost ? prot.problems[0]
            : !on ? "New downloads, start-up changes and pasted commands are not being checked."
            : defOff ? "No antivirus is active."
            : prot.problems.FirstOrDefault() is { Length: > 0 } p0 ? p0 : "Real-time protection needs attention.";
        _status.Visibility = _status.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        var run = S.Daily ?? J.Obj(st, "daily");
        bool routine = J.Bool(run, "running");
        _sub.Text = routine && J.Long(run, "step") > 0 && J.Str(run, "name") != "" ? "Checking this PC, step " + J.Long(run, "step") + " of " + J.Long(run, "steps") + ": " + J.Str(run, "name") + "." : S.Scanning ? "A scan is running. " + AvLine(st) : S.Checking ? "A system check is running. " + AvLine(st) : AvLine(st);

        double? sc = J.Num(st, "score");
        int? score = sc == null ? null : (int)Math.Round(sc.Value, MidpointRounding.AwayFromZero);
        _scoreN.Text = score == null ? "" : Fmt.Num(score.Value) + " of 100, " + (score >= 80 ? "good" : score >= 60 ? "fair" : "low");
        _scoreN.Visibility = score == null ? Visibility.Collapsed : Visibility.Visible;
        var lc = J.Obj(st, "last_check");
        var when = lc?["when"];
        _scoreWhen.Text = score == null ? "How well Windows is set up against attacks. A system check works it out."
            : "How well Windows is set up against attacks. " + (when != null && !string.IsNullOrEmpty(J.Str(lc, "when")) ? "Checked " + Fmt.When(when) + "." : "From the last system check.");

        RenderWhy();

        var mode = S.ShieldMode();
        _orb.Set(mode, routine || S.Scanning || S.Checking);
        Ui.Say(_readout, lost ? "Ellis is not answering" : Store.ShieldWords[mode]);

        // needs attention
        var items = _items = AttentionItems(st);
        var now = string.Join("\n", items.Select(x => x.Level + "\t" + x.Text + "\t" + x.Sub + "\t" + x.Act));
        if (now != _attnShown || _attn.Children.Count == 0) RenderAttention(items);
        _attnShown = now;
        _attnPart.Visibility = items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        RenderStreak();

        // real-time protection, last scan, quarantine
        _rtN.Text = lost ? "Not known" : S.EngineGone || !on ? "Off" : prot.state == "protected" ? "On" : prot.state == "checking" ? "" : "On, with a problem";
        _rt.Text = lost ? "Ellis is not answering. Before that it was " + (on ? "on." : "off.")
            : !on ? "Nothing is being watched."
            : prot.state == "partial" && !prot.problems.All(p => p.Contains("antivirus")) ? "Not everything is being checked. Needs attention, above, says why."
            : "New downloads, programs that start and start-up entries are checked.";
        var ls = J.Obj(st, "last_scan");
        var lbl = J.Str(ls, "label");
        var said = ls == null ? "Nothing on this PC has been scanned." : (string.IsNullOrEmpty(lbl) ? "" : lbl + ": ") + Fmt.LastScanText(ls);
        _lastWhen.Text = S.Scanning ? "Running now" : ls == null ? "Never" : Sentence(Fmt.When(ls["when"]));
        _last.Text = said;
        _last.ToolTip = said;
        long kept = J.Long(st, "quarantine_count");
        _quarN.Text = Fmt.Plural(kept, "item");
        _quarText.Text = "Files that Ellis has locked away. They cannot run.";
        // a screen reader says the name of a button and not what stands in it
        System.Windows.Automation.AutomationProperties.SetName(_lastTile, "Last scan: " + _lastWhen.Text.TrimEnd('.') + ". " + said);
        System.Windows.Automation.AutomationProperties.SetName(_quarTile, "Quarantine: " + _quarN.Text + ". " + _quarText.Text);
        System.Windows.Automation.AutomationProperties.SetName(_rtTile, "Real-time protection" + (_rtN.Text == "" ? "" : ": " + _rtN.Text) + ". " + _rt.Text);

        _actOn.Visibility = mode == "off" && !S.EngineGone ? Visibility.Visible : Visibility.Collapsed;
        _actPc.Style = Ui.S(_actOn.Visibility == Visibility.Visible ? "Btn" : "BtnPrimary");
        _actPc.Content = S.Scanning || S.Checking ? "See progress" : CheckPc;
        _actPc.IsEnabled = S.Scanning || S.Checking || !(routine || J.Bool(S.Weekly ?? J.Obj(st, "weekly"), "running")) && !S.EngineGone;
        _actScan.IsEnabled = !S.Scanning;
        _actCheck.IsEnabled = !S.Checking;

        // recent activity
        _events.Children.Clear();
        var evs = S.Events.Skip(Math.Max(0, S.Events.Count - 5)).Reverse().ToList();
        if (evs.Count == 0)
            _events.Children.Add(Ui.CardRow(Ui.T(on ? "Nothing yet. Events appear here as they happen." : "Nothing yet.", "Body", brush: "Ink2"), true));
        foreach (var e in evs)
        {
            var full = Fmt.TimeOf(e["time"]);
            var shortT = Regex.IsMatch(full, @"^\d{1,2}:\d{2}") ? full[..Math.Min(5, full.Length)] : string.Join(" ", full.Split(' ').Take(2));
            var lv = Fmt.Lvl(J.Str(e, "level"));
            var title = Ui.T(J.Str(e, "title"), "Body", wrap: false);
            title.ToolTip = title.Text;
            System.Windows.Automation.AutomationProperties.SetName(title, Fmt.Label(lv) + ". " + title.Text);        // (the sign is silent)
            var time = Ui.Even(Ui.T(shortT, "Body", brush: "Ink2", wrap: false));
            time.ToolTip = full;
            var sign = Ui.LevelSign(lv);
            sign.ToolTip = Fmt.LevelLabel[lv];
            var row = Ui.CardRow(Ui.Line(sign, title, time), _events.Children.Count == 0);
            row.Padding = new Thickness(16, 9, 16, 9);
            _events.Children.Add(row);
        }
    }

    List<Attn> _items = new();
    string _attnShown = "";

    /// <summary>Only when something in the list is different: Home is drawn often, and a button that is made anew loses the focus.</summary>
    void RenderAttention(List<Attn> items)
    {
        using var keep = Ui.KeepKeyboard(_attn);
        _attn.Children.Clear();
        if (items.Count == 0)
        {
            _attn.Children.Add(Ui.CardRow(Ui.T("Nothing needs attention.", "Body", brush: "Ink2"), true));
        }
        for (int i = 0; i < items.Count; i++)
        {
            var (it, n) = (items[i], i);
            var what = new StackPanel();
            var head = Ui.T(it.Text, "Body");
            System.Windows.Automation.AutomationProperties.SetName(head, Fmt.Label(it.Level) + ". " + it.Text);        // (the sign is silent)
            what.Children.Add(head);
            if (!string.IsNullOrEmpty(it.Sub)) what.Children.Add(Small(it.Sub));
            var b = Ui.Btn(it.Act, () => { if (n < _items.Count) _items[n].Fn(); }, "BtnSmall");       // (what it does now, not what it did when it was made)
            System.Windows.Automation.AutomationProperties.SetHelpText(b, it.Text);
            var sign = Ui.LevelSign(it.Level, 20);
            sign.ToolTip = Fmt.Label(it.Level);
            _attn.Children.Add(Ui.CardRow(Ui.Line(sign, what, b), i == 0));
        }
    }

    static string Sentence(string s) => s.Length == 0 ? s : char.ToUpper(s[0], CultureInfo.InvariantCulture) + s[1..];

    // ================================================================= renderStreak / syncRoutineButtons

    /// <summary>The flame's colours: they change with the length of the streak.</summary>
    static readonly Dictionary<string, (string o, string i)> Tiers = new()
    {
        [""] = ("#ef6a2b", "#ffbf47"), ["orange"] = ("#ef6a2b", "#ffbf47"), ["red"] = ("#e0352b", "#ff9a62"), ["purple"] = ("#8b4ff0", "#d6bdff"), ["ellis"] = ("#d06a4b", "#f6c2a8"),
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
        _streakText.Text = n > 0 ? "Done " + n + (n == 1 ? " day" : " days") + " in a row" + (cold ? ", not yet today" : "") : "No streak right now";
        _streakWarn.Text = string.Join(" ", warn);
        _streakWarn.Visibility = warn.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        _flO.Fill = new SolidColorBrush(C(Tiers[tier].o)) { Opacity = cold ? 0.5 : 1 };
        _flI.Fill = new SolidColorBrush(C(Tiers[tier].i)) { Opacity = cold ? 0.5 : 1 };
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
