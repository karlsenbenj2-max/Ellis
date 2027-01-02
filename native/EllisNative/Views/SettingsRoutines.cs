// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>The weekly check, its time zone and its reminder, and what Check my PC on Home reports.</summary>
public sealed partial class SettingsView
{
    static readonly (string name, string sub)[] WeeklySteps =
    {
        ("Update threat lists", "needs the abuse.ch key"),
        ("Create a restore point", "Windows asks for administrator permission"),
        ("Clean temporary files", "only old files that aren't in use"),
        ("Full scan", "every internal and USB drive, the longest step"),
        ("System check", "start-up entries, Windows protection, connections"),
        ("Check for app updates", "only checks (accepts the terms of winget's sources for you): installing stays your choice"),
    };
    static readonly string[] WeeklyNames = { "Threat list update", "Restore point", "Temporary files clean-up", "Full scan", "System check", "App update check" };
    const int RunsShown = 7;

    Border _weeklyRow = null!, _tzRow = null!;
    Button _weeklyBtn = null!;
    TextBlock _weeklyStatus = null!, _tzNow = null!;
    StackPanel _weeklyHist = null!;
    ComboBox _tz = null!;
    bool _weeklyAll;
    readonly DispatcherTimer _lockTimer = new();

    // ================================================================= build

    /// <summary>The time zone of the weekly check and its reminder.</summary>
    void BuildWeek(StackPanel f)
    {
        _tz = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch, MaxDropDownHeight = 360 };
        AutomationProperties.SetName(_tz, "Time zone for the weekly check");
        _tz.SelectionChanged += (_, _) =>
        {
            if (_sync || _tz.SelectedItem is not ComboBoxItem it) return;
            Pending.Stage("time_zone", (string)it.Tag);
            RenderTzNow();
        };
        _tzNow = Hint("");
        var tzCtl = new StackPanel();
        tzCtl.Children.Add(_tz);
        tzCtl.Children.Add(_tzNow);
        _tzRow = Row(f, "Time zone for the weekly check", new[]
        {
            "The week of the weekly check runs from Monday 12:00 am to Sunday 11:59 pm in this time zone. Automatic follows the time zone Windows is set to.",
        }, tzCtl);

        Row(f, "Remind me to do the weekly check", new[]
        {
            "Home shows a reminder, with the date of the last one, when this week's check hasn't been done. While Ellis runs in the background it also sends one Windows notification a day, between 9:00 and 22:00 in your time zone.",
        }, Chk("check_reminders", "Remind me to do the weekly check"));

        _lockTimer.Tick += LockTick;
    }

    void BuildWeekly()
    {
        var f = Section("Weekly check");
        var ctl = new StackPanel();
        _weeklyBtn = Ui.Btn("Run weekly check", RunWeekly, "BtnPrimary");
        _weeklyBtn.HorizontalAlignment = HorizontalAlignment.Left;
        ToolTipService.SetShowOnDisabled(_weeklyBtn, true);
        ctl.Children.Add(_weeklyBtn);
        _weeklyStatus = Status();
        _weeklyStatus.Margin = new Thickness(0, 8, 0, 8);
        ctl.Children.Add(_weeklyStatus);
        var steps = new StackPanel { Margin = new Thickness(0, 2, 0, 6) };
        int i = 0;
        foreach (var (name, sub) in WeeklySteps)
        {
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 2, 0, 2) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            t.Inlines.Add(new Run((++i) + ".  " + name));
            t.Inlines.Add(Colored("  " + sub, "Ink2"));
            steps.Children.Add(t);
        }
        ctl.Children.Add(steps);
        _weeklyHist = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        ctl.Children.Add(_weeklyHist);
        _weeklyRow = WideRow(f, "Run weekly check", new[]
        {
            "A deeper once-a-week routine in one button: a full scan of every internal and USB drive, a restore point, a clean-up and the system check. Start it when the PC can stay on for a while. You can keep using it, and every run is recorded.",
            "Once a week: after a finished run the button opens again on Monday at 12:00 am. For a look in between, press Check my PC on Home as often as you like.",
        }, ctl);
        BuildWeek(f);
    }

    // ================================================================= from Home

    void OpenWeekly()
    {
        S.Go("settings");
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => ScrollToCenter(_weeklyRow)));
        RunWeekly();
    }

    void ScrollToCenter(FrameworkElement row)
    {
        OpenTabOf(row);
        try
        {
            _scroll.UpdateLayout();
            if (_scroll.Content is not Visual content || !row.IsVisible) return;
            var y = row.TransformToAncestor(content).Transform(new Point(0, 0)).Y;
            _scroll.ScrollToVerticalOffset(Math.Max(0, y - (_scroll.ViewportHeight - row.ActualHeight) / 2));
        }
        catch (InvalidOperationException) { row.BringIntoView(); }
    }

    // ================================================================= Check my PC

    JsonObject WeeklyNow() => S.Weekly ?? J.Obj(S.State, "weekly") ?? new JsonObject();

    static string SavedStr(string k)
    {
        var v = Pending.Saved(k);
        return v is JsonValue jv && jv.TryGetValue(out string? str) ? str ?? "" : v?.ToJsonString() ?? "";
    }

    static FrameworkElement Bullets(IEnumerable<string> items)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        foreach (var t in items) sp.Children.Add(Ui.T("•  " + t, "Body"));
        return sp;
    }

    void OnPc(JsonObject ev)
    {
        var state = J.Str(ev, "state");
        var d = (JsonObject)((ev["status"] as JsonObject) ?? S.Pc ?? new JsonObject()).DeepClone();
        if (state == "running")
        {
            d["running"] = true;
            d["step"] = ev["step"]?.DeepClone();
            d["steps"] = ev["steps"]?.DeepClone();
            d["name"] = ev["name"]?.DeepClone();
        }
        S.Pc = d;
        if (state == "done")
        {
            d["running"] = false;
            var l = J.Obj(ev, "last") ?? new JsonObject();
            var lines = string.Join(" · ", J.Arr(l, "lines").Select(x => x?.ToString() ?? ""));
            if (J.Bool(l, "problems")) S.Notice("high", "PC check: " + lines);
            else S.Notice("info", "PC check finished: " + (lines != "" ? lines : "nothing to report") + ".");
        }
        RenderWeekly();
        S.Mark("overview");
    }

    // ================================================================= weekly

    async void RunWeekly()
    {
        var d = S.Pc ?? new JsonObject();
        var w = S.Weekly ?? new JsonObject();
        if (J.Bool(w, "running") || J.Bool(d, "running")) return;
        if (J.Bool(w, "locked"))
        {
            S.Notice("info", "This week's weekly check is done. The next one opens on Monday at 12:00 am (" + InText(J.Str(w, "next_open")) + ").");
            return;
        }
        var ok = await Ui.Confirm("Run the weekly check now?", new object?[]
        {
            "These run one after the other:",
            Bullets(WeeklyNames),
            "Windows asks for administrator permission to make the restore point. If you say no, everything else still runs.",
            "The clean-up only deletes temporary files that are at least a day old and not in use. Documents, pictures and other personal files there stay for 30 days. Nothing in your own folders is touched.",
            Ui.P("The full scan checks every internal and USB drive, so this can take an hour or more. It runs at low priority, so you can keep using the PC.", "Ink3"),
        }, "Start weekly check", focusCancel: true);
        if (!ok) return;
        var r = await S.Call("weekly_run_now");
        if (J.Bool(r, "locked")) { S.Notice("info", J.ErrText(r)); await S.RefreshState(); RenderWeekly(); S.Mark("overview"); return; }
        if (J.IsErr(r)) { S.Notice("medium", "Could not start the weekly check: " + J.ErrText(r)); return; }
        var nw = (JsonObject)(S.Weekly ?? new JsonObject()).DeepClone();
        nw["running"] = true;
        nw["step"] = 0;
        S.Weekly = nw;
        RenderWeekly();
        S.Mark("overview");
    }

    void RenderWeekly()
    {
        if (S.State == null) return;
        var w = WeeklyNow();
        SyncRoutineButtons();
        var t = _weeklyStatus;
        t.Inlines.Clear();
        var last = J.Obj(w, "last");
        if (J.Bool(w, "running"))
        {
            t.Inlines.Add(ChipInline("warn", "Running"));
            t.Inlines.Add(new Run(" " + (J.Str(w, "name") is { Length: > 0 } nm ? "Step " + Math.Max(1, J.Long(w, "step")) + " of " + Math.Max(1, J.Long(w, "steps")) + ": " + nm + "…" : "Starting…")));
        }
        else if (J.Bool(w, "locked"))
        {
            t.Inlines.Add(ChipInline("ok", "Done this week"));
            t.Inlines.Add(new Run(" Next weekly check from Monday 12:00 am (" + InText(J.Str(w, "next_open")) + ")."));
        }
        else if (last != null && !J.Bool(w, "due"))
        {
            t.Inlines.Add(ChipInline("ok", "Done this week"));
            t.Inlines.Add(new Run(" Last run " + Actions.LastDate(J.Str(last, "when")) + "."));
        }
        else
        {
            t.Inlines.Add(ChipInline("warn", "Due"));
            t.Inlines.Add(new Run(" " + (last != null ? "Last run " + Actions.LastDate(J.Str(last, "when")) + "." : "Not run yet.")));
        }
        RenderRunHist(_weeklyHist, w, _weeklyAll, () => { _weeklyAll = !_weeklyAll; RenderWeekly(); });
    }

    void OnWeekly(JsonObject ev)
    {
        var state = J.Str(ev, "state");
        var w = (JsonObject)((ev["status"] as JsonObject) ?? S.Weekly ?? new JsonObject()).DeepClone();
        if (state == "running")
        {
            w["running"] = true;
            w["step"] = ev["step"]?.DeepClone();
            w["steps"] = ev["steps"]?.DeepClone();
            w["name"] = ev["name"]?.DeepClone();
        }
        S.Weekly = w;
        if (state == "done")
        {
            w["running"] = false;
            var l = J.Obj(ev, "last") ?? new JsonObject();
            var lines = string.Join(" · ", J.Arr(l, "lines").Select(x => x?.ToString() ?? ""));
            if (J.Bool(l, "problems")) S.Notice("high", "Weekly check: " + lines);
            else S.Notice("info", "Weekly check finished: " + (lines != "" ? lines : "nothing to report") + ".");
        }
        RenderWeekly();
        ScheduleLockTick();
        S.Mark("overview");
    }

    /// <summary>syncRoutineButtons(): off while anything runs, or until the next week opens.</summary>
    void SyncRoutineButtons()
    {
        var d = S.Pc ?? J.Obj(S.State, "pc");
        var w = WeeklyNow();
        bool busy = J.Bool(d, "running") || J.Bool(w, "running") || S.Scanning || S.Checking;
        bool wl = J.Bool(w, "locked") && !J.Bool(w, "running");
        _weeklyBtn.IsEnabled = !(busy || wl);
        _weeklyBtn.ToolTip = wl ? "This week's weekly check is done. It opens again on Monday at 12:00 am (" + InText(J.Str(w, "next_open")) + ")." : null;
    }

    /// <summary>renderRunHist(): "Record · N runs kept", the last 7 runs (or all), "Show all N" / "Show fewer".</summary>
    static void RenderRunHist(StackPanel box, JsonObject d, bool all, Action toggle)
    {
        box.Children.Clear();
        var hist = J.Arr(d, "history").OfType<JsonObject>().ToList();
        if (hist.Count == 0) { box.Children.Add(Hint("No runs recorded yet.")); return; }
        var shown = all ? hist : hist.Take(RunsShown).ToList();
        long total = J.Long(d, "total");
        var head = Ui.T("Record" + (total > 0 ? " · " + total + " run" + (total == 1 ? "" : "s") + " kept" : ""), null, 12, "Ink3");
        head.FontWeight = FontWeights.SemiBold;
        head.Margin = new Thickness(0, 4, 0, 4);
        box.Children.Add(head);
        var list = new Border { BorderThickness = new Thickness(0, 1, 0, 0) };
        list.SetResourceReference(Border.BorderBrushProperty, "Line");
        var sp = new StackPanel();
        foreach (var r in shown)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(124) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var when = Ui.Even(Ui.T(DayTime(r["when"], true), size: 12, wrap: false));
            when.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            g.Children.Add(when);
            var lines = string.Join(" · ", J.Arr(r, "lines").Select(x => x?.ToString() ?? ""));
            var what = Ui.T(lines != "" ? lines : "nothing to report", null, 12, J.Bool(r, "problems") ? "High" : "Ink2");
            what.Margin = new Thickness(10, 0, 10, 0);
            Grid.SetColumn(what, 1);
            g.Children.Add(what);
            var took = Ui.Even(Ui.T(Secs(J.Num(r, "seconds") ?? 0), size: 12, wrap: false));
            took.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            Grid.SetColumn(took, 2);
            g.Children.Add(took);
            var row = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 5, 0, 5), Child = g };
            row.SetResourceReference(Border.BorderBrushProperty, "Line");
            sp.Children.Add(row);
        }
        list.Child = sp;
        box.Children.Add(list);
        if (hist.Count > RunsShown)
        {
            var more = Ui.Link(all ? "Show fewer" : "Show all " + hist.Count, toggle);
            more.HorizontalAlignment = HorizontalAlignment.Left;
            more.Margin = new Thickness(0, 4, 0, 0);
            box.Children.Add(more);
        }
    }

    // ================================================================= lock tick

    /// <summary>scheduleLockTick(): keeps "opens in …" current and unlocks the button on Monday at 12:00 am. One
    /// timer, at most once a minute, and only while the check is locked.</summary>
    void ScheduleLockTick()
    {
        _lockTimer.Stop();
        var opens = new[] { S.Weekly }
            .Where(x => J.Bool(x, "locked"))
            .Select(x => Fmt.ToDate(J.Str(x, "next_open")))
            .Where(x => x != null).Select(x => x!.Value).ToList();
        if (opens.Count == 0) return;
        _lockFirst = opens.Min();
        double ms = Math.Max(1000, Math.Min((_lockFirst - DateTime.Now).TotalMilliseconds + 1500, 60000));
        _lockTimer.Interval = TimeSpan.FromMilliseconds(ms);
        _lockTimer.Start();
    }
    DateTime _lockFirst;

    async void LockTick(object? sender, EventArgs e)
    {
        _lockTimer.Stop();
        if (DateTime.Now >= _lockFirst) await S.RefreshState();     // RefreshState schedules the next tick
        else ScheduleLockTick();
        RenderWeekly();
        S.Mark("overview");
    }

    // ================================================================= time zone

    string _zoneSig = "";

    async Task RenderTz()
    {
        await Pending.LoadZones();
        if (S.State == null) return;
        var tz = J.Obj(S.State, "tz");
        var win = J.Str(tz, "windows_display");
        var auto = "Automatic: " + (win != "" ? win : "Windows' time zone");
        bool blank = SavedStr("time_zone") == "";
        var zones = Pending.Zones;
        var sig = auto + "|" + (blank ? 1 : 0) + "|" + zones.Count;
        bool was = _sync;
        _sync = true;
        try
        {
            if (sig != _zoneSig)
            {
                _zoneSig = sig;
                _tz.Items.Clear();
                if (blank) _tz.Items.Add(new ComboBoxItem { Content = "Not chosen yet", Tag = "", IsEnabled = false });
                _tz.Items.Add(new ComboBoxItem { Content = auto, Tag = "auto" });
                foreach (var z in zones) _tz.Items.Add(new ComboBoxItem { Content = J.Str(z, "display"), Tag = J.Str(z, "key") });
            }
            if (!_tz.IsKeyboardFocusWithin && !_tz.IsDropDownOpen) SelectTag(_tz, Pending.CurStr("time_zone"));
        }
        finally { _sync = was; }
        RenderTzNow();
    }

    void RenderTzNow()
    {
        if (_tzNow == null || S.State == null) return;
        var tz = J.Obj(S.State, "tz");
        var v = Pending.CurStr("time_zone");
        _tzNow.Text = Pending.Items.ContainsKey("time_zone") ? "Applies when you press Apply changes."
            : v != "" ? "In use: " + J.Str(tz, "display") + "."
            : "Not chosen yet, so the weekly check follows Windows: " + J.Str(tz, "windows_display") + ".";
    }

    // ================================================================= formatting (fmtDayTime, fmtSecs, inText)

    static bool IsFalse(JsonObject? o, string k) => o?[k] is JsonValue v && v.TryGetValue(out bool b) && !b;

    static readonly CultureInfo GB = CultureInfo.GetCultureInfo("en-GB");

    /// <summary>fmtDayTime(): "today at 14:05" (short: "Today 14:05"), "yesterday …", a weekday this week, else "5 Dec".</summary>
    static string DayTime(JsonNode? v, bool shortForm)
    {
        var d0 = Fmt.ToDate(v);
        if (d0 == null) return "";
        var d = d0.Value;
        var today = DateTime.Today;
        int diff = (int)Math.Round((today - d.Date).TotalDays);
        var t = d.ToString("HH:mm", GB);
        string dayTxt = diff == 0 ? "Today" : diff == 1 ? "Yesterday"
            : diff < 7 ? d.ToString("dddd", GB)
            : d.Day + " " + Fmt.MonthName(d.Month) + (d.Year == today.Year ? "" : " " + d.Year);
        return shortForm ? dayTxt + " " + t : dayTxt.ToLowerInvariant() + " at " + t;
    }

    static string Secs(double n) => n < 60 ? Fmt.Num(n) + " s" : Math.Round(n / 60) + " min";

    /// <summary>"in 5 h 20 min", "in 12 min", "in 3 days", or "now".</summary>
    static string InText(string? iso)
    {
        var d = Fmt.ToDate(iso);
        if (d == null) return "now";
        var ms = (d.Value - DateTime.Now).TotalMilliseconds;
        if (!(ms > 0)) return "now";
        long m = (long)Math.Ceiling(ms / 60000);
        if (m < 60) return "in " + m + " min";
        if (m < 48 * 60) return "in " + (m / 60) + " h " + (m % 60) + " min";
        return "in " + Math.Round(m / 1440.0) + " days";
    }
}
