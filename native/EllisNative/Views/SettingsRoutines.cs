// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>Daily check, weekly check, streak notices, time zone and reminders (app.js setupDaily … onDaily).</summary>
public sealed partial class SettingsView
{
    static readonly (string key, string name, string sub)[] DailyTasks =
    {
        ("intel", "Update threat lists", "needs the abuse.ch key below"),
        ("threat", "Threat scan", "running programs, start-up items, then your usual folders"),
        ("quick", "Quick scan", "Downloads, Desktop and start-up folders (skipped when the threat scan is ticked: it covers them)"),
        ("check", "System check", "start-up entries, Windows protection, connections"),
        ("updates", "Check for app updates", "only checks (accepts the terms of winget's sources for you): installing stays your choice"),
    };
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
    static readonly Dictionary<string, string> TierNames = new() { ["orange"] = "orange", ["red"] = "red", ["purple"] = "purple", ["ellis"] = "ember" };
    const int DailyShown = 7;

    Border _dailyRow = null!, _weeklyRow = null!, _tzRow = null!;
    Button _dailyBtn = null!, _weeklyBtn = null!;
    TextBlock _dailyStatus = null!, _weeklyStatus = null!, _tzNow = null!;
    StackPanel _dailyHist = null!, _weeklyHist = null!;
    readonly List<CheckBox> _dailyChecks = new();
    ComboBox _tz = null!;
    bool _dailyAll, _weeklyAll;
    readonly DispatcherTimer _lockTimer = new();

    // ================================================================= build

    void BuildDaily()
    {
        var f = Section("Daily check");
        var ctl = new StackPanel();
        _dailyBtn = Ui.Btn("Run daily check for the day", RunDaily, "BtnPrimary");
        _dailyBtn.HorizontalAlignment = HorizontalAlignment.Left;
        ToolTipService.SetShowOnDisabled(_dailyBtn, true);
        ctl.Children.Add(_dailyBtn);
        _dailyStatus = Status();
        _dailyStatus.Margin = new Thickness(0, 8, 0, 8);
        ctl.Children.Add(_dailyStatus);
        var legend = Ui.T("What it runs", size: 13, weight: FontWeights.SemiBold);
        legend.Margin = new Thickness(0, 4, 0, 6);
        ctl.Children.Add(legend);
        var tasks = new System.Windows.Controls.Primitives.UniformGrid { Columns = 2 };
        ctl.Children.Add(tasks);
        foreach (var (key, name, sub) in DailyTasks)
        {
            var cb = new CheckBox { Content = CheckText(name, sub), Tag = key, Margin = new Thickness(0, 4, 16, 6), HorizontalAlignment = HorizontalAlignment.Left };
            AutomationProperties.SetName(cb, name);
            cb.Checked += (_, _) => DailyTaskChanged(cb);
            cb.Unchecked += (_, _) => DailyTaskChanged(cb);
            _dailyChecks.Add(cb);
            tasks.Children.Add(cb);
        }
        _dailyHist = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        ctl.Children.Add(_dailyHist);
        _dailyRow = WideRow(f, "Run daily check for the day", new[]
        {
            "One button for your daily look-over. It runs what you tick, one after the other, and keeps a record of every run. Threat, quick and full scans never start by themselves.",
            "Once a day: after a finished run the button opens again at 12:00 am. A run counts towards your streak when it finishes every step and includes a scan or the system check.",
        }, ctl);

        _tz = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch, MaxDropDownHeight = 360 };
        AutomationProperties.SetName(_tz, "Time zone for the daily check");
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
        _tzRow = Row(f, "Time zone for the daily check", new[]
        {
            "Ellis uses this time zone only for the daily check and your streak. Your day runs from 12:00 am to 11:59 pm in it, and you get one daily check per day. The weekly check runs from Monday 12:00 am to Sunday 11:59 pm in the same time zone. Automatic follows the time zone Windows is set to.",
            "Changing it can't add a day to your streak: a day you've already checked has to end first.",
        }, tzCtl);

        Row(f, "Remind me to do my checks", new[]
        {
            "Home shows a reminder, with the date of the last one, when today's daily check or this week's weekly check hasn't been done. While Ellis runs in the background it also sends one Windows notification a day for each, between 9:00 and 22:00 in your time zone.",
        }, Chk("check_reminders", "Remind me to do my checks"));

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
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13, Margin = new Thickness(0, 2, 0, 2) };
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
            "A deeper once-a-week routine in one button: a full scan of every internal and USB drive, a restore point and a clean-up on top of the daily checks. Start it when the PC can stay on for a while. You can keep using it, and every run is recorded.",
            "Once a week: after a finished run the button opens again on Monday at 12:00 am.",
        }, ctl);
    }

    void DailyTaskChanged(CheckBox cb)
    {
        if (_sync) return;
        var picked = _dailyChecks.Where(c => c.IsChecked == true).Select(c => (string)c.Tag).ToList();
        if (picked.Count == 0)
        {
            _sync = true;
            cb.IsChecked = true;
            _sync = false;
            S.Notice("medium", "The daily check needs at least one thing to do.");
            return;
        }
        Pending.Stage("daily_tasks", string.Join(",", picked));
    }

    // ================================================================= openRoutine (from Home)

    void OpenRoutine(string kind)
    {
        S.Go("settings");
        var row = kind == "weekly" ? _weeklyRow : _dailyRow;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => ScrollToCenter(row)));
        if (kind == "weekly") RunWeekly(); else RunDaily();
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

    /// <summary>Scrolls to the time zone row and focuses the list (Home's "Choose" link).</summary>
    public void FocusTimeZone()
    {
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() => { ScrollToCenter(_tzRow); _tz.Focus(); }));
    }

    // ================================================================= daily

    JsonObject DailyNow() => S.Daily ?? J.Obj(S.State, "daily") ?? new JsonObject();
    JsonObject WeeklyNow() => S.Weekly ?? J.Obj(S.State, "weekly") ?? new JsonObject();

    static string SavedStr(string k)
    {
        var v = Pending.Saved(k);
        return v is JsonValue jv && jv.TryGetValue(out string? str) ? str ?? "" : v?.ToJsonString() ?? "";
    }
    static List<string> SavedList(string k) => SavedStr(k).Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();

    static FrameworkElement Bullets(IEnumerable<string> items)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, 8) };
        foreach (var t in items) sp.Children.Add(Ui.T("•  " + t, "Body"));
        return sp;
    }

    async void RunDaily()
    {
        if (S.Daily != null && J.Bool(S.Daily, "running")) return;
        if (S.Daily != null && J.Bool(S.Daily, "locked"))
        {
            S.Notice("info", "Today's daily check is done. The next one opens at 12:00 am (" + InText(J.Str(S.Daily, "next_open")) + ").");
            return;
        }
        var tasks = SavedList("daily_tasks");
        var ok = await Ui.Confirm("Run the daily check now?", new object?[]
        {
            "These run one after the other:",
            Bullets(tasks.Select(t => Pending.DailyNames.TryGetValue(t, out var n) ? n : t)),
            Pending.Items.ContainsKey("daily_tasks") ? Ui.P("Your new choice of checks is not applied yet, so the saved list above is used.", "Ink3") : null,
            Ui.P("It usually takes a few minutes.", "Ink3"),
        }, "Start daily check", focusCancel: true);
        if (!ok) return;
        var r = await S.Call("daily_run_now");
        if (J.Bool(r, "locked")) { S.Notice("info", J.ErrText(r)); await S.RefreshState(); RenderDaily(); S.Mark("overview"); return; }
        if (J.IsErr(r)) { S.Notice("medium", "Could not start the daily check: " + J.ErrText(r)); return; }
        var d = (JsonObject)(S.Daily ?? new JsonObject()).DeepClone();
        d["running"] = true;
        d["step"] = 0;
        S.Daily = d;
        RenderDaily();
        S.Mark("overview");
    }

    void RenderDaily()
    {
        if (S.State == null) return;
        var d = DailyNow();
        var tasks = Pending.CurStr("daily_tasks").Split(',');
        bool was = _sync;
        _sync = true;
        foreach (var cb in _dailyChecks) cb.IsChecked = tasks.Contains((string)cb.Tag);
        _sync = was;
        SyncRoutineButtons();
        var t = _dailyStatus;
        t.Inlines.Clear();
        if (J.Bool(d, "running"))
        {
            t.Inlines.Add(ChipInline("warn", "Running"));
            t.Inlines.Add(new Run(" " + (J.Str(d, "name") is { Length: > 0 } nm ? "Step " + Math.Max(1, J.Long(d, "step")) + " of " + Math.Max(1, J.Long(d, "steps")) + ": " + nm + "…" : "Starting…")));
        }
        else if (J.Bool(d, "locked"))
        {
            var l = J.Obj(d, "last");
            t.Inlines.Add(ChipInline("ok", "Done for today"));
            t.Inlines.Add(new Run(" Next daily check from 12:00 am (" + InText(J.Str(d, "next_open")) + ")."));
            if (IsFalse(l, "counted") && J.Str(l, "why") is { Length: > 0 } why)
            {
                t.Inlines.Add(new LineBreak());
                t.Inlines.Add(Colored("Today's run didn't count towards your streak: " + why + ".", "Ink3"));
            }
        }
        else if (J.Bool(d, "today"))
        {
            t.Inlines.Add(ChipInline("warn", "Not finished today"));
            t.Inlines.Add(new Run(" The last run (" + DayTime(J.Obj(d, "last")?["when"], false) + ") stopped before the end, so you can run it again."));
        }
        else
        {
            var last = J.Obj(d, "last");
            t.Inlines.Add(ChipInline("warn", "Not run yet today"));
            t.Inlines.Add(new Run(" " + (last != null ? "Last run " + Actions.LastDate(J.Str(last, "when")) + "." : "Never run yet.")));
        }
        RenderRunHist(_dailyHist, d, _dailyAll, () => { _dailyAll = !_dailyAll; RenderDaily(); });
    }

    void OnDaily(JsonObject ev)
    {
        var state = J.Str(ev, "state");
        var d = (JsonObject)((ev["status"] as JsonObject) ?? S.Daily ?? new JsonObject()).DeepClone();
        if (state == "running")
        {
            d["running"] = true;
            d["step"] = ev["step"]?.DeepClone();
            d["steps"] = ev["steps"]?.DeepClone();
            d["name"] = ev["name"]?.DeepClone();
        }
        S.Daily = d;
        if (state == "done")
        {
            d["running"] = false;
            var l = J.Obj(ev, "last") ?? new JsonObject();
            long before = J.Long(S.Streak, "days");
            var beforeTier = J.Str(S.Streak, "tier");
            if (ev["streak"] is JsonObject sk) S.Streak = (JsonObject)sk.DeepClone();
            var lines = string.Join(" · ", J.Arr(l, "lines").Select(x => x?.ToString() ?? ""));
            var what = J.Bool(l, "again") ? "PC check" : "Daily check";
            if (J.Bool(l, "problems")) S.Notice("high", what + ": " + lines);
            else S.Notice("info", what + " finished: " + (lines != "" ? lines : "nothing to report") + ".");
            var k = S.Streak;
            long days = J.Long(k, "days");
            if (!IsFalse(l, "counted") && J.Bool(k, "done_today") && days > before)
            {
                var tier = J.Str(k, "tier");
                S.Notice("info", "Streak: daily check done " + days + (days == 1 ? " day." : " days in a row.")
                    + (tier != "" && tier != beforeTier ? " Your flame is now " + (TierNames.TryGetValue(tier, out var tn) ? tn : tier) + "." : ""));
            }
            else if (IsFalse(l, "counted"))
            {
                S.Notice("medium", "This daily check didn't count towards your streak: " + (J.Str(l, "why") is { Length: > 0 } w ? w : "it did not finish") + "."
                    + (IsFalse(l, "complete") ? " You can run it again today." : ""));
            }
        }
        RenderDaily();
        RenderWeekly();
        ScheduleLockTick();
        S.Mark("overview");
    }

    // ================================================================= weekly

    async void RunWeekly()
    {
        var d = S.Daily ?? new JsonObject();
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
        RenderDaily();
        ScheduleLockTick();
        S.Mark("overview");
    }

    /// <summary>syncRoutineButtons(): off while anything runs, or until the next day / week opens.</summary>
    void SyncRoutineButtons()
    {
        var d = DailyNow();
        var w = WeeklyNow();
        bool busy = J.Bool(d, "running") || J.Bool(w, "running") || S.Scanning || S.Checking;
        bool dl = J.Bool(d, "locked") && !J.Bool(d, "running"), wl = J.Bool(w, "locked") && !J.Bool(w, "running");
        _dailyBtn.IsEnabled = !(busy || dl);
        _dailyBtn.ToolTip = dl ? "Today's daily check is done. It opens again at 12:00 am (" + InText(J.Str(d, "next_open")) + ")." : null;
        _weeklyBtn.IsEnabled = !(busy || wl);
        _weeklyBtn.ToolTip = wl ? "This week's weekly check is done. It opens again on Monday at 12:00 am (" + InText(J.Str(w, "next_open")) + ")." : null;
    }

    /// <summary>renderRunHist(): "Record · N runs kept", the last 7 runs (or all), "Show all N" / "Show fewer".</summary>
    static void RenderRunHist(StackPanel box, JsonObject d, bool all, Action toggle)
    {
        box.Children.Clear();
        var hist = J.Arr(d, "history").OfType<JsonObject>().ToList();
        if (hist.Count == 0) { box.Children.Add(Hint("No runs recorded yet.")); return; }
        var shown = all ? hist : hist.Take(DailyShown).ToList();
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
            var when = Ui.Even(Ui.T(DayTime(r["when"], true), size: 12.5, wrap: false));
            when.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            g.Children.Add(when);
            var lines = string.Join(" · ", J.Arr(r, "lines").Select(x => x?.ToString() ?? ""));
            var what = Ui.T(lines != "" ? lines : "nothing to report", null, 12, J.Bool(r, "problems") ? "High" : "Ink2");
            what.Margin = new Thickness(10, 0, 10, 0);
            Grid.SetColumn(what, 1);
            g.Children.Add(what);
            var took = Ui.Even(Ui.T(Secs(J.Num(r, "seconds") ?? 0), size: 12.5, wrap: false));
            took.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            Grid.SetColumn(took, 2);
            g.Children.Add(took);
            var row = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 5, 0, 5), Child = g };
            row.SetResourceReference(Border.BorderBrushProperty, "Line");
            sp.Children.Add(row);
        }
        list.Child = sp;
        box.Children.Add(list);
        if (hist.Count > DailyShown)
        {
            var more = Ui.Link(all ? "Show fewer" : "Show all " + hist.Count, toggle);
            more.HorizontalAlignment = HorizontalAlignment.Left;
            more.Margin = new Thickness(0, 4, 0, 0);
            box.Children.Add(more);
        }
    }

    // ================================================================= lock tick

    /// <summary>scheduleLockTick(): keeps "opens in …" current and unlocks the buttons at 12:00 am. One timer, at
    /// most once a minute, and only while a check is locked.</summary>
    void ScheduleLockTick()
    {
        _lockTimer.Stop();
        var opens = new[] { S.Daily, S.Weekly }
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
        RenderDaily();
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
            : "Not chosen yet, so the daily check follows Windows: " + J.Str(tz, "windows_display") + ".";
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
