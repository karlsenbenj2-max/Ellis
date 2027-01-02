// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace Ellis.Controls;

/// <summary>One line of a live log. Key: the colour of its result ("" when it has none). Whole: the name as it was before it was cut.</summary>
public sealed record LogLine(string At, string What, string Name, string Result, string Key, string Whole = "")
{
    /// <summary>What a level means, in the few words that fit into a column.</summary>
    public static string Word(string? level) => level == "clean" ? "allowed" : Fmt.Rank(level) switch { 5 => "critical risk", 4 => "high risk", 3 => "medium risk", 2 or 1 => "nothing found", _ => "" };
    public static string Colour(string? level) => Fmt.Rank(level) >= 3 ? Fmt.LevelKey(level) : Word(level) == "" ? "" : "Ok";
    public bool Stands => Key is "Critical" or "High" or "Medium";

    /// <summary>A name as it may stand in a line: signs that turn the writing round or break the line could make it look like another.</summary>
    public static string Plain(string s)
    {
        if (!s.Any(Odd)) return s;
        return string.Concat(s.Select(c => Odd(c) ? '\uFFFD' : c));
        static bool Odd(char c) => char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
    }
}

/// <summary>
/// The last lines of a log in columns, the newest at the bottom, and below it the line that waits for the next one, with a cursor. The
/// lines are made once and only get other words: however much goes by, there are never more elements. A screen reader hears that there is
/// a log, and not its lines.
/// </summary>
public sealed class LineLog : UserControl
{
    sealed class Row
    {
        public readonly Border Root;
        readonly Sign _at = new(), _what = new(), _name = new(), _result = new();
        LogLine? _line;
        public Row(bool paths)
        {
            var g = new Grid();
            foreach (var w in new[] { paths ? 0.0 : 84, paths ? 0.0 : 100 }) g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(w) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(122) });
            int i = 0;
            foreach (var t in new[] { _at, _what, _name, _result })
            {
                t.FontSize = 13; t.TextTrimming = TextTrimming.CharacterEllipsis; t.TextWrapping = TextWrapping.NoWrap; t.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(t, i++); g.Children.Add(t);
            }
            _name.Margin = new Thickness(0, 0, 16, 0);
            _at.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            _what.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Root = new Border { Child = g, Height = LineHeight, Padding = new Thickness(8, 0, 8, 0), Visibility = Visibility.Collapsed };
        }
        public void Set(LogLine? line)
        {
            if (line == null) { Root.Visibility = Visibility.Collapsed; _line = null; return; }
            Root.Visibility = Visibility.Visible;
            if (line == _line) return;
            bool stands = line.Stands;
            if (_line == null || _line.Key != line.Key)
            {
                _name.SetResourceReference(TextBlock.ForegroundProperty, stands ? line.Key : "Ink");
                _name.FontWeight = _result.FontWeight = stands ? FontWeights.SemiBold : FontWeights.Normal;
                _result.SetResourceReference(TextBlock.ForegroundProperty, line.Key == "" ? "Ink3" : line.Key);
                if (stands) Root.SetResourceReference(Border.BackgroundProperty, line.Key + "Soft"); else Root.Background = null;
            }
            _line = line;
            (_at.Text, _what.Text, _name.Text, _result.Text) = (line.At, line.What, line.Name, line.Result);
            Root.ToolTip = line.Whole != "" ? line.Whole : line.Name;
        }
    }

    public const double LineHeight = 26;
    readonly Row[] _rows;
    readonly Rectangle _cursor = new() { Name = "cursor", Width = 8, Height = 15, Margin = new Thickness(0, 0, 10, 0) };
    readonly TextBlock _wait = new Sign { FontSize = 13, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
    readonly DockPanel _next;
    bool _waits, _blinks;

    /// <summary>paths: only names and results, without the time and the kind.</summary>
    public LineLog(string name, int lines, bool paths = false)
    {
        Most = lines;
        Focusable = false; IsTabStop = false;
        AutomationProperties.SetName(this, name);
        var all = new StackPanel();
        _rows = Enumerable.Range(0, lines).Select(_ => new Row(paths)).ToArray();
        foreach (var r in _rows) all.Children.Add(r.Root);
        _cursor.SetResourceReference(Shape.FillProperty, "Rust");
        _wait.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
        _next = new DockPanel { Height = LineHeight + 2, Margin = new Thickness(8, 0, 8, 0), Visibility = Visibility.Collapsed };
        DockPanel.SetDock(_cursor, Dock.Left);
        _next.Children.Add(_cursor); _next.Children.Add(_wait);
        all.Children.Add(_next);
        Content = all;
        _cursor.IsVisibleChanged += (_, _) => Blink();
    }

    public int Lines => _rows.Length;
    /// <summary>How many lines are on show.</summary>
    public int Shown { get; private set; }

    /// <summary>How many lines there is room for, up to Lines.</summary>
    public int Most { get; private set; }
    public const int Fewest = 3;
    /// <summary>What stands below the log and should be seen with it. NaN: the log does not look at its room.</summary>
    public double Below = double.NaN;

    /// <summary>The newest line is at the bottom, and a page that scrolls would hide just that one. So the log has as many lines as fit
    /// above the lower edge of the page. Where not even three fit, the page has to be scrolled for it anyway: then it has six.</summary>
    void Room()
    {
        if (double.IsNaN(Below)) return;
        DependencyObject? d = this;
        while (d is not (null or ScrollViewer)) d = VisualTreeHelper.GetParent(d);
        if (d is not ScrollViewer { Content: UIElement page, ViewportHeight: > 0 } s || !page.IsAncestorOf(this)) return;
        var room = s.ViewportHeight - TranslatePoint(new Point(0, 0), page).Y - _next.Height - Below;
        int fit = (int)Math.Floor(room / LineHeight);
        Most = Math.Min(fit < Fewest ? 6 : fit, _rows.Length);
    }

    /// <summary>The newest of these.</summary>
    public void Show(IReadOnlyList<LogLine> lines)
    {
        Room();
        int n = Shown = Math.Min(lines.Count, Most);
        for (int i = 0; i < _rows.Length; i++) _rows[i].Set(i < n ? lines[lines.Count - n + i] : null);
    }

    /// <summary>The line at the end. waits: something will follow, so the cursor blinks; else there is none.</summary>
    public void Next(string text, bool waits)
    {
        _wait.Text = text;
        _next.Visibility = Visibility.Visible;
        _cursor.Visibility = waits ? Visibility.Visible : Visibility.Collapsed;
        _waits = waits;
        Blink();
    }

    void Blink()
    {
        bool on = _waits && _cursor.IsVisible && !Buddy.ReducedMotion;
        if (on == _blinks || !on && _waits && !Buddy.ReducedMotion) return;             // (out of sight it stands still: Motion sees to that)
        _blinks = on;
        if (!on) { _cursor.BeginAnimation(OpacityProperty, null); return; }
        var a = new DoubleAnimationUsingKeyFrames { RepeatBehavior = RepeatBehavior.Forever };
        foreach (var (to, ms) in new[] { (1.0, 0), (1, 560), (0.12, 760), (0.12, 1060), (1, 1260) })
            a.KeyFrames.Add(new LinearDoubleKeyFrame(to, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(ms))));
        Motion.Loop(_cursor, OpacityProperty, a, _cursor, 15);
    }
}

/// <summary>A bar for each hour of a day. The hour that is under way is in the full colour; under the mouse an hour says its number.</summary>
public sealed class HourBars : FrameworkElement
{
    static DependencyProperty B(string name) => DependencyProperty.Register(name, typeof(Brush), typeof(HourBars), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    static readonly DependencyProperty BarProperty = B("Bar"), RuleProperty = B("Rule"), WordsProperty = B("Words"), MarkProperty = B("Mark");

    const double Above = 18, Below = 20;
    long[] _hours = new long[24];
    int _now = -1, _over = -1;
    /// <summary>The hour under the mouse, or -1.</summary>
    public event Action<int>? Pointed;
    public int Drawn { get; private set; }

    public HourBars()
    {
        Height = 92; SnapsToDevicePixels = true;
        SetResourceReference(BarProperty, "Rust"); SetResourceReference(RuleProperty, "Line3"); SetResourceReference(WordsProperty, "Ink2"); SetResourceReference(MarkProperty, "Hover");
    }

    public void Set(long[] hours, int now)
    {
        if (now == _now && hours.AsSpan().SequenceEqual(_hours)) return;
        _hours = hours; _now = now;
        InvalidateVisual();
    }

    FormattedText Text(string s) => new(s, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface(TextElement.GetFontFamily(this), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal),
        12, (Brush?)GetValue(WordsProperty) ?? Brushes.Gray, VisualTreeHelper.GetDpi(this).PixelsPerDip);

    protected override void OnRender(DrawingContext dc)
    {
        Drawn++;
        double w = ActualWidth, h = ActualHeight, slot = w / 24, floor = h - Below, high = floor - Above;
        if (w < 48 || high < 2) return;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h));                      // (so that the mouse finds it)
        if (_over >= 0) dc.DrawRectangle((Brush)GetValue(MarkProperty), null, new Rect(Math.Round(_over * slot), 0, Math.Round(slot), floor));
        long most = Math.Max(1, _hours.Max());
        int top = Array.IndexOf(_hours, most);
        var bar = (Brush)GetValue(BarProperty);
        for (int i = 0; i < 24; i++)
        {
            if (_hours[i] <= 0) continue;
            var tall = Math.Max(2, Math.Round(high * _hours[i] / most));
            if (i != _now) dc.PushOpacity(0.62);
            dc.DrawRectangle(bar, null, new Rect(Math.Round(i * slot) + 2, floor - tall, Math.Max(2, Math.Round(slot) - 4), tall));
            if (i != _now) dc.Pop();
        }
        dc.DrawRectangle((Brush)GetValue(RuleProperty), null, new Rect(0, floor, w, 1));
        for (int i = 0; i < 24; i += 3) dc.DrawText(Text(i.ToString("00")), new Point(Math.Round(i * slot) + 2, floor + 4));
        if (top >= 0)
        {
            var t = Text(Fmt.Num(most));
            dc.DrawText(t, new Point(Math.Clamp((top + 0.5) * slot - t.Width / 2, 0, w - t.Width), 0));
        }
    }

    void Over(int hour) { if (hour == _over) return; _over = hour; InvalidateVisual(); Pointed?.Invoke(hour); }
    protected override void OnMouseMove(MouseEventArgs e) { base.OnMouseMove(e); Over(ActualWidth > 0 ? Math.Clamp((int)(e.GetPosition(this).X / ActualWidth * 24), 0, 23) : -1); }
    protected override void OnMouseLeave(MouseEventArgs e) { base.OnMouseLeave(e); Over(-1); }
}

/// <summary>What Ellis has checked today: how much in each hour, and the last checks one by one as they happen. Drawn only while somebody
/// can see it; what happened meanwhile is there when the window is looked at again.</summary>
public sealed class LiveToday : StackPanel
{
    readonly Store S = Store.I;
    readonly TextBlock _count = Ui.Even(Ui.T("", "H2", brush: "Rust", wrap: false)), _side = Ui.T("", "Hint", wrap: false);
    readonly HourBars _bars = new();
    readonly LineLog _log = new("Live log of what Ellis checks. Its lines are not read out.", 12) { Below = 6 };
    long[] _hours = new long[24];
    bool _stale;
    int _over = -1;

    public int Drawn { get; private set; }

    public LiveToday()
    {
        var head = new DockPanel { Margin = new Thickness(0, 36, 0, 8) };
        var title = Ui.HSec("Checked today", new Thickness(0, 0, 16, 0));
        title.VerticalAlignment = _count.VerticalAlignment = _side.VerticalAlignment = VerticalAlignment.Center;
        _side.Margin = new Thickness(16, 0, 0, 0);
        DockPanel.SetDock(title, Dock.Left); DockPanel.SetDock(_side, Dock.Right);
        head.Children.Add(title); head.Children.Add(_side); head.Children.Add(_count);
        Children.Add(head); Children.Add(_bars);
        Children.Add(Ui.HSec("Live log", new Thickness(0, 28, 0, 12)));
        Children.Add(Ui.Card(_log, new Thickness(0, 8, 0, 0)));
        _bars.Pointed += h => { _over = h; Side(); };
        IsVisibleChanged += (_, _) => { if (_stale) Draw(); };
        Motion.Changed += () => { if (_stale) Draw(); };
        // (what stands above the log has grown or gone: there is room for other lines)
        void Again() { if (S.State != null) Dispatcher.BeginInvoke(DispatcherPriority.Background, Draw); }
        Loaded += (_, _) => Again(); _bars.SizeChanged += (_, e) => { if (e.HeightChanged) Again(); };
    }

    public void Draw()
    {
        if (!IsVisible || !Motion.Seen) { _stale = true; return; }
        _stale = false;
        Drawn++;
        var (known, total, hours) = S.Today();
        _hours = hours;
        // a day without a count needs no room for its bars, and its words are not a number
        _bars.Height = total > 0 ? 92 : 40;
        _count.SetResourceReference(TextBlock.ForegroundProperty, total > 0 ? "Rust" : "Ink2");
        if (total > 0) { _count.ClearValue(TextBlock.FontSizeProperty); _count.ClearValue(TextBlock.LineHeightProperty); } else { _count.FontSize = 13; _count.LineHeight = 20; }
        _count.Text = total > 0 ? Fmt.Num(total) : known ? "nothing yet" : "no count yet";
        var now = DateTime.Now;
        _bars.Set(hours, now.Hour);
        Side();
        long most = hours.Max();
        int top = most > 0 ? Array.IndexOf(hours, most) : -1;
        AutomationProperties.SetName(_count, "Checked today: " + _count.Text + (top < 0 ? "" : ". Most between " + Hour(top) + ": " + Fmt.Num(most)) + ".");
        _log.Show(S.Checks);
        bool on = J.Bool(S.State, "realtime_on") && !S.Lost && !S.EngineGone;
        _log.Next(S.Lost && !S.EngineGone ? "Ellis is not answering." : on ? (S.Checks.Count == 0 ? "Watching. The next download, program or start-up entry appears here." : "Watching.")
            : S.Scanning ? "Scanning. Real-time protection is off." : "Real-time protection is off, so nothing new is being checked.", on || S.Scanning && !S.Lost && !S.EngineGone);
    }

    static string Hour(int h) => h.ToString("00") + ":00 and " + ((h + 1) % 24).ToString("00") + ":00";
    void Side()
    {
        long most = _hours.Max();
        _side.Text = _over >= 0 ? Hour(_over) + ": " + Fmt.Num(_hours[_over]) : most > 0 ? "most between " + Hour(Array.IndexOf(_hours, most)) : "";
    }
}

/// <summary>
/// File after file as a scan goes by, with what it found kept in sight above them. The engine tells of several files at once, a few times
/// a second; they come in one after the other until it tells of the next. At most ten times a second something is drawn, always into the
/// same lines, and nothing while nobody can see it.
/// </summary>
public sealed class ScanFeed : StackPanel
{
    public const int EveryMs = 100, MostWaiting = 48, MostFound = 4;
    readonly LineLog _log, _found = new("What this scan has found, the newest last. The results list has all of it.", MostFound, paths: true);
    readonly StackPanel _foundPart;
    readonly TextBlock _numbers = Ui.T("", "Body", wrap: true), _reused = Ui.T("", "Hint");
    readonly Queue<LogLine> _wait = new();
    readonly List<LogLine> _lines = new(), _finds = new();
    readonly HashSet<string> _known = new();
    readonly DispatcherTimer _tick = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(EveryMs) };
    readonly bool _ownNumbers;
    bool _runs, _paused, _dirty;
    long _done, _total, _seen, _same;
    double? _rate;
    (DateTime at, long n) _mark;
    string _last = "";

    public int Drawn { get; private set; }
    /// <summary>The numbers have changed (drawn by whoever shows them).</summary>
    public event Action? Numbers;
    /// <summary>"1,240 files a second", or "" while it is not known.</summary>
    public string Speed => _runs && !_paused && _rate is > 0 and var r ? (r >= 10 ? Fmt.Num(Math.Round(r)) : r.ToString("0.#", CultureInfo.InvariantCulture)) : "";
    /// <summary>"35 s", "4 min": about how long it takes at this speed.</summary>
    public string Left => _runs && !_paused && _rate is > 0 and var r && _total > 0 && _done < _total ? Time((_total - _done) / r) : "";

    static string Time(double s) => s < 60 ? Math.Max(5, Math.Ceiling(s / 5) * 5) + " s" : s < 7200 ? Math.Ceiling(s / 60) + " min" : s < 360000 ? Math.Ceiling(s / 3600) + " h" : "";

    public ScanFeed(int lines, bool numbers)
    {
        _ownNumbers = numbers;
        _log = new LineLog("Live list of the files being scanned. Its lines are not read out.", lines, paths: true) { Below = numbers ? double.NaN : 30 };
        _numbers.Margin = new Thickness(0, 10, 0, 0);
        Ui.Even(_numbers);
        _foundPart = Ui.Stack(Ui.HSec("Found so far", new Thickness(0, 24, 0, 12)), Ui.Card(_found, new Thickness(0, 6, 0, 6)));
        _foundPart.Visibility = Visibility.Collapsed;
        _reused.Margin = new Thickness(8, 6, 0, 0);
        if (numbers) Children.Add(_numbers);
        Children.Add(_foundPart);
        Children.Add(Ui.HSec("Scanned just now", new Thickness(0, 24, 0, 12)));
        Children.Add(Ui.Card(_log, new Thickness(0, 6, 0, 0)));
        Children.Add(_reused);
        _tick.Tick += (_, _) => { if (!Draw()) _tick.Stop(); };
        IsVisibleChanged += (_, _) => Wake();
        Motion.Changed += Wake;
    }

    public void Begin()
    {
        _wait.Clear(); _lines.Clear(); _finds.Clear(); _known.Clear();
        _runs = true; _paused = false; _done = _total = _seen = _same = 0; _rate = null; _mark = default; _last = "";
        Touch();
    }

    public void Progress(JsonObject ev)
    {
        if (!_runs) Begin();
        _done = J.Long(ev, "done"); _total = J.Long(ev, "total"); _same = J.Long(ev, "reused", _same);
        _seen = Math.Max(_seen, J.Long(ev, "scanned", _done));
        if (J.Num(ev, "rate") is double told) _rate = told;
        else Measure();
        bool any = false;
        foreach (var x in J.Arr(ev, "recent").OfType<JsonArray>())
            if (x.Count > 0 && x[0] is JsonValue pv && pv.TryGetValue(out string? p) && !string.IsNullOrEmpty(p)) { any = true; Add(p, x.Count > 1 && x[1] is JsonValue lv && lv.TryGetValue(out string? l) ? l : null); }
        // an engine that does not name the files one by one still says which one it is at
        if (!any && ev["recent"] == null && _total > 0 && J.Str(ev, "path") is { Length: > 0 } at && at != _last && at.Contains('\\')) { _last = at; Add(at, null); }
        Touch();
    }

    void Measure()
    {
        var now = DateTime.UtcNow;
        if (_mark.at == default || _seen < _mark.n) { _mark = (now, _seen); return; }
        var s = (now - _mark.at).TotalSeconds;
        if (s < 1) return;
        var r = (_seen - _mark.n) / s;
        _rate = _rate is { } was ? was * 0.6 + r * 0.4 : r;
        _mark = (now, _seen);
    }

    void Add(string path, string? level)
    {
        _wait.Enqueue(new LogLine("", "", LogLine.Plain(path), LogLine.Word(level), LogLine.Colour(level)));
        while (_wait.Count > MostWaiting) _wait.Dequeue();
    }

    public void Found(JsonObject item)
    {
        var level = J.Str(item, "level").ToLowerInvariant();
        if (!_runs || Fmt.Rank(level) < 3 || !_known.Add(J.Str(item, "id") + J.Str(item, "path"))) return;
        _finds.Add(new LogLine("", "", LogLine.Plain(J.Str(item, "path") is { Length: > 0 } p ? p : J.Str(item, "name")), LogLine.Word(level), LogLine.Colour(level)));
        if (_finds.Count > MostFound) _finds.RemoveAt(0);
        Touch();
    }

    public void Pause(bool on) { _paused = on; _mark = default; Touch(); }
    public void End() { _runs = false; _wait.Clear(); Touch(); _tick.Stop(); if (IsVisible && Motion.Seen) Draw(); }

    void Touch() { _dirty = true; Wake(); }
    void Wake() { if (_dirty && IsVisible && Motion.Seen) { if (!_tick.IsEnabled) _tick.Start(); } else _tick.Stop(); }

    /// <summary>False when there is nothing left to draw.</summary>
    bool Draw()
    {
        if (!_dirty || !IsVisible || !Motion.Seen) return false;
        Drawn++;
        for (int n = (_wait.Count + 1) / 2; n > 0 && !_paused; n--) _lines.Add(_wait.Dequeue());
        if (_lines.Count > _log.Lines) _lines.RemoveRange(0, _lines.Count - _log.Lines);
        int room = Math.Max(24, (int)((_log.ActualWidth - 154) / 7.7));
        static LogLine Cut(LogLine l, int room) => l with { Name = Short(l.Name, room), Whole = l.Name };
        _log.Show(_lines.Select(l => Cut(l, room)).ToList());
        _log.Next(_paused ? "Paused." : !_runs ? "Finished." : _total > 0 ? "Scanning." : "Listing the files first.", _runs && !_paused);
        _found.Show(_finds.Select(l => Cut(l, room)).ToList());
        _foundPart.Visibility = _finds.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        _reused.Text = _same > 0 ? Fmt.Plural(_same, "file") + (_same == 1 ? " was" : " were") + " unchanged since the last check, so the earlier result counts." : "";
        _reused.Visibility = _same > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (_ownNumbers)
            _numbers.Text = string.Join("   ", new[] { _total > 0 ? Fmt.Num(_done) + " of " + Fmt.Num(_total) : "", Speed == "" ? "" : Speed + " files a second", Left == "" ? "" : "about " + Left + " left" }.Where(x => x != ""));
        Numbers?.Invoke();
        _dirty = _wait.Count > 0 && !_paused;
        return _dirty;
    }

    /// <summary>The end of a path, which has the file's name in it, cut at a folder where that is possible.</summary>
    static string Short(string p, int max)
    {
        if (p.Length <= max) return p;
        int cut = p.Length - (max - 1), slash = p.IndexOf('\\', cut);
        return "…" + (slash > 0 && slash < cut + 16 ? p[slash..] : p[cut..]);
    }
}
