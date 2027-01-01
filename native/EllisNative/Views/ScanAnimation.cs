// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Threading;
using Ellis.Controls;
using Path = System.Windows.Shapes.Path;

namespace Ellis.Views;

/// <summary>
/// The "Threat scan in progress" screen (scanview.js / scanview.css), rebuilt natively: Akari at her laptop in front
/// of green 0/1 rain, the scan's stats, the stage checklist (or a single progress line), the summary when it ends,
/// and Pause/Resume, Cancel, View results and Close. Driven by the same events (scan_start, scan_stage,
/// scan_progress, scan_paused, scan_done). With Windows animations off it shows a still version.
/// </summary>
public sealed class ScanAnimation : UserControl
{
    readonly Func<string, Task<JsonNode>> _call;
    public event Action? ViewResults;
    public event Action? Closed;
    /// <summary>True once an engine event reached the screen since the last <see cref="Prime"/>.</summary>
    public bool HeardEvent { get; private set; }

    // ---- view state (scanview.js `view`)
    string _phase = "idle";             // idle | running | paused | done | stopped | failed
    long _unread, _closed;               // files that could not be scanned, folders that could not be opened
    string _label = "", _kind = "";
    DateTime _t0 = DateTime.MinValue;
    DateTime? _pausedAt;                // set while paused: the clock stands still, as the engine's does
    double? _finalSecs;
    long _scanned, _det, _done, _total;
    string _path = "";
    List<SvStage>? _stages;
    JsonObject? _counts;
    bool _busyPause, _stopping;
    string _note = "";
    bool _shown;
    DateTime _burstUntil = DateTime.MinValue;

    // ---- elements
    readonly Grid _root;
    readonly StackPanel _left, _right;
    readonly Border _well;
    readonly SvRain _rain;
    readonly Akari _akari;
    readonly TextBlock _dur, _scannedT, _detT;
    readonly Ellipse _detSq;
    readonly Border _led;
    readonly TextBlock _labelT, _title, _pathT, _farT;
    readonly Ring _far = new() { Width = 76, Height = 76, Thickness = 6 };
    readonly Path _seal;
    readonly Grid _dial;
    string _sealed = "";
    readonly Border _stagesBox;
    readonly StackPanel _stagesList;
    readonly List<SvStageRow> _rows = new();
    readonly Border _prog;
    readonly TextBlock _progLabel, _progCount;
    readonly SvSlide _progBar;
    readonly TextBlock _summary, _note_;
    readonly Button _pause, _cancel, _results, _close;
    readonly DispatcherTimer _clock = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(250) };
    readonly DispatcherTimer _akTimer = new(DispatcherPriority.Background);
    bool _ledPulsing, _glow;

    static bool Reduced => Buddy.ReducedMotion;

    public ScanAnimation(Func<string, Task<JsonNode>> call)
    {
        _call = call;
        System.Windows.Automation.AutomationProperties.SetName(this, "Threat scan");

        // ================================================= left column: the screen and the stats
        _rain = new SvRain();
        _akari = new Akari { Width = 180, Height = 180, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(0, 0, 0, -2), IsHitTestVisible = false };
        _akari.Effect = new DropShadowEffect { BlurRadius = 10, ShadowDepth = 0, Color = Color.FromRgb(0x0a, 0x0c, 0x0e), Opacity = 0.9 };
        System.Windows.Automation.AutomationProperties.SetName(_akari, "Akari, Ellis's buddy, at her laptop");
        var screen = new Grid { Width = 260, Height = 190, ClipToBounds = false };
        screen.Children.Add(_rain);
        screen.Children.Add(_akari);
        _well = new Border { Width = 292, Padding = new Thickness(15), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Child = screen };
        var scan = new Rectangle { Margin = new Thickness(1), RadiusX = 9, RadiusY = 9, IsHitTestVisible = false, Fill = Scanlines() };
        var figure = new Grid { HorizontalAlignment = HorizontalAlignment.Left };
        figure.Children.Add(_well);
        figure.Children.Add(scan);
        _dur = StatValue("0:00:00");
        _scannedT = StatValue("0");
        _detT = StatValue("0");
        _detSq = new Ellipse { Width = 8, Height = 8, Margin = new Thickness(0, 0, 8, 1), VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed };
        _detSq.SetResourceReference(Shape.FillProperty, "Critical");
        var detVal = new StackPanel { Orientation = Orientation.Horizontal };
        detVal.Children.Add(_detSq); detVal.Children.Add(_detT);
        var stats = new StackPanel();
        stats.Children.Add(Stat("Scan duration", _dur, false));
        stats.Children.Add(Stat("Items scanned", _scannedT, true));
        stats.Children.Add(Stat("Detections", detVal, true));
        var statsBox = Ui.Card(stats, new Thickness(0), new Thickness(0, 16, 0, 0));
        statsBox.Width = 292;
        statsBox.HorizontalAlignment = HorizontalAlignment.Left;

        _left = new StackPanel();
        _left.Children.Add(figure);
        _left.Children.Add(statsBox);

        // ================================================= right column
        _led = new Border { Width = 8, Height = 8, CornerRadius = new CornerRadius(4), Margin = new Thickness(0, 0, 9, 0), VerticalAlignment = VerticalAlignment.Center };
        _labelT = new TextBlock { FontSize = 13, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        _labelT.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        var eyebrow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        eyebrow.Children.Add(_led); eyebrow.Children.Add(_labelT);

        _title = new TextBlock { FontFamily = (FontFamily)Application.Current.Resources["FDisplay"], FontSize = 26, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
        _title.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        Ui.Live(_title);
        _pathT = new TextBlock { FontFamily = Ui.Mono, FontSize = 12, Margin = new Thickness(0, 8, 0, 22), MinHeight = 17, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
        _pathT.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");

        // the ring: how many steps are done; at the end the sign of how it went
        _farT = Ui.Even(new TextBlock { FontSize = 17, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center });
        _farT.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        _seal = new Path { Width = 24, Height = 24, StrokeThickness = 2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };
        var sealBox = new Viewbox { Child = _seal, Width = 44, Height = 44 };
        _far.SetResourceReference(Ring.TrackProperty, "Raised2");
        _dial = new Grid { Width = 76, Height = 76, Margin = new Thickness(0, 0, 20, 0), VerticalAlignment = VerticalAlignment.Top };
        _dial.Children.Add(_far); _dial.Children.Add(_farT); _dial.Children.Add(sealBox);

        _stagesList = new StackPanel();
        _stagesBox = Ui.Card(_stagesList, new Thickness(5));
        _stagesBox.Visibility = Visibility.Collapsed;

        _progLabel = new TextBlock { FontWeight = FontWeights.SemiBold, FontSize = 14 };
        _progLabel.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        _progCount = new TextBlock { FontSize = 12.5, VerticalAlignment = VerticalAlignment.Bottom };
        _progCount.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        var progRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        DockPanel.SetDock(_progCount, Dock.Right);
        progRow.Children.Add(_progCount); progRow.Children.Add(_progLabel);
        _progBar = new SvSlide(3, "Line2", 1);
        var progSp = new StackPanel();
        progSp.Children.Add(progRow); progSp.Children.Add(_progBar);
        _prog = Ui.Card(progSp);
        _prog.Visibility = Visibility.Collapsed;

        _summary = new TextBlock { FontSize = 14, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 18, 0, 0), MaxWidth = 560, HorizontalAlignment = HorizontalAlignment.Left, Visibility = Visibility.Collapsed };
        _note_ = new TextBlock { FontSize = 13, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0), Visibility = Visibility.Collapsed };
        _note_.SetResourceReference(TextBlock.ForegroundProperty, "Critical");

        _pause = SvBtn("Pause", "Btn"); _pause.Click += (_, _) => TogglePause();
        _cancel = SvBtn("Cancel", "Btn"); _cancel.Click += (_, _) => CancelScan();
        _results = SvBtn("View results", "BtnPrimary"); _results.Click += (_, _) => ViewResults?.Invoke();
        _close = SvBtn("Close", "Btn"); _close.Click += (_, _) => Closed?.Invoke();
        var actions = new WrapPanel { Margin = new Thickness(0, 22, 0, 0) };
        foreach (var b in new[] { _pause, _cancel, _results, _close }) actions.Children.Add(b);

        _right = new StackPanel { Margin = new Thickness(0, 4, 0, 0) };
        var words = new StackPanel();
        words.Children.Add(eyebrow);
        words.Children.Add(_title);
        words.Children.Add(_pathT);
        var heading = new DockPanel();
        DockPanel.SetDock(_dial, Dock.Left);
        heading.Children.Add(_dial); heading.Children.Add(words);
        _right.Children.Add(heading);
        _right.Children.Add(_stagesBox);
        _right.Children.Add(_prog);
        _right.Children.Add(_summary);
        _right.Children.Add(_note_);
        _right.Children.Add(actions);

        _root = new Grid { MaxWidth = 960, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(28, 28, 28, 32) };
        _root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(292) });
        _root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(40) });
        _root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        _root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _root.Children.Add(_left);
        _root.Children.Add(_right);
        Layout(false);
        Content = _root;

        // narrow windows: stack (the @media (max-width: 760px) rule)
        SizeChanged += (_, e) => Layout(e.NewSize.Width < 760);

        _clock.Tick += (_, _) => TickClock();
        _akTimer.Tick += (_, _) => { _akTimer.Stop(); AkariScene(); };
        IsVisibleChanged += (_, _) => { _rain.Kick(); TickClock(); LedLook(); AkariScene(); };
        Theme.Changed += WellLook;
        WellLook();
        Paint();
    }

    bool _narrow = true;
    void Layout(bool narrow)
    {
        if (narrow == _narrow) return;
        _narrow = narrow;
        if (narrow)
        {
            _root.HorizontalAlignment = HorizontalAlignment.Stretch;
            Grid.SetColumn(_left, 0); Grid.SetColumnSpan(_left, 3); Grid.SetRow(_left, 0);
            Grid.SetColumn(_right, 0); Grid.SetColumnSpan(_right, 3); Grid.SetRow(_right, 1);
            _right.Margin = new Thickness(0, 24, 0, 0);
        }
        else
        {
            _root.HorizontalAlignment = HorizontalAlignment.Stretch;
            Grid.SetColumn(_left, 0); Grid.SetColumnSpan(_left, 1); Grid.SetRow(_left, 0);
            Grid.SetColumn(_right, 2); Grid.SetColumnSpan(_right, 1); Grid.SetRow(_right, 0);
            _right.Margin = new Thickness(0, 4, 0, 0);
        }
    }

    // ------------------------------------------------------------------ building blocks

    static TextBlock StatValue(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 16, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return Ui.Even(t);
    }

    static FrameworkElement Stat(string label, FrameworkElement value, bool rule)
    {
        var dp = new DockPanel();
        DockPanel.SetDock(value, Dock.Right);
        dp.Children.Add(value);
        var l = new TextBlock { Text = label, FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        l.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        dp.Children.Add(l);
        var b = new Border { Padding = new Thickness(18, 11, 18, 11), Child = dp, BorderThickness = new Thickness(0, rule ? 1 : 0, 0, 0) };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        return b;
    }

    static Button SvBtn(string text, string style)
    {
        var b = new Button { Content = text, Style = Ui.S(style), MinWidth = 92, Margin = new Thickness(0, 0, 8, 8) };
        return b;
    }

    /// <summary>The faint scanlines over the well (under 3% white).</summary>
    static Brush Scanlines()
    {
        var g = new GeometryDrawing(new SolidColorBrush(Color.FromArgb(6, 255, 255, 255)), null, new RectangleGeometry(new Rect(0, 0, 4, 1)));
        var clear = new GeometryDrawing(Brushes.Transparent, null, new RectangleGeometry(new Rect(0, 0, 4, 3)));
        var grp = new DrawingGroup();
        grp.Children.Add(clear); grp.Children.Add(g);
        var b = new DrawingBrush(grp) { TileMode = TileMode.Tile, Viewport = new Rect(0, 0, 4, 3), ViewportUnits = BrushMappingMode.Absolute, Stretch = Stretch.None };
        b.Freeze();
        return b;
    }

    /// <summary>The code screen is a dark well in both looks.</summary>
    void WellLook()
    {
        bool legacy = !Theme.IsModern;
        _well.Background = new SolidColorBrush(legacy ? Color.FromRgb(0x1d, 0x1d, 0x1b) : Color.FromRgb(0x0a, 0x0c, 0x0e));
        _well.BorderBrush = new SolidColorBrush(legacy ? Color.FromRgb(0x1d, 0x1d, 0x1b) : Color.FromRgb(0x26, 0x2c, 0x31));
    }

    // ------------------------------------------------------------------ show / hide

    public void ShowView()
    {
        _shown = true;
        _rain.Shown = true;
        _rain.InvalidateVisual();
        _rain.Kick();
        TickClock();
        AkariScene();
        LedLook();
    }

    public void HideView()
    {
        _shown = false;
        _rain.Shown = false;
        _rain.Kick();
        TickClock();
        LedLook();
    }

    /// <summary>A threat scan was asked for here: show it as starting before the engine's first event.</summary>
    public void Prime()
    {
        HeardEvent = false;
        if (_phase is "running" or "paused") return;
        StartScan(null);
        Paint();
    }

    /// <summary>Back to "Ready to scan" (the scan never started).</summary>
    public void Reset()
    {
        _phase = "idle";
        _finalSecs = 0;
        _stages = null;
        _stagesList.Children.Clear(); _rows.Clear();
        _rain.SetScene("idle", 0);
        AkariScene();
        Paint();
    }

    // ------------------------------------------------------------------ events

    void StartScan(JsonObject? evt)
    {
        _phase = "running";
        _label = J.Str(evt, "label") is { Length: > 0 } l ? l : "Threat scan";
        _kind = J.Str(evt, "kind");
        _t0 = DateTime.UtcNow;
        _pausedAt = null;
        _finalSecs = null;
        _scanned = 0; _det = 0; _done = 0; _unread = 0; _closed = 0;
        _total = evt != null && J.Num(evt, "total") is double t ? (long)t : 0;
        _path = ""; _stages = null; _counts = null;
        _busyPause = false; _stopping = false; _note = "";
        _burstUntil = DateTime.MinValue;
        _stagesList.Children.Clear(); _rows.Clear();
        _rain.InitDrops();
        SetScene("run", 0);
    }

    static readonly Dictionary<string, string> StateWord = new() { ["done"] = "done", ["run"] = "running", ["wait"] = "waiting", ["skip"] = "skipped" };

    public void OnEvent(JsonObject evt)
    {
        HeardEvent = true;
        switch (J.Str(evt, "type"))
        {
            case "scan_start":
                StartScan(evt);
                break;

            case "scan_stage":
            {
                if (_phase is not ("running" or "paused")) StartScan(new JsonObject { ["label"] = _label.Length > 0 ? _label : "Threat scan" });
                var list = J.Arr(evt, "stages");
                var stages = new List<SvStage>();
                int i = 0;
                foreach (var n in list)
                {
                    if (n is JsonObject s)
                    {
                        var key = s["key"] != null ? J.Str(s, "key") : i.ToString(CultureInfo.InvariantCulture);
                        var label = J.Str(s, "label") is { Length: > 0 } lb ? lb : J.Str(s, "key") is { Length: > 0 } kk ? kk : "Stage " + (i + 1);
                        var st = J.Str(s, "state");
                        stages.Add(new SvStage(key, label, StateWord.ContainsKey(st) ? st : "wait"));
                    }
                    i++;
                }
                _stages = stages.Count > 0 ? stages : null;
                if (_stages != null && _stages.Any(s => s.State == "run")) { _done = 0; _total = 0; }
                RenderStages();
                break;
            }

            case "scan_progress":
            {
                if (_phase is not ("running" or "paused"))
                    StartScan(new JsonObject { ["label"] = _label.Length > 0 ? _label : "Threat scan", ["total"] = evt["total"]?.DeepClone() });
                if (J.Num(evt, "done") is double d) _done = (long)d;
                if (J.Num(evt, "total") is double t) _total = (long)t;
                if (evt["path"] is JsonValue pv && pv.TryGetValue(out string? ps)) _path = ps ?? "";
                if (J.Num(evt, "scanned") is double sc) _scanned = (long)sc;
                else if (_stages == null && J.Num(evt, "done") is double d2) _scanned = Math.Max(_scanned, (long)d2);   // old backends
                if (J.Num(evt, "detections") is double det)
                {
                    if (det > _det) AkariBurst();      // something new turned up
                    _det = (long)det;
                }
                if (_det > 0 && _rain.Tint != 1) SetScene(null, 1);
                break;
            }

            case "scan_paused":
                if (_phase is "running" or "paused") ApplyPaused(J.Bool(evt, "paused"));
                break;

            case "scan_done":
            {
                bool failed = J.Bool(evt, "failed") && !J.Bool(evt, "stopped");
                bool stopped = J.Bool(evt, "stopped") || failed;         // either way it did not get to the end
                _phase = failed ? "failed" : stopped ? "stopped" : "done";
                _unread = J.Long(evt, "errors"); _closed = J.Long(evt, "folders_unread");
                _counts = evt["counts"] as JsonObject;
                if (_counts != null)
                {
                    long risky = J.Long(_counts, "critical") + J.Long(_counts, "high") + J.Long(_counts, "medium");
                    _det = Math.Max(_det, risky);
                }
                if (J.Num(evt, "scanned") is double sc) _scanned = (long)sc;
                else if (J.Num(evt, "files") is double f) _scanned = Math.Max(_scanned, (long)f);
                _finalSecs = J.Num(evt, "seconds") ?? ElapsedSecs();
                _pausedAt = null;
                if (J.Str(evt, "kind") is { Length: > 0 } k) _kind = k;
                if (_stages != null)
                {
                    foreach (var s in _stages)
                    {
                        if (s.State == "run") s.State = stopped ? "skip" : "done";
                        else if (s.State == "wait" && stopped) s.State = "skip";
                    }
                    RenderStages();
                }
                _busyPause = false; _stopping = false;
                bool alert = _det > 0;
                if (alert && !stopped && _phase == "done" && _burstUntil == DateTime.MinValue) AkariBurst();
                SetScene(stopped ? "stopped" : alert ? "settled" : "sweep", alert ? 1 : 0);
                break;
            }
            default:
                return;
        }
        Paint();
    }

    void ApplyPaused(bool p)
    {
        // each pause and each resume arrives twice: as the answer to the button and as the engine's event
        if (p) _pausedAt ??= DateTime.UtcNow;
        else if (_pausedAt is DateTime at) { _t0 += DateTime.UtcNow - at; _pausedAt = null; }
        _phase = p ? "paused" : "running";
        SetScene(p ? "paused" : "run", null);
    }

    void SetScene(string? mode, int? tint)
    {
        _rain.SetScene(mode, tint);
        AkariScene();
    }

    // ------------------------------------------------------------------ Akari

    void AkariScene()
    {
        _akTimer.Stop();
        var now = DateTime.UtcNow;
        string clip;
        if (Reduced || _phase is "paused" or "stopped" or "failed" or "idle") clip = "still";
        else if (now < _burstUntil)
        {
            clip = "burst";
            _akTimer.Interval = _burstUntil - now + TimeSpan.FromMilliseconds(16);
            _akTimer.Start();
        }
        else if (_phase == "running") clip = "scan";
        else clip = _det > 0 ? "review" : "focus";
        if (_akari.Clip != clip) _akari.Clip = clip;
    }

    void AkariBurst() { _burstUntil = DateTime.UtcNow.AddMilliseconds(Buddy.BurstMs); AkariScene(); }

    // ------------------------------------------------------------------ actions

    async void TogglePause()
    {
        if (_busyPause || _stopping || _phase is not ("running" or "paused")) return;
        bool wantPause = _phase == "running";
        _busyPause = true; _note = ""; Paint();
        var r = await _call(wantPause ? "pause_scan" : "resume_scan");
        if (J.IsErr(r)) _note = J.Str(r, "error") is { Length: > 0 } e ? "Could not " + (wantPause ? "pause" : "resume") + ": " + e : "";
        else if (r is JsonObject o && o["paused"] is JsonValue pv && pv.TryGetValue(out bool paused) && _phase is "running" or "paused") ApplyPaused(paused);
        _busyPause = false;
        Paint();
    }

    async void CancelScan()
    {
        if (_stopping || _phase is not ("running" or "paused")) return;
        _stopping = true; _note = ""; Paint();
        var r = await _call("stop_scan");
        if (J.IsErr(r)) { _stopping = false; _note = J.Str(r, "error") is { Length: > 0 } e ? "Could not stop: " + e : "Could not stop the scan."; }
        Paint();
    }

    // ------------------------------------------------------------------ rendering

    double ElapsedSecs()
    {
        if (_finalSecs != null) return _finalSecs.Value;
        return _t0 != DateTime.MinValue ? ((_pausedAt ?? DateTime.UtcNow) - _t0).TotalSeconds : 0;
    }

    static string FmtDur(double sec)
    {
        long s0 = (long)Math.Max(0, Math.Floor(sec));
        long h = s0 / 3600, m = s0 % 3600 / 60, s = s0 % 60;
        return h + ":" + m.ToString("00") + ":" + s.ToString("00");
    }

    static string Plural(long n, string word) => Fmt.Num(n) + " " + word + (n == 1 ? "" : "s");

    static string ShortPath(string p, int max)
    {
        if (p.Length <= max) return p;
        int cut = p.Length - (max - 1);
        int slash = p.IndexOf('\\', cut);                 // prefer cutting at a folder boundary
        return "…" + (slash > 0 && slash < cut + 16 ? p[slash..] : p[cut..]);
    }

    void TickClock()
    {
        _dur.Text = FmtDur(ElapsedSecs());
        bool run = _shown && IsVisible && _phase is "running" or "paused";
        if (run && _shown && IsVisible) { if (!_clock.IsEnabled) _clock.Start(); }
        else _clock.Stop();
    }

    void RenderStages()
    {
        _stagesList.Children.Clear();
        _rows.Clear();
        if (_stages == null) return;
        for (int i = 0; i < _stages.Count; i++)
        {
            var row = new SvStageRow(i, i > 0);
            _rows.Add(row);
            _stagesList.Children.Add(row.Root);
        }
    }

    string SummaryText()
    {
        long det = _det;
        var items = Plural(_scanned, "item");
        var dur = FmtDur(ElapsedSecs());
        var parts = new List<string>();
        foreach (var k in new[] { "critical", "high", "medium" }) if (J.Long(_counts, k) > 0) parts.Add(Fmt.Num(J.Long(_counts, k)) + " " + k);
        var detLine = Plural(det, "detection") + (parts.Count > 0 ? " (" + string.Join(", ", parts) + ")" : "");
        var missed = (_unread > 0 ? " " + Plural(_unread, "file") + " could not be scanned." : "")
            + (_closed > 0 ? " " + Plural(_closed, "folder") + " could not be opened." : "");
        if (_phase == "failed")
            return "The scan did not finish. " + (det > 0 ? detLine + " in the " + items + " it checked." : "Nothing risky in the " + items + " it checked.") + missed;
        if (_phase == "stopped")
            return "Stopped after " + items + " in " + dur + ". " + (det > 0 ? detLine + " so far." : "Nothing risky found before it stopped.") + missed;
        if (det > 0) return detLine + ". " + items + " scanned in " + dur + "." + missed;
        return "No threats found. " + items + " scanned in " + dur + "." + missed;
    }

    void LedLook()
    {
        bool alert = _det > 0;
        string accent = alert ? "Critical" : "Rust";
        if (_phase == "paused")
        {
            _led.Background = Brushes.Transparent;
            _led.BorderThickness = new Thickness(1.5);
            _led.SetResourceReference(Border.BorderBrushProperty, accent);
        }
        else
        {
            _led.BorderThickness = new Thickness(0);
            _led.SetResourceReference(Border.BackgroundProperty, alert ? "Critical" : _phase == "running" ? "Rust" : _phase == "done" ? "Ok" : _phase == "failed" ? "High" : "Ink3");
        }
        bool pulse = _phase == "running" && !Reduced && _shown && IsVisible;
        if (pulse && !_ledPulsing)
        {
            var a = new DoubleAnimation(1, 0.35, TimeSpan.FromSeconds(0.8)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } };
            Motion.Loop(_led, OpacityProperty, a, _led);
            _ledPulsing = true;
        }
        else if (!pulse && _ledPulsing)
        {
            _led.BeginAnimation(OpacityProperty, null);
            _led.Opacity = 1;
            _ledPulsing = false;
        }
    }

    void Dial(string ph, bool active, bool alert)
    {
        double part = _total > 0 ? Math.Min(1, (double)_done / _total) : 0;
        int steps = _stages?.Count ?? 0, over = _stages?.Count(s => s.State is "done" or "skip") ?? 0;
        bool well = ph == "done" && !alert && _unread == 0 && _closed == 0;
        string sign = active || ph == "idle" ? "" : ph == "stopped" ? "stopped" : alert || ph == "failed" || !well ? "look" : "well";
        _far.SetResourceReference(Ring.FillProperty, alert ? "Critical" : sign switch { "well" => "Ok", "look" => "High", "stopped" => "Ink3", _ => "Rust" });
        _far.To(sign is "well" or "look" ? 1 : steps > 0 ? Math.Min(1, (over + (over < steps ? part : 0)) / steps) : part);
        _farT.Text = !active ? "" : steps > 0 ? Math.Min(over + 1, steps) + "/" + steps : _total > 0 ? Math.Floor(part * 100) + "%" : "";
        if (sign == _sealed) { if (sign != "") _seal.SetResourceReference(Shape.StrokeProperty, alert ? "Critical" : sign == "well" ? "Ok" : sign == "look" ? "High" : "Ink3"); return; }
        _sealed = sign;
        _seal.Data = sign == "" ? null : Geometry.Parse(sign switch { "well" => "M5.5 12.6 L10.2 17.2 L18.8 7.4", "look" => "M12 5.5 L12 13.5 M12 18 L12 18.01", _ => "M7 12 L17 12" });
        _seal.SetResourceReference(Shape.StrokeProperty, alert ? "Critical" : sign == "well" ? "Ok" : sign == "look" ? "High" : "Ink3");
        if (sign != "") Feel.Pop((FrameworkElement)_seal.Parent, 0.4, 520);
    }

    void Paint()
    {
        string ph = _phase;
        bool active = ph is "running" or "paused";
        bool alert = _det > 0;
        LedLook();
        _labelT.Text = _label.Length > 0 ? _label : "Threat scan";
        Ui.Say(_title, ph == "paused" ? "Paused"
            : ph == "done" ? "Threat scan complete"
            : ph == "stopped" ? "Scan stopped"
            : ph == "failed" ? "The scan did not finish"
            : ph == "running" ? (_stopping ? "Stopping…" : "Threat scan in progress…")
            : "Ready to scan");
        bool showPath = active && _path.Length > 0;
        _pathT.Text = showPath ? ShortPath(_path, 78) : active ? "Preparing…" : "";
        _pathT.ToolTip = showPath ? _path : null;

        Dial(ph, active, alert);
        Feel.Count(_scannedT, _scanned, 300);
        _detT.Text = Fmt.Num(_det);
        _detT.SetResourceReference(TextBlock.ForegroundProperty, alert ? "Critical" : "Ink");
        _detSq.Visibility = alert ? Visibility.Visible : Visibility.Collapsed;
        if (alert != _glow)
        {
            _glow = alert;
            _akari.Effect = new DropShadowEffect { BlurRadius = alert ? 16 : 10, ShadowDepth = 0, Color = alert ? Color.FromRgb(0x3a, 0x22, 0x0e) : Color.FromRgb(0x0a, 0x0c, 0x0e), Opacity = 0.9 };
        }
        TickClock();

        // stage checklist, or the old single progress line when the backend sends no scan_stage
        bool hasStages = _stages != null;
        _stagesBox.Visibility = hasStages ? Visibility.Visible : Visibility.Collapsed;
        if (hasStages)
        {
            for (int i = 0; i < _rows.Count && i < _stages!.Count; i++)
            {
                var s = _stages[i];
                string txt = StateWord[s.State];
                double? frac = null;
                if (s.State == "run")
                {
                    if (ph == "paused") txt = "paused";
                    else if (_total > 0) txt = Fmt.Num(Math.Min(_done, _total)) + " / " + Fmt.Num(_total);
                    frac = _total > 0 ? Math.Min(1, (double)_done / _total) : null;
                }
                _rows[i].Paint(s, txt, frac, ph == "paused", Reduced);
            }
        }
        bool showProg = !hasStages && active;
        _prog.Visibility = showProg ? Visibility.Visible : Visibility.Collapsed;
        if (showProg)
        {
            bool known = _total > 0;
            _progLabel.Text = ph == "paused" ? "Paused" : known ? "Scanning files" : "Listing files";
            _progCount.Text = known ? Fmt.Num(Math.Min(_done, _total)) + " of " + Fmt.Num(_total) : "";
            _progBar.Set(known ? Math.Min(1, (double)_done / _total) : null, ph == "paused", Reduced);
        }

        bool finished = ph is "done" or "stopped" or "failed";
        _summary.Visibility = finished ? Visibility.Visible : Visibility.Collapsed;
        if (finished) _summary.Text = SummaryText();
        _summary.SetResourceReference(TextBlock.ForegroundProperty, alert ? "Ink" : "Ink2");
        _note_.Visibility = _note.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        _note_.Text = _note;

        _pause.Visibility = finished ? Visibility.Collapsed : Visibility.Visible;
        _pause.Content = ph == "paused" ? "Resume" : "Pause";
        _pause.IsEnabled = active && !_busyPause && !_stopping;
        _cancel.Visibility = finished ? Visibility.Collapsed : Visibility.Visible;
        _cancel.Content = _stopping ? "Stopping…" : "Cancel";
        _cancel.IsEnabled = active && !_stopping;
        _results.Visibility = finished ? Visibility.Visible : Visibility.Collapsed;
        _close.Visibility = finished ? Visibility.Visible : Visibility.Collapsed;
    }
}

/// <summary>One stage of the threat scan: its key, label and state (done | run | wait | skip).</summary>
internal sealed class SvStage
{
    public SvStage(string key, string label, string state) { Key = key; Label = label; State = state; }
    public string Key, Label, State;
}

/// <summary>A row of the stage checklist (.sv-stage): icon, label, state, and while running a lighter ground and a
/// progress hairline along the bottom.</summary>
internal sealed class SvStageRow
{
    public readonly Grid Root;
    readonly TextBlock _label, _state;
    readonly ContentControl _icon;
    readonly Border _back = new() { CornerRadius = new CornerRadius(6) };
    readonly SvSlide _hair;
    string _iconKey = "";

    public SvStageRow(int i, bool ruleAbove)
    {
        Root = new Grid { MinHeight = 44 };
        Root.Children.Add(_back);
        var body = new Grid { Margin = new Thickness(13, 0, 13, 0) };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        _icon = new ContentControl { Width = 16, Height = 16, VerticalAlignment = VerticalAlignment.Center, Focusable = false, IsTabStop = false };
        _label = new TextBlock { FontSize = 14, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
        _state = new TextBlock { FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center };
        Grid.SetColumn(_label, 2); Grid.SetColumn(_state, 4);
        body.Children.Add(_icon); body.Children.Add(_label); body.Children.Add(_state);
        if (ruleAbove)
        {
            var top = new Rectangle { Height = 1, VerticalAlignment = VerticalAlignment.Top };
            top.SetResourceReference(Shape.FillProperty, "Line2");
            Root.Children.Add(top);
        }
        Root.Children.Add(body);
        _hair = new SvSlide(2, null, 0.75) { VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(6, 0, 6, 0), Visibility = Visibility.Collapsed };
        Root.Children.Add(_hair);
    }

    public void Paint(SvStage s, string stateText, double? frac, bool held, bool reduced)
    {
        bool run = s.State == "run";
        _label.Text = s.Label;
        _state.Text = stateText;
        if (run) _back.SetResourceReference(Border.BackgroundProperty, "Raised"); else _back.Background = Brushes.Transparent;
        _label.SetResourceReference(TextBlock.ForegroundProperty, s.State is "done" or "run" ? "Ink" : s.State is "wait" or "skip" ? "Ink3" : "Ink2");
        _label.FontWeight = run ? FontWeights.SemiBold : FontWeights.Normal;
        _label.TextDecorations = s.State == "skip" ? TextDecorations.Strikethrough : null;
        _state.SetResourceReference(TextBlock.ForegroundProperty, run ? "Ink2" : "Ink3");
        _hair.Visibility = run ? Visibility.Visible : Visibility.Collapsed;
        if (run) _hair.Set(frac, held, reduced);
        var key = s.State + (run && held ? ":held" : "") + (reduced ? ":r" : "");
        if (key != _iconKey) { _iconKey = key; _icon.Content = Icon(s.State, held, reduced); }
    }

    static FrameworkElement Icon(string state, bool held, bool reduced)
    {
        switch (state)
        {
            case "done":
            {
                var p = new Path { Data = Geometry.Parse("M3.2,8.4 L6.3,11.5 L12.8,4.5"), StrokeThickness = 1.8, StrokeStartLineCap = PenLineCap.Square, StrokeEndLineCap = PenLineCap.Square, Width = 16, Height = 16 };
                p.SetResourceReference(Shape.StrokeProperty, "Ok");
                return p;
            }
            case "run":
            {
                if (held)
                {
                    var b = new Border { Width = 10, Height = 10, BorderThickness = new Thickness(3, 0, 3, 0), CornerRadius = new CornerRadius(1) };
                    b.SetResourceReference(Border.BorderBrushProperty, "Rust");
                    return b;
                }
                var g = new Grid { Width = 12, Height = 12 };
                var ring = new Ellipse { StrokeThickness = 1.5 };
                ring.SetResourceReference(Shape.StrokeProperty, "Line3");
                g.Children.Add(ring);
                // the rust quarter (border-top-color); with reduced motion a still half (top and right)
                double r = 5.25, c = 6, k = r * Math.Sqrt(0.5);
                var start = new Point(c - k, c - k);
                var end = reduced ? new Point(c + k, c + k) : new Point(c + k, c - k);
                var fig = new PathFigure { StartPoint = start, IsClosed = false };
                fig.Segments.Add(new ArcSegment(end, new Size(r, r), 0, false, SweepDirection.Clockwise, true));
                var arc = new Path { Data = new PathGeometry(new[] { fig }), StrokeThickness = 1.5 };
                arc.SetResourceReference(Shape.StrokeProperty, "Rust");
                g.Children.Add(arc);
                if (!reduced)
                {
                    var rt = new RotateTransform(0, 6, 6);
                    g.RenderTransform = rt;
                    Motion.Loop(rt, RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(0.85)) { RepeatBehavior = RepeatBehavior.Forever }, g);
                }
                return g;
            }
            case "skip":
            {
                var d = new Rectangle { Width = 9, Height = 1.5 };
                d.SetResourceReference(Shape.FillProperty, "Ink3");
                return d;
            }
            default:
            {
                var d = new Rectangle { Width = 4, Height = 4, Opacity = 0.7 };
                d.SetResourceReference(Shape.FillProperty, "Ink3");
                return d;
            }
        }
    }
}

/// <summary>A thin progress line: a width for known progress, or an 18% piece sliding along while it is not known
/// (frozen while paused; a faint full line with reduced motion).</summary>
internal sealed class SvSlide : Grid
{
    readonly Rectangle _ind;
    readonly TranslateTransform _tt = new();
    readonly double _opacity;
    double? _frac = 0;
    bool _held, _reduced;
    double _animW = -1;

    public SvSlide(double height, string? track, double opacity)
    {
        Height = height;
        ClipToBounds = true;
        _opacity = opacity;
        if (track != null)
        {
            var t = new Rectangle();
            t.SetResourceReference(Shape.FillProperty, track);
            Children.Add(t);
        }
        _ind = new Rectangle { HorizontalAlignment = HorizontalAlignment.Left, RenderTransform = _tt, Opacity = opacity, Width = 0 };
        _ind.SetResourceReference(Shape.FillProperty, "Rust");
        Children.Add(_ind);
        SizeChanged += (_, _) => Apply(false);
    }

    public void Set(double? frac, bool held, bool reduced)
    {
        bool modeChange = (frac == null) != (_frac == null) || held != _held || reduced != _reduced;
        _frac = frac; _held = held; _reduced = reduced;
        Apply(modeChange);
    }

    void Apply(bool modeChange)
    {
        double w = ActualWidth;
        if (w <= 0) return;
        if (_frac != null)
        {
            StopSlide(false);
            _ind.Opacity = _opacity;
            double target = w * _frac.Value;
            if (_reduced) { _ind.BeginAnimation(WidthProperty, null); _ind.Width = target; }
            else _ind.BeginAnimation(WidthProperty, new DoubleAnimation(target, TimeSpan.FromMilliseconds(300)));
            return;
        }
        _ind.BeginAnimation(WidthProperty, null);
        if (_reduced)
        {
            StopSlide(false);
            _ind.Width = w;
            _ind.Opacity = 0.3;
            return;
        }
        _ind.Opacity = _opacity;
        _ind.Width = w * 0.18;
        if (_held) { StopSlide(true); return; }
        if (_animW != w || modeChange)
        {
            _animW = w;
            var a = new DoubleAnimation(0, w * 0.82, TimeSpan.FromSeconds(1.5)) { RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase { EasingMode = EasingMode.EaseInOut } };
            Motion.Loop(_tt, TranslateTransform.XProperty, a, _ind);
        }
    }

    void StopSlide(bool keepPlace)
    {
        var x = _tt.X;
        _tt.BeginAnimation(TranslateTransform.XProperty, null);
        _tt.X = keepPlace ? x : 0;
        _animW = -1;
    }
}

/// <summary>
/// The code rain (scanview.js `cv`): a 260×190 field of 0/1 glyphs in 9 px cells. Drops fall while the scan runs,
/// dimmed while paused; a bright band sweeps down after a clean finish; amber once there is a detection. 30 frames a
/// second, only while shown; a still field with reduced motion.
/// </summary>
internal sealed class SvRain : FrameworkElement
{
    const int Wd = 260, Ht = 190, Cell = 9, Steps = 40;
    const double FontPx = 10.5, RainA = 0.5, FieldA = 0.1, SweepS = 1.1;
    static readonly Color[,] Colors =
    {
        { Color.FromRgb(0x3f, 0xd6, 0x8a), Color.FromRgb(0xb6, 0xff, 0xd6) },
        { Color.FromRgb(0xff, 0x9b, 0x3d), Color.FromRgb(0xff, 0xe2, 0xc4) },
    };

    sealed class RainDrop { public int C; public double Y, V; public int Len, Row; }

    readonly int _cols = Wd / Cell, _rows = Ht / Cell;
    readonly byte[] _bits;
    readonly float[] _inten;
    readonly byte[] _head;
    readonly List<RainDrop> _drops = new();
    readonly Random _rnd = new();
    bool _hasRain;
    public string Mode { get; private set; } = "idle";
    public int Tint { get; private set; }
    double _sweepT;
    DateTime? _sweepStart;
    int _sweepRow = -1;
    readonly DispatcherTimer _timer = new(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(1000.0 / 30) };
    readonly Stopwatch _sw = new();
    double _last = -1;
    public bool Shown;
    readonly Dictionary<int, FormattedText> _glyphs = new();
    double _ppd = 1;

    public SvRain()
    {
        Width = Wd; Height = Ht;
        IsHitTestVisible = false;
        _bits = new byte[_cols * _rows];
        for (int i = 0; i < _bits.Length; i++) _bits[i] = (byte)(_rnd.NextDouble() < 0.5 ? 1 : 0);
        _inten = new float[_cols * _rows];
        _head = new byte[_cols * _rows];
        InitDrops();
        _timer.Tick += (_, _) => Frame();
        IsVisibleChanged += (_, _) => Kick();
        Unloaded += (_, _) => { Motion.Changed -= Kick; _timer.Stop(); };
        Loaded += (_, _) => { Motion.Changed -= Kick; Motion.Changed += Kick; Kick(); };
    }

    double Rand(double a, double b) => a + _rnd.NextDouble() * (b - a);

    RainDrop NewDrop(int c, bool initial) => new()
    {
        C = c,
        Y = initial ? Rand(-_rows * 0.8, _rows) : -Rand(0, _rows * 0.7),     // negative start = a pause before it falls
        V = Rand(4.5, 13),                                                    // rows per second
        Len = (int)Math.Round(Rand(4, 11)),
        Row = -999,
    };

    public void InitDrops()
    {
        _drops.Clear();
        for (int c = 0; c < _cols; c++) _drops.Add(NewDrop(c, true));
    }

    public void SetScene(string? mode, int? tint)
    {
        if (tint != null) Tint = tint.Value;
        if (mode != null && mode != Mode)
        {
            Mode = mode;
            if (mode == "sweep") { _sweepT = 0; _sweepStart = null; _sweepRow = -1; }
        }
        InvalidateVisual();
        Kick();
    }

    bool WantLoop => Shown && IsVisible && Motion.Seen && !Buddy.ReducedMotion && (Mode == "run" || Mode == "sweep");

    public void Kick()
    {
        if (WantLoop)
        {
            if (!_timer.IsEnabled) { _last = -1; _sw.Restart(); _timer.Start(); }
        }
        else _timer.Stop();
    }

    void Frame()
    {
        if (!WantLoop) { _timer.Stop(); return; }
        double now = _sw.Elapsed.TotalSeconds;
        double dt = _last < 0 ? 1.0 / 30 : Math.Min(0.1, now - _last);
        _last = now;
        if (Mode == "run") StepRain(dt);
        else if (Mode == "sweep") StepSweep();
        InvalidateVisual();
        if (!WantLoop) _timer.Stop();
    }

    void StepRain(double dt)
    {
        Array.Clear(_inten); Array.Clear(_head);
        for (int n = 0; n < _drops.Count; n++)
        {
            var d = _drops[n];
            d.Y += d.V * dt;
            if (d.Y - d.Len > _rows) { d = NewDrop(d.C, false); _drops[n] = d; }
            int hr = (int)Math.Floor(d.Y);
            if (hr != d.Row) { d.Row = hr; if (hr >= 0 && hr < _rows) _bits[hr * _cols + d.C] = (byte)(_rnd.NextDouble() < 0.5 ? 1 : 0); }
            for (int k = 0; k < d.Len; k++)
            {
                int r = hr - k;
                if (r < 0) break;
                if (r >= _rows) continue;
                int i = r * _cols + d.C;
                float v = 1 - (float)k / d.Len;
                if (v > _inten[i]) _inten[i] = v;
                if (k == 0) _head[i] = 1;
            }
        }
        Flip(0.012);
        _hasRain = true;
    }

    void Flip(double frac)
    {
        int n = (int)Math.Ceiling(_bits.Length * frac);
        for (int k = 0; k < n; k++) _bits[_rnd.Next(_bits.Length)] ^= 1;
    }

    void StepSweep()                                   // wall-clock timed, so slow frames can't stretch it
    {
        var now = DateTime.UtcNow;
        _sweepStart ??= now;
        _sweepT = Math.Min(SweepS, (now - _sweepStart.Value).TotalSeconds);
        int hr = (int)Math.Floor(_sweepT / SweepS * (_rows + 5));
        while (_sweepRow < hr)                         // glyphs re-roll as the sweep head crosses them
        {
            _sweepRow++;
            if (_sweepRow >= 0 && _sweepRow < _rows)
                for (int c = 0; c < _cols; c++) _bits[_sweepRow * _cols + c] = (byte)(_rnd.NextDouble() < 0.5 ? 1 : 0);
        }
        if (_sweepT >= SweepS) Mode = "settled";
    }

    protected override void OnDpiChanged(DpiScale oldDpi, DpiScale newDpi)
    {
        _glyphs.Clear();
        base.OnDpiChanged(oldDpi, newDpi);
    }

    FormattedText Glyph(int tint, int hd, int bit, int step)
    {
        int key = ((tint * 2 + hd) * 2 + bit) * 64 + step;
        if (_glyphs.TryGetValue(key, out var ft)) return ft;
        var col = Colors[tint, hd];
        col.A = (byte)Math.Round(255.0 * step / Steps);
        var br = new SolidColorBrush(col); br.Freeze();
        ft = new FormattedText(bit == 1 ? "1" : "0", CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            new Typeface(Ui.Mono, FontStyles.Normal, FontWeights.Medium, FontStretches.Normal), FontPx, br, _ppd);
        _glyphs[key] = ft;
        return ft;
    }

    protected override void OnRender(DrawingContext dc)
    {
        var ppd = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        if (Math.Abs(ppd - _ppd) > 0.001) { _ppd = ppd; _glyphs.Clear(); }
        bool motion = !Buddy.ReducedMotion;
        string kind = "static"; double staticA = FieldA, dim = 1;
        switch (Mode)
        {
            case "run": if (motion) kind = "rain"; else staticA = FieldA * 1.6; break;
            case "paused": if (motion && _hasRain) { kind = "rain"; dim = 0.45; } break;
            case "sweep": if (motion) kind = "sweep"; else staticA = FieldA * 1.8; break;
            case "settled": staticA = FieldA * 1.8; break;
            case "stopped": staticA = FieldA * 0.7; break;
        }
        double gx = (Wd - _cols * Cell) / 2.0, gy = (Ht - _rows * Cell) / 2.0;
        double sweepH = kind == "sweep" ? _sweepT / SweepS * (_rows + 5) : 0;
        for (int r = 0; r < _rows; r++)
        {
            double y = gy + r * Cell;
            for (int c = 0; c < _cols; c++)
            {
                int i = r * _cols + c;
                double a = staticA; int hd = 0;
                if (kind == "rain")
                {
                    a = Math.Max(FieldA * 0.6, RainA * _inten[i]) * dim; hd = _head[i];
                }
                else if (kind == "sweep")                 // a bright band falls; the field above it is a little brighter
                {
                    double d = sweepH - r;
                    if (d < 0) a = FieldA;
                    else if (d < 5) { a = FieldA + (RainA + 0.3 - FieldA) * (1 - d / 5); hd = d < 1.2 ? 1 : 0; }
                    else a = FieldA * 1.8;
                }
                int step = (int)Math.Round(Math.Clamp(a, 0, 1) * Steps);
                if (step <= 0) continue;
                var ft = Glyph(Tint, hd, _bits[i], step);
                double x = gx + c * Cell;
                dc.DrawText(ft, new Point(x + (Cell - ft.WidthIncludingTrailingWhitespace) / 2, y + (Cell - ft.Height) / 2 + 0.5));
            }
        }
    }
}
