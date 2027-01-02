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
/// The screen of a running threat scan: how far it is, the time, the items and the detections, the steps (or a single progress
/// line), the summary when it ends, and Pause/Resume, Cancel, View results and Close. Akari sits beside the heading for who has
/// her switched on. Driven by the engine's events (scan_start, scan_stage, scan_progress, scan_paused, scan_done).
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
    readonly StackPanel _root;
    readonly Akari _akari;
    readonly TextBlock _dur, _scannedT, _detT;
    readonly TextBlock _title, _pathT, _farT;
    readonly Ring _far = new() { Width = 64, Height = 64, Thickness = 5 };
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
    readonly ScanFeed _feed = new(12, numbers: false);
    readonly TextBlock _speed, _left;
    readonly DispatcherTimer _clock = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(250) };
    readonly DispatcherTimer _akTimer = new(DispatcherPriority.Background);

    static bool Reduced => Buddy.ReducedMotion;

    public ScanAnimation(Func<string, Task<JsonNode>> call)
    {
        _call = call;
        System.Windows.Automation.AutomationProperties.SetName(this, "Threat scan");

        _akari = new Akari { Width = 112, Height = 112, Margin = new Thickness(16, -24, 0, 0), VerticalAlignment = VerticalAlignment.Bottom, IsHitTestVisible = false };
        System.Windows.Automation.AutomationProperties.SetName(_akari, "Akari");
        _dur = StatValue("0:00:00");
        _scannedT = StatValue("0");
        _detT = StatValue("0");
        var stats = new System.Windows.Controls.Primitives.UniformGrid { Columns = 3 };
        stats.Children.Add(Stat("Time", _dur));
        stats.Children.Add(Stat("Items scanned", _scannedT));
        stats.Children.Add(Stat("Detections", _detT));
        // (the console also says how fast it goes; the others have less room)
        _speed = StatValue(None); _left = StatValue(None);
        var more = new[] { Stat("Files a second", _speed), Stat("Left, about", _left) };
        foreach (var m in more) stats.Children.Add(m);
        _feed.Numbers += () => { _speed.Text = _feed.Speed is { Length: > 0 } s ? s : None; _left.Text = _feed.Left is { Length: > 0 } l ? l : None; };

        _title = new TextBlock { FontSize = 20, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
        _title.SetResourceReference(TextBlock.FontFamilyProperty, "FDisplay");
        _title.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        Ui.Live(_title);
        _pathT = new TextBlock { FontFamily = Ui.Mono, FontSize = 12, Margin = new Thickness(0, 8, 0, 0), MinHeight = 17, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
        _pathT.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");

        // the ring: how many steps are done; at the end the sign of how it went
        _farT = Ui.Even(new TextBlock { FontSize = 14, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center });
        _farT.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        _seal = new Path { Width = 24, Height = 24, StrokeThickness = 2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };
        var sealBox = new Viewbox { Child = _seal, Width = 36, Height = 36 };
        _far.SetResourceReference(Ring.TrackProperty, "Raised2");
        _dial = new Grid { Width = 64, Height = 64, Margin = new Thickness(0, 0, 20, 0) };
        _dial.Children.Add(_far); _dial.Children.Add(_farT); _dial.Children.Add(sealBox);

        _stagesList = new StackPanel();
        _stagesBox = Ui.Card(_stagesList, new Thickness(0));
        _stagesBox.Visibility = Visibility.Collapsed;

        _progLabel = new TextBlock { FontWeight = FontWeights.SemiBold, FontSize = 14 };
        _progLabel.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        _progCount = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Bottom };
        _progCount.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        var progRow = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        DockPanel.SetDock(_progCount, Dock.Right);
        progRow.Children.Add(_progCount); progRow.Children.Add(_progLabel);
        _progBar = new SvSlide(3, "Line2", 1);
        var progSp = new StackPanel();
        progSp.Children.Add(progRow); progSp.Children.Add(_progBar);
        _prog = Ui.Card(progSp);
        _prog.Visibility = Visibility.Collapsed;

        _summary = new TextBlock { FontSize = 14, LineHeight = 22, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0), HorizontalAlignment = HorizontalAlignment.Left, Visibility = Visibility.Collapsed };
        _note_ = new TextBlock { FontSize = 14, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0), Visibility = Visibility.Collapsed };
        _note_.SetResourceReference(TextBlock.ForegroundProperty, "Critical");

        _pause = SvBtn("Pause", "Btn"); _pause.Click += (_, _) => TogglePause();
        _cancel = SvBtn("Cancel", "Btn"); _cancel.Click += (_, _) => CancelScan();
        _results = SvBtn("View results", "BtnPrimary"); _results.Click += (_, _) => ViewResults?.Invoke();
        _close = SvBtn("Close", "Btn"); _close.Click += (_, _) => Closed?.Invoke();
        var actions = new WrapPanel { Margin = new Thickness(0, 16, 0, 0) };
        foreach (var b in new[] { _pause, _cancel, _results, _close }) actions.Children.Add(b);

        var words = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        words.Children.Add(_title);
        words.Children.Add(_pathT);
        words.Children.Add(_summary);
        var heading = new DockPanel();
        DockPanel.SetDock(_dial, Dock.Left);
        DockPanel.SetDock(_akari, Dock.Right);
        DockPanel.SetDock(actions, Dock.Right);
        heading.Children.Add(_dial); heading.Children.Add(_akari); heading.Children.Add(words);
        _root = new StackPanel { HorizontalAlignment = HorizontalAlignment.Left };
        var headCard = Ui.Card(heading, new Thickness(20, 16, 20, 16), new Thickness(0, 0, 0, 8));
        var statCard = Ui.Card(stats, new Thickness(0), new Thickness(0, 0, 0, 8));
        // on a console the files that go by come first, with the buttons beside the title, and the steps are below
        void Look()
        {
            bool term = Theme.IsTerminal;
            heading.Children.Remove(actions);
            _root.Children.Clear();
            stats.Columns = term ? 5 : 3;
            foreach (var m in more) m.Visibility = term ? Visibility.Visible : Visibility.Collapsed;
            foreach (FrameworkElement x in stats.Children) x.Margin = new Thickness(term ? 8 : 20, 12, 8, 12);
            _dial.Visibility = term ? Visibility.Collapsed : Visibility.Visible;
            _feed.Visibility = term ? Visibility.Visible : Visibility.Collapsed;
            actions.Margin = new Thickness(term ? 16 : 0, term ? 0 : 16, 0, 0);
            _stagesBox.Margin = _prog.Margin = new Thickness(0, term ? 20 : 0, 0, 0);
            if (term) { headCard.BorderThickness = default; headCard.Padding = new Thickness(0, 0, 0, 8); heading.Children.Insert(0, actions); }
            else { headCard.ClearValue(Border.BorderThicknessProperty); headCard.Padding = new Thickness(20, 16, 20, 16); }
            foreach (var x in term ? new FrameworkElement[] { headCard, statCard, _note_, _feed, _stagesBox, _prog } : new FrameworkElement[] { headCard, statCard, _stagesBox, _prog, _note_, actions }) _root.Children.Add(x);
        }
        Look();
        Theme.Changed += () => { Look(); Paint(); };
        var page = new Grid { Margin = new Thickness(32, 0, 32, 40) };
        page.Children.Add(_root);
        page.SizeChanged += (_, e) => _root.Width = Math.Min(1120, e.NewSize.Width);
        Content = page;

        _clock.Tick += (_, _) => TickClock();
        _akTimer.Tick += (_, _) => { _akTimer.Stop(); AkariScene(); };
        IsVisibleChanged += (_, _) => { TickClock(); AkariScene(); };
        Buddy.ShownChanged += AkariScene;
        AkariScene();
        Paint();
    }

    // ------------------------------------------------------------------ building blocks

    static TextBlock StatValue(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 20, FontWeight = FontWeights.SemiBold };
        t.SetResourceReference(TextBlock.FontFamilyProperty, "FDisplay");
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return Ui.Even(t);
    }

    const string None = "–";

    static FrameworkElement Stat(string label, TextBlock value)
    {
        var l = Ui.T(label, "Hint");
        l.Margin = new Thickness(0);
        var sp = new StackPanel { Margin = new Thickness(20, 12, 8, 12) };
        sp.Children.Add(l); sp.Children.Add(value);
        return sp;
    }

    static Button SvBtn(string text, string style)
    {
        var b = new Button { Content = text, Style = Ui.S(style), MinWidth = 92, Margin = new Thickness(0, 0, 8, 8) };
        return b;
    }

    // ------------------------------------------------------------------ show / hide

    public void ShowView()
    {
        _shown = true;
        TickClock();
        AkariScene();
    }

    public void HideView()
    {
        _shown = false;
        TickClock();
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
        _feed.Begin();
        _stagesList.Children.Clear(); _rows.Clear();
        AkariScene();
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
                _feed.Progress(evt);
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
                _feed.End();
                _busyPause = false; _stopping = false;
                bool alert = _det > 0;
                if (alert && !stopped && _phase == "done" && _burstUntil == DateTime.MinValue) AkariBurst();
                AkariScene();
                break;
            }
            default:
                return;
        }
        Paint();
    }

    /// <summary>A file that the scan has something to say about.</summary>
    public void Found(JsonObject item) => _feed.Found(item);

    void ApplyPaused(bool p)
    {
        // each pause and each resume arrives twice: as the answer to the button and as the engine's event
        if (p) _pausedAt ??= DateTime.UtcNow;
        else if (_pausedAt is DateTime at) { _t0 += DateTime.UtcNow - at; _pausedAt = null; }
        _phase = p ? "paused" : "running";
        _feed.Pause(p);
        AkariScene();
    }

    // ------------------------------------------------------------------ Akari

    void AkariScene()
    {
        _akTimer.Stop();
        _akari.Visibility = Buddy.Shown ? Visibility.Visible : Visibility.Collapsed;
        if (!Buddy.Shown) return;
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
        Ui.Say(_title, ph == "paused" ? "Paused"
            : ph == "done" ? "Threat scan complete"
            : ph == "stopped" ? "Scan stopped"
            : ph == "failed" ? "The scan did not finish"
            : ph == "running" ? (_stopping ? "Stopping…" : "Threat scan in progress…")
            : "Ready to scan");
        // (without the ring, the title says by its colour how it went)
        _title.SetResourceReference(TextBlock.ForegroundProperty, !Theme.IsTerminal || ph is "idle" or "stopped" ? "Ink" : active ? "Rust" : alert ? "Critical" : ph == "done" && _unread == 0 && _closed == 0 ? "Ok" : "High");
        bool showPath = active && _path.Length > 0;
        _pathT.Text = showPath ? ShortPath(_path, 78) : active ? "Preparing…" : "";
        _pathT.ToolTip = showPath ? _path : null;
        _pathT.Visibility = active && !(Theme.IsTerminal && showPath) ? Visibility.Visible : Visibility.Collapsed;

        Dial(ph, active, alert);
        Feel.Count(_scannedT, _scanned, 300);
        _detT.Text = Fmt.Num(_det);
        _detT.SetResourceReference(TextBlock.ForegroundProperty, alert ? "Critical" : "Ink");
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
    readonly Border _back = new();
    readonly SvSlide _hair;
    string _iconKey = "";

    public SvStageRow(int i, bool ruleAbove)
    {
        Root = new Grid { MinHeight = 44 };
        Root.Children.Add(_back);
        var body = new Grid { Margin = new Thickness(20, 0, 20, 0) };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        _icon = new ContentControl { Width = 16, Height = 16, VerticalAlignment = VerticalAlignment.Center, Focusable = false, IsTabStop = false };
        _label = new TextBlock { FontSize = 14, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
        _state = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
        Grid.SetColumn(_label, 2); Grid.SetColumn(_state, 4);
        body.Children.Add(_icon); body.Children.Add(_label); body.Children.Add(_state);
        if (ruleAbove)
        {
            var top = new Rectangle { Height = 1, VerticalAlignment = VerticalAlignment.Top };
            top.SetResourceReference(Shape.FillProperty, "Line2");
            Root.Children.Add(top);
        }
        Root.Children.Add(body);
        _hair = new SvSlide(2, null, 0.75) { VerticalAlignment = VerticalAlignment.Bottom, Visibility = Visibility.Collapsed };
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
                    var b = new Border { Width = 10, Height = 10, BorderThickness = new Thickness(3, 0, 3, 0), CornerRadius = new CornerRadius(Theme.IsTerminal ? 0 : 1) };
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
