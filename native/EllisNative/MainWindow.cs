// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;
using Ellis.Controls;
using Ellis.Views;
using WF = System.Windows.Forms;

namespace Ellis;

/// <summary>
/// The Ellis window: the sidebar (logo, sections, Akari, the real-time line and the version), the status bar, the
/// notices and the page for the open section. The same layout as index.html, built from WPF controls.
/// </summary>
public sealed class MainWindow : Window
{
    readonly bool _tray;
    readonly Store S = Store.I;
    readonly Dictionary<string, RadioButton> _nav = new();
    readonly Dictionary<string, TextBlock> _navN = new();
    readonly Dictionary<string, FrameworkElement> _views = new();
    readonly ContentControl _host = new() { Focusable = false };
    readonly StackPanel _notices = new() { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 8, 16, 0), MaxWidth = 520 };
    readonly Grid _overlay = new() { Visibility = Visibility.Collapsed };
    readonly Akari _buddy = new() { Width = 112, Height = 112, Cursor = Cursors.Hand, HorizontalAlignment = HorizontalAlignment.Left };
    readonly TranslateTransform _hop = new();
    readonly TextBlock _say = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 10), MinHeight = 18 };
    readonly Rectangle _watchSq = new() { Width = 7, Height = 7, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock _watch = new() { FontSize = 10.5, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
    readonly TextBlock _ver = new() { FontSize = 10.5, Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap };
    // status bar
    readonly Border _sb = new() { Height = 32, BorderThickness = new Thickness(0, 0, 0, 1) };
    readonly Ellipse _sbDot = new() { Width = 8, Height = 8, Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
    readonly TextBlock _sbText = new() { FontWeight = FontWeights.Bold };
    readonly TextBlock _sbAv = new(), _sbJob = new(), _sbQ = new(), _sbScore = new();
    WF.NotifyIcon? _ni;
    WF.ToolStripMenuItem? _niToggle;
    bool _quitting;

    public MainWindow(bool tray)
    {
        _tray = tray;
        Title = "Ellis";
        // A small or strongly scaled screen has less room than the usual minimum (1920x1080 at 200% leaves 960x492):
        // a taller window is centred with its title bar above the edge of the screen, out of reach.
        var wa = SystemParameters.WorkArea;
        MinWidth = Math.Min(980, wa.Width); MinHeight = Math.Min(620, wa.Height);
        Width = Math.Max(MinWidth, Math.Min(1240, wa.Width - 40));
        Height = Math.Max(MinHeight, Math.Min(780, wa.Height - 80));
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Icon = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Resources/ellis.ico"));
        FontFamily = (FontFamily)Application.Current.Resources["FText"];
        FontSize = 13.5;
        SetResourceReference(BackgroundProperty, "Paper");
        SetResourceReference(ForegroundProperty, "Ink");
        UseLayoutRounding = true;
        SmoothScroll.Attach(this);
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
        AllowDrop = false;              // nothing in Ellis takes drops (the page blocked them too)
        Content = Build();
        Closing += OnClosing;
        S.OnScreen = false;
        Motion.Changed += () => { if (S.LogShown) S.AlertsSeen(); };
        IsVisibleChanged += (_, _) => OnScreen(IsVisible && WindowState != WindowState.Minimized);
        StateChanged += (_, _) => OnScreen(IsVisible && WindowState != WindowState.Minimized);
        Theme.Changed += () => { RenderStatusbar(); RenderSide(); Theme.TitleBar(this); };
        SourceInitialized += (_, _) => Theme.TitleBar(this);
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (e.Category == Microsoft.Win32.UserPreferenceCategory.General) Dispatcher.BeginInvoke(() => { Theme.Reapply(); Buddy.Tick(); });
        };
    }

    // ================================================================= layout

    UIElement Build()
    {
        var root = new Grid();
        root.SetResourceReference(Panel.BackgroundProperty, "Paper");
        root.SetResourceReference(TextElement.ForegroundProperty, "Ink");
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(188) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        root.Children.Add(BuildSide());
        var main = new Grid();
        main.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        main.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        main.Children.Add(BuildStatusbar());
        Grid.SetRow(_host, 1);
        main.Children.Add(_host);
        Grid.SetRow(_notices, 1);
        Panel.SetZIndex(_notices, 10);
        main.Children.Add(_notices);
        Grid.SetColumn(main, 1);
        root.Children.Add(main);
        Grid.SetColumnSpan(_overlay, 2);
        Panel.SetZIndex(_overlay, 50);
        _overlay.SetResourceReference(Panel.BackgroundProperty, "Paper");
        root.Children.Add(_overlay);
        return root;
    }

    UIElement BuildSide()
    {
        var side = new Border { BorderThickness = new Thickness(0, 0, 1, 0) };
        side.SetResourceReference(Border.BackgroundProperty, "Surface");
        side.SetResourceReference(Border.BorderBrushProperty, "Line");
        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(16, 18, 12, 20) };
        brand.Children.Add(new Mark { Width = 22, Height = 22, Margin = new Thickness(0, 0, 10, 0) });
        var bn = new TextBlock { Text = "ELLIS", FontFamily = Ui.Mono, FontSize = 13, FontWeight = FontWeights.Bold, VerticalAlignment = VerticalAlignment.Center };
        bn.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        brand.Children.Add(bn);
        g.Children.Add(brand);

        var nav = new StackPanel();
        (string key, string label)[] items =
        {
            ("overview", "Home"), ("scan", "Scan"), ("check", "System check"), ("realtime", "Real-time protection"),
            ("quarantine", "Quarantine"), ("blocked", "Blocked programs"), ("other", "Tools"), ("harden", "Harden Windows"), ("settings", "Settings"),
        };
        int i = 0;
        foreach (var (key, label) in items)
        {
            i++;
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var n = new TextBlock { Text = i.ToString("00"), FontFamily = Ui.Mono, FontSize = 10.5, VerticalAlignment = VerticalAlignment.Center };
            n.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            var t = new TextBlock { Text = label, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
            var c = new TextBlock { FontFamily = Ui.Mono, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) };
            c.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Grid.SetColumn(t, 1); Grid.SetColumn(c, 2);
            row.Children.Add(n); row.Children.Add(t); row.Children.Add(c);
            var rb = new RadioButton { Style = Ui.S("NavButton"), Content = row, Tag = key };
            AutomationName(rb, label);
            rb.Checked += (_, _) => { n.SetResourceReference(TextBlock.ForegroundProperty, "Rust"); if (S.View != key) Go(key); };
            rb.Unchecked += (_, _) => n.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            if (key == "other") rb.Margin = new Thickness(0, 14, 0, 0);       // .nav-gap
            _nav[key] = rb; _navN[key] = c;
            nav.Children.Add(rb);
        }
        var navScroll = new ScrollViewer { Content = nav, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Focusable = false };
        Grid.SetRow(navScroll, 1);
        g.Children.Add(navScroll);

        var foot = new StackPanel { Margin = new Thickness(16, 0, 16, 16) };
        var rule = new Border { Height = 1, Margin = new Thickness(-4, 0, -4, 16) };
        rule.SetResourceReference(Border.BackgroundProperty, "Line2");
        foot.Children.Add(rule);
        _buddy.RenderTransform = _hop;
        _buddy.MouseLeftButtonUp += (_, _) => Buddy.Review(Buddy.ReviewMs);       // click Akari: she has a think
        _buddy.ToolTip = "Akari";
        foot.Children.Add(_buddy);
        _say.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        foot.Children.Add(_say);
        var wl = new DockPanel();
        DockPanel.SetDock(_watchSq, Dock.Left);
        wl.Children.Add(_watchSq);
        _watch.FontFamily = Ui.Mono;
        wl.Children.Add(_watch);
        foot.Children.Add(wl);
        _ver.FontFamily = Ui.Mono;
        _ver.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
        foot.Children.Add(_ver);
        Grid.SetRow(foot, 2);
        g.Children.Add(foot);
        side.Child = g;
        Buddy.Changed += OnBuddy;
        return side;
    }

    static void AutomationName(DependencyObject d, string name) => System.Windows.Automation.AutomationProperties.SetName(d, name);

    UIElement BuildStatusbar()
    {
        _sb.SetResourceReference(Border.BackgroundProperty, "Surface");
        _sb.SetResourceReference(Border.BorderBrushProperty, "Line");
        var dp = new DockPanel { Margin = new Thickness(24, 0, 8, 0), LastChildFill = false };
        TextElementMono(dp);
        var state = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 14, 0) };
        state.Children.Add(_sbDot); state.Children.Add(_sbText);
        dp.Children.Add(state);
        foreach (var t in new[] { _sbAv, _sbJob })
        {
            var cell = Cell(t);
            DockPanel.SetDock(cell, Dock.Left);
            dp.Children.Add(cell);
        }
        foreach (var t in new[] { _sbScore, _sbQ })
        {
            var cell = Cell(t);
            DockPanel.SetDock(cell, Dock.Right);
            dp.Children.Add(cell);
        }
        _sbJob.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
        _sb.Child = dp;
        return _sb;
    }

    Border Cell(TextBlock t)
    {
        t.VerticalAlignment = VerticalAlignment.Center;
        t.TextTrimming = TextTrimming.CharacterEllipsis;
        t.MaxWidth = 280;
        var b = new Border { BorderThickness = new Thickness(1, 0, 0, 0), Padding = new Thickness(14, 0, 14, 0), Child = t };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        t.IsVisibleChanged += (_, _) => { };
        return b;
    }

    static void TextElementMono(FrameworkElement e)
    {
        TextElement.SetFontFamily(e, Ui.Mono);
        TextElement.SetFontSize(e, 10.5);
        TextElement.SetFontWeight(e, FontWeights.Medium);
        e.SetResourceReference(TextElement.ForegroundProperty, "Ink2");
    }

    // ================================================================= start

    public async void Boot()
    {
        var api = EngineClient.Instance;
        api.UiMessage += OnUi;
        api.DialogHandler = Dialogs.Handle;
        api.Exited += code => Dispatcher.BeginInvoke(() =>
        {
            if (_quitting) return;
            S.EngineStopped();
            S.Notice("critical", "The Ellis engine stopped (exit code " + code + "), so real-time protection is off. Close Ellis and open it again.", true);
            // the notice is inside the window, and most of the time Ellis is only an icon in the tray
            _ni?.ShowBalloonTip(15000, "Ellis is not protecting this PC", "The Ellis engine stopped. Quit Ellis from its tray icon and open it again.", WF.ToolTipIcon.Warning);
        });
        S.Flushed += OnFlush;
        S.NoticeRaised += (l, t, s) => Notice(l, t, s);
        S.GoRequested += v => Go(v);
        Akari.Preload();
        if (!_tray) Show();
        // The icon comes first: with an engine that never answers, everything below waits, and an Ellis started with
        // Windows would then run without a window, an icon or a word.
        StartTray();
        WatchContact();
        Border? slow = null;
        var first = S.RefreshState();
        if (await Task.WhenAny(first, Task.Delay(FirstAnswerMs)) != first && !_quitting)
        {
            S.ContactLost();
            UpdateTray();
            slow = Notice("critical", NoAnswerText, true);
            _ni?.ShowBalloonTip(15000, "Ellis is not protecting this PC", NoAnswerText, WF.ToolTipIcon.Warning);
        }
        var st = await first;
        if (_quitting) return;
        if (slow != null) _notices.Children.Remove(slow);
        if (st == null)
        {
            S.Notice("critical", "Could not talk to the Ellis engine. Try closing and reopening the app.", true);
            S.State = new JsonObject { ["version"] = Setup.Inst.Version, ["settings"] = new JsonObject(), ["realtime_on"] = false, ["quarantine_count"] = 0 };
        }
        S.Scanning = J.Bool(S.State, "scanning");
        if (J.Bool(S.State, "checking")) S.BeginCheck(false);
        if (!_tray && !J.Bool(S.State, "started_hidden")) PlayIntro();
        foreach (var v in ViewKeys.All) ViewFor(v);
        Actions.OpenTimeZone = () => { Go("settings"); ((SettingsView)ViewFor("settings")).FocusTimeZone(); };
        Pending.Changed += () =>
        {
            // the web page's "•" on Settings while changes wait for Apply
            var n = Pending.Items.Count;
            _navN["settings"].Text = n > 0 ? "•" : "";
            _navN["settings"].ToolTip = n > 0 ? "Changes not applied yet" : null;
            _navN["settings"].SetResourceReference(TextBlock.ForegroundProperty, n > 0 ? "Rust" : "Ink2");
        };
        Go("overview");
        bool needWelcome = J.Bool(S.State, "first_run");
        if (S.State?["rules_agreed"] is JsonValue ra && ra.TryGetValue(out bool agreed) && !agreed)
            ShowOverlay(new AgreeView(() => { if (needWelcome) ShowOverlay(new WelcomeView(HideOverlay)); else HideOverlay(); }));
        else if (needWelcome) ShowOverlay(new WelcomeView(HideOverlay));
        _ = S.RefreshQuarantine();
        S.Mark("side", "navn", "overview", "realtime", "settings", "scanprog", "scan", "check", "other");
        UpdateTray();
        _ = S.Call("host_ready");
        S.PollLoop();
        _ = Task.Delay(5000).ContinueWith(_ => Dispatcher.BeginInvoke(() => _ = S.RefreshState()));
        Buddy.IdleSay();
        Buddy.Tick();
#if DEBUG
        var snap = Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap").Skip(1).FirstOrDefault();
        if (snap != null) { _ = Snap(snap); return; }
#endif
        Motion.Watch(this);
    }

    /// <summary>How long the engine may take for its first answer (it loads its models first) before Ellis says so.</summary>
    public static int FirstAnswerMs = 45000;
    public const string NoAnswerText = "The Ellis engine has started but does not answer, so nothing is being watched yet. If this does not go away in a minute, quit Ellis from its tray icon and open it again.";

    /// <summary>If Ellis stops answering, stop showing the last status as if it were current.</summary>
    void WatchContact()
    {
        var lostTick = DateTime.UtcNow;
        var lt = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        lt.Tick += (_, _) =>
        {
            var gap = DateTime.UtcNow - lostTick;
            lostTick = DateTime.UtcNow;
            if (gap.TotalMilliseconds > 15000) S.LastOkAt = DateTime.UtcNow;
            if (S.LastOkAt == DateTime.MinValue || S.Lost || S.EngineGone) return;
            if ((DateTime.UtcNow - S.LastOkAt).TotalMilliseconds > Store.LostAfterMs) S.ContactLost();
        };
        lt.Start();
    }

#if DEBUG
    /// <summary>Test aid (Debug builds only): renders every page to PNG files, then quits.</summary>
    async Task Snap(string dir)
    {
        Directory.CreateDirectory(dir);
        await Task.Delay(4000);
        HideOverlay();
        foreach (var v in ViewKeys.All)
        {
            Go(v);
            await Task.Delay(2500);
            Save(System.IO.Path.Combine(dir, v + ".png"));
        }
        ShowOverlay(new AgreeView(HideOverlay)); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "agree.png"));
        ShowOverlay(new WelcomeView(HideOverlay)); await Task.Delay(2500); Save(System.IO.Path.Combine(dir, "welcome.png"));
        HideOverlay();
        Width = 980; Height = 620; Go("realtime"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-realtime.png"));
        RealtimeView.WantLog = true; Go("realtime"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-realtime-log.png"));
        // live events arriving while the log tab is open, and after leaving and coming back
        for (int k = 0; k < 3; k++)
            S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = new JsonObject { ["time"] = DateTime.Now.ToString("HH:mm:ss"), ["level"] = k == 0 ? "critical" : "medium", ["title"] = "Test event " + k, ["detail"] = "", ["path"] = "" } });
        await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-realtime-log-live.png"));
        Go("overview"); await Task.Delay(800);
        S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = new JsonObject { ["time"] = DateTime.Now.ToString("HH:mm:ss"), ["level"] = "medium", ["title"] = "Test event while away", ["detail"] = "", ["path"] = "" } });
        await Task.Delay(800); RealtimeView.WantLog = true; Go("realtime"); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-realtime-log-back.png"));
        // how many events the app holds and how many the list shows: they must be the same, however many there are
        DataGrid? log = null;
        void FindGrid(DependencyObject d)
        {
            for (int i = 0, n = VisualTreeHelper.GetChildrenCount(d); i < n && log == null; i++)
            {
                var c = VisualTreeHelper.GetChild(d, i);
                if (c is DataGrid g && g.IsVisible) { log = g; return; }
                FindGrid(c);
            }
        }
        FindGrid((DependencyObject)_host.Content);
        File.WriteAllText(System.IO.Path.Combine(dir, "eventlog.txt"), $"events {S.Events.Count}, shown {log?.Items.Count ?? -1}");
        Go("settings"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-settings.png"));
        Go("scan"); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-scan.png"));
        await WheelCheck(System.IO.Path.Combine(dir, "wheel.txt"));
        if (Environment.GetCommandLineArgs().Contains("--snap-scan"))
        {
            Width = 1240; Height = 780;
            await Actions.StartScan("threat");
            await Task.Delay(6000); Save(System.IO.Path.Combine(dir, "scan-anim-1.png"));
            for (int i = 0; i < 40 && S.Scanning; i++) await Task.Delay(3000);
            Save(System.IO.Path.Combine(dir, "scan-anim-2.png"));
            if (S.Scanning) { await S.Call("stop_scan"); await Task.Delay(3000); }
            Go("scan"); await Task.Delay(2500); Save(System.IO.Path.Combine(dir, "scan-done.png"));
        }
        QuitAll();
    }

    /// <summary>Test aid: turns the wheel on the Settings page (two notches down, later five up) and writes where the
    /// page was every 30 ms, so a test run shows it glides to the right place and stops at the top.</summary>
    async Task WheelCheck(string file)
    {
        Go("settings");
        await Task.Delay(2000);
        var page = (DependencyObject)_host.Content;
        ScrollViewer? sv = null;
        void Walk(DependencyObject d)
        {
            for (int i = 0, n = VisualTreeHelper.GetChildrenCount(d); i < n && sv == null; i++)
            {
                var c = VisualTreeHelper.GetChild(d, i);
                if (c is ScrollViewer s && s.ScrollableHeight > 300) { sv = s; return; }
                Walk(c);
            }
        }
        Walk(page);
        if (sv == null) { File.WriteAllText(file, "no scroll area found"); return; }
        var inner = (UIElement)sv.Content;
        void Turn(int delta) => inner.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta) { RoutedEvent = PreviewMouseWheelEvent });
        var down = new List<string>(); var up = new List<string>();
        Turn(-120); Turn(-120);
        for (int i = 0; i < 20; i++) { await Task.Delay(30); down.Add(sv.VerticalOffset.ToString("0")); }
        for (int i = 0; i < 5; i++) Turn(120);
        for (int i = 0; i < 20; i++) { await Task.Delay(30); up.Add(sv.VerticalOffset.ToString("0")); }
        var lines = new List<string> { "height " + sv.ScrollableHeight.ToString("0"), "down: " + string.Join(" ", down), "up: " + string.Join(" ", up) };
        // a small scrolling box inside the page: mid-scroll the wheel stays with the page; after a pause the box gets it
        ScrollViewer? box = null;
        void Inner(DependencyObject d)
        {
            for (int i = 0, n = VisualTreeHelper.GetChildrenCount(d); i < n && box == null; i++)
            {
                var c = VisualTreeHelper.GetChild(d, i);
                if (c is ScrollViewer s && s != sv && s.IsVisible && s.ScrollableHeight > 40 && !s.CanContentScroll) { box = s; return; }
                Inner(c);
            }
        }
        Inner(sv);
        if (box == null)
        {
            // an empty test folder has nothing in the page's own boxes, so put a test box at the top of the page
            Panel? host = null;
            void FirstPanel(DependencyObject d)
            {
                for (int i = 0, n = VisualTreeHelper.GetChildrenCount(d); i < n && host == null; i++)
                {
                    var c = VisualTreeHelper.GetChild(d, i);
                    if (c is StackPanel p && p.Orientation == Orientation.Vertical && p.Children.Count > 2) { host = p; return; }
                    FirstPanel(c);
                }
            }
            FirstPanel(sv);
            if (host != null)
            {
                box = new ScrollViewer { Height = 80, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = new Border { Height = 600, Background = Brushes.Transparent } };
                host.Children.Insert(0, box);
                await Task.Delay(500);
                sv.ScrollToVerticalOffset(0);
                await Task.Delay(300);
            }
        }
        if (box == null) lines.Add("no inner box with something to scroll on this page");
        else
        {
            var inside = (UIElement)box.Content;
            await Task.Delay(700);
            Turn(-120);                                                             // starts on the page
            inside.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, -120) { RoutedEvent = PreviewMouseWheelEvent });
            await Task.Delay(500);
            lines.Add($"mid-scroll over a box: page {sv.VerticalOffset:0} (want 192), box {box.VerticalOffset:0} (want 0)");
            sv.ScrollToVerticalOffset(0);
            await Task.Delay(700);
            inside.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, -120) { RoutedEvent = PreviewMouseWheelEvent });
            await Task.Delay(500);
            lines.Add($"after a pause, over the box: page {sv.VerticalOffset:0} (want 0), box {box.VerticalOffset:0} (want 96 or its end {box.ScrollableHeight:0})");
        }
        File.WriteAllLines(file, lines);
    }

    void Save(string path)
    {
        var el = (FrameworkElement)Content;
        var dpi = VisualTreeHelper.GetDpi(this);
        var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap((int)(el.ActualWidth * dpi.DpiScaleX), (int)(el.ActualHeight * dpi.DpiScaleY), dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        bmp.Render(el);
        var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
        enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
        using var f = File.Create(path);
        enc.Save(f);
    }
#endif

    public void ShowOverlay(FrameworkElement el)
    {
        _overlay.Children.Clear();
        _overlay.Children.Add(el);
        _overlay.Visibility = Visibility.Visible;
    }
    public void HideOverlay()
    {
        _overlay.Children.Clear();
        _overlay.Visibility = Visibility.Collapsed;
        S.Mark("side", "overview", "settings");
    }

    void PlayIntro()
    {
        if (Buddy.ReducedMotion) return;
        var intro = new Grid { IsHitTestVisible = false };
        intro.SetResourceReference(Panel.BackgroundProperty, "Paper");
        var sp = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        sp.Children.Add(new Image { Source = Akari.Still, Width = 220, Height = 220 });
        var nm = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 10, 0, 0) };
        nm.Children.Add(new Mark { Width = 26, Height = 26, Margin = new Thickness(0, 0, 10, 0) });
        var t = Ui.T("Ellis", "H1", size: 26, wrap: false);
        nm.Children.Add(t);
        sp.Children.Add(nm);
        intro.Children.Add(sp);
        Grid.SetColumnSpan(intro, 2);
        Panel.SetZIndex(intro, 100);
        ((Grid)Content).Children.Add(intro);
        var fade = new DoubleAnimation(1, 0, TimeSpan.FromMilliseconds(420)) { BeginTime = TimeSpan.FromMilliseconds(900) };
        fade.Completed += (_, _) => ((Grid)Content).Children.Remove(intro);
        intro.BeginAnimation(OpacityProperty, fade);
    }

    // ================================================================= navigation

    public void Go(string view)
    {
        if (!ViewKeys.All.Contains(view)) view = "overview";
        S.View = view;
        if (_nav.TryGetValue(view, out var rb) && rb.IsChecked != true) rb.IsChecked = true;
        var el = ViewFor(view);
        _host.Content = el;
        if (view == "realtime") { S.UnseenAlerts = 0; S.Mark("navn"); }
        (el as IView)?.Shown();
        S.Mark(view, "overview", "scan", "rtlog");
        if (view == "realtime") S.Mark("realtime", "rtlog");
    }

    /// <summary>Every page is made at start-up so each one hears the events meant for it (as on the web page).</summary>
    FrameworkElement ViewFor(string view)
    {
        if (!_views.TryGetValue(view, out var el))
        {
            el = view switch
            {
                "overview" => new OverviewView(),
                "scan" => new ScanView(),
                "check" => new CheckView(),
                "realtime" => new RealtimeView(),
                "quarantine" => new QuarantineView(),
                "blocked" => new BlockedView(),
                "harden" => new HardenView(),
                "settings" => new SettingsView(),
                _ => new ToolsView(),
            };
            _views[view] = el;
        }
        return el;
    }

    void OnFlush(HashSet<string> d)
    {
        if (S.State == null) return;
        if (d.Contains("side")) RenderSide();
        if (d.Contains("navn")) RenderNavCounts();
        foreach (var v in _views.Values) if (v is IView iv) { try { iv.Render(d); } catch (Exception ex) { App.LogUi("render " + iv.Key, ex); } }
        if (d.Contains("side") || d.Contains("overview") || d.Contains("scanprog") || d.Contains("checkprog") || d.Contains("statusbar")) RenderStatusbar();
        if (d.Contains("side") || d.Contains("statusbar")) UpdateTray();
    }

    void RenderSide()
    {
        var st = S.State;
        if (st == null) return;
        bool lost = S.Lost && !S.EngineGone;            // then what was last heard is not known to be true any more
        bool on = J.Bool(st, "realtime_on") && !lost, quiet = J.Bool(st, "quiet");
        _watchSq.Fill = Theme.Brush(on ? "Ok" : lost ? "High" : "Critical");
        _watch.Text = (lost ? "Ellis is not answering" : (on ? "Real-time protection on" : "Real-time protection off") + (on && quiet ? " · quiet mode" : "")).ToUpperInvariant();
        _watch.SetResourceReference(TextBlock.ForegroundProperty, on || lost ? "Ink" : "Critical");
        _watch.ToolTip = lost ? S.Protection().problems.FirstOrDefault() : on && quiet ? "A full-screen app is running, so notifications are held until it closes." : null;
        _ver.Text = "Version " + J.Str(st, "version", Setup.Inst.Version) + (J.Bool(st, "is_admin") ? " · administrator" : "");
        if (Buddy.SayKey is "watch" or "off" or "") Buddy.IdleSay();
    }

    void RenderNavCounts()
    {
        void Set(string key, long n, bool hot)
        {
            var t = _navN[key];
            t.Text = n > 0 ? Fmt.Num(n) : "";
            t.SetResourceReference(TextBlock.ForegroundProperty, hot && n > 0 ? "Rust" : "Ink2");
            t.FontWeight = hot && n > 0 ? FontWeights.Bold : FontWeights.Normal;
        }
        Set("scan", S.OpenThreats(), true);
        Set("check", S.SeriousFindings(), true);
        Set("realtime", S.UnseenAlerts, true);
        Set("quarantine", J.Long(S.State, "quarantine_count"), false);
        Set("blocked", S.GateHeld > 0 ? S.GateHeld : S.GateLocked, S.GateHeld > 0);
        Set("other", S.UpdatesPending, false);
    }

    DoubleAnimation? _pulse;
    void RenderStatusbar()
    {
        var st = S.State;
        if (st == null) return;
        _sb.Visibility = Theme.IsModern ? Visibility.Visible : Visibility.Collapsed;      // Modern only, like the page
        var mode = S.ShieldMode();
        _sbText.Text = Store.ShieldWords[mode].ToUpperInvariant();
        _sbText.SetResourceReference(TextBlock.ForegroundProperty, mode == "off" ? "Critical" : "Ink");
        _sbDot.Fill = Theme.Brush(mode switch { "armed" => "Ok", "partial" => "High", "off" => "Critical", _ => "Ink3" });
        if (mode == "armed" && !Buddy.ReducedMotion)
        {
            if (_pulse == null) { _pulse = new DoubleAnimation(1, 0.35, TimeSpan.FromSeconds(1.3)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever }; Motion.Loop(_sbDot, OpacityProperty, _pulse, _sbDot); }
        }
        else if (_pulse != null) { _sbDot.BeginAnimation(OpacityProperty, null); _pulse = null; }
        ((FrameworkElement)_sbText.Parent).ToolTip = string.Join(" ", S.Protection().problems) is { Length: > 0 } probs ? probs : null;
        var av = J.Str(st, "av_name");
        bool isDef = av == "" || av.Contains("defender", StringComparison.OrdinalIgnoreCase);
        var dm = J.Str(st, "defender_mode");
        _sbAv.Text = (dm == "active" ? (isDef ? "Defender active" : av + " active")
            : dm == "passive" ? (isDef ? "Other antivirus" : av) + " active"
            : dm == "off" ? "Defender off" : "Antivirus unknown").ToUpperInvariant();
        string job = "";
        if (S.Scanning)
        {
            var p = S.ScanProg; long tot = J.Long(p, "total");
            job = tot > 0 ? "Scan " + Math.Min(100, (int)Math.Round(J.Long(p, "done") * 100.0 / tot)) + "%" : "Scan starting";
        }
        else if (S.Checking)
        {
            var p = S.CheckProg; long steps = J.Long(p, "steps");
            job = steps > 0 ? "Check " + J.Long(p, "step") + "/" + steps : "Check starting";
        }
        else if (S.UpdInstalling) job = "Updating apps";
        _sbJob.Text = job.ToUpperInvariant();
        ((FrameworkElement)_sbJob.Parent).Visibility = job == "" ? Visibility.Collapsed : Visibility.Visible;
        _sbQ.Text = ("Quarantine " + Fmt.Num(J.Long(st, "quarantine_count"))).ToUpperInvariant();
        var sc = J.Num(st, "score");
        _sbScore.Text = sc != null ? "SCORE " + Math.Round(sc.Value) : "SCORE --";
    }

    void OnBuddy()
    {
        if (_buddy.Clip != Buddy.Clip) _buddy.Clip = Buddy.Clip;
        _hop.Y = Buddy.Hopping ? -5 : 0;
        _say.Text = Buddy.SayText;
    }

    // ================================================================= notices

    public Border Notice(string level, string text, bool sticky)
    {
        var l = (level ?? "info").ToLowerInvariant();
        var card = new Border { BorderThickness = new Thickness(3, 1, 1, 1), Padding = new Thickness(12, 8, 8, 8), Margin = new Thickness(0, 0, 0, 6) };
        card.SetResourceReference(Border.BackgroundProperty, "Raised");
        var key = l switch { "critical" or "error" => "Critical", "high" or "warning" => "High", "medium" => "Medium", "ok" or "low" => "Ok", _ => "Line3" };
        card.BorderBrush = Theme.Brush(key);
        card.Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 14, ShadowDepth = 3, Opacity = 0.35 };
        var dp = new DockPanel();
        var x = new Button { Content = "DISMISS", Style = Ui.S("BtnSmall"), FontFamily = Ui.Mono, FontSize = 10.5, Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Top };
        x.Click += (_, _) => _notices.Children.Remove(card);
        DockPanel.SetDock(x, Dock.Right);
        dp.Children.Add(x);
        var t = Ui.T(text ?? "", "Body");
        Ui.Live(t, urgent: l is "critical" or "high" or "error" or "warning");
        var copy = new MenuItem { Header = "Copy" };
        copy.Click += (_, _) => { try { Clipboard.SetText(text ?? ""); } catch { } };
        t.ContextMenu = new ContextMenu { Items = { copy } };
        dp.Children.Add(t);
        card.Child = dp;
        _notices.Children.Add(card);
        Ui.Announce(t);
        while (_notices.Children.Count > 4) _notices.Children.RemoveAt(0);
        if (!sticky && l is not ("critical" or "high" or "error" or "warning"))
        {
            var tm = new DispatcherTimer { Interval = TimeSpan.FromSeconds(9) };
            tm.Tick += (_, _) => { tm.Stop(); _notices.Children.Remove(card); };
            tm.Start();
        }
        return card;
    }

    // ================================================================= engine messages, tray, closing

    void OnUi(JsonObject m)
    {
        switch (J.Str(m, "ui"))
        {
            case "show": ShowFromTray(); break;
            case "hide": Hide(); break;
            case "quit": QuitAll(); break;
            case "tray": _ = S.RefreshState().ContinueWith(_ => Dispatcher.BeginInvoke(UpdateTray)); break;
            case "already_running":
                _quitting = true;
                MessageBox.Show("Ellis is already running. Open it from the tray icon.", "Ellis", MessageBoxButton.OK, MessageBoxImage.Information);
                RemoveTray();
                Application.Current.Shutdown(0);
                break;
        }
    }

    void OnScreen(bool on)
    {
        S.OnScreen = on;
        if (S.LogShown) S.AlertsSeen();         // the alerts that came meanwhile are in the log in front of the user
        _ = S.Call("host_visible", on);
    }

    public void ShowFromTray()
    {
        if (!ShowTray) return;
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true; Topmost = false;
        Focus();
        _ = S.Call("host_visible", true);
    }

    /// <summary>False in the unit tests: no icon, no window and no Windows notification of theirs belongs on anyone's desktop.</summary>
    public static bool ShowTray = true;

    void StartTray()
    {
        _niToggle = new WF.ToolStripMenuItem("Pause protection");
        _niToggle.Click += async (_, _) =>
        {
            bool on = J.Bool(S.State, "realtime_on");
            // nothing is watched before the rules are agreed: the window shows them
            if (!on && S.State?["rules_agreed"] is JsonValue ra && ra.TryGetValue(out bool agreed) && !agreed) { ShowFromTray(); return; }
            var r = await S.Call("set_realtime", !on);
            if (J.IsErr(r) && J.Str(r, "error") != "cancelled")
                S.Notice("high", "Could not switch real-time protection " + (on ? "off" : "on") + ": " + J.ErrText(r));
            await S.RefreshState();
            S.Mark("side", "overview", "realtime");
        };
        var open = new WF.ToolStripMenuItem("Open") { Font = new System.Drawing.Font(WF.Control.DefaultFont, System.Drawing.FontStyle.Bold) };
        open.Click += (_, _) => ShowFromTray();
        var quit = new WF.ToolStripMenuItem("Quit");
        quit.Click += (_, _) => QuitAll();
        var menu = new WF.ContextMenuStrip();
        menu.Items.AddRange(new WF.ToolStripItem[] { open, _niToggle, new WF.ToolStripSeparator(), quit });
        menu.Opening += (_, _) => _niToggle.Text = J.Bool(S.State, "realtime_on") ? "Pause protection" : "Resume protection";
        _ni = new WF.NotifyIcon { ContextMenuStrip = menu, Visible = ShowTray, Text = "Ellis" };
        _ni.MouseClick += (_, e) => { if (e.Button == WF.MouseButtons.Left) ShowFromTray(); };
        UpdateTray();
    }

    string _trayKey = "";
    void UpdateTray()
    {
        if (_ni == null) return;
        var st = S.Protection().state;
        if (st == _trayKey) return;
        _trayKey = st;
        var colour = st switch { "protected" => System.Drawing.Color.FromArgb(0xd9, 0x53, 0x2c), "off" => System.Drawing.Color.FromArgb(0x8a, 0x87, 0x80), _ => System.Drawing.Color.FromArgb(0xe6, 0xb8, 0x2e) };
        var old = _ni.Icon;
        _ni.Icon = MarkIcon.Make(32, colour);
        old?.Dispose();
        _ni.Text = st switch
        {
            "protected" => "Ellis - real-time watch on",
            "checking" => "Ellis - checking protection",
            "partial" => "Ellis - partly protected: open Ellis to see why",
            _ => "Ellis - real-time watch off",
        };
    }

    void RemoveTray()
    {
        if (_ni == null) return;
        _ni.Visible = false;
        _ni.Dispose();
        _ni = null;
    }

    void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_quitting) return;
        if (J.Bool(S.State, "realtime_on") && _ni != null)
        {
            e.Cancel = true;
            Hide();
            if (!NativePrefs.Get("tray_notice_shown"))
            {
                NativePrefs.Set("tray_notice_shown", true);
                _ni.ShowBalloonTip(6000, "Ellis is still running", "Real-time watch is still on. Right-click the tray icon to open Ellis or quit.", WF.ToolTipIcon.None);
            }
            return;
        }
        e.Cancel = true;
        QuitAll();
    }

    /// <summary>Windows is ending the session now: the engine lets every paused program go and stops (it gets 4 seconds,
    /// Windows waits 5), then the window closes.</summary>
    public void EndSession()
    {
        if (!_quitting)
        {
            _quitting = true;
            RemoveTray();
            EngineClient.Instance.Quit();
        }
        Application.Current.Shutdown(0);
    }

    public void QuitAll()
    {
        if (_quitting) return;
        _quitting = true;
        RemoveTray();
        Hide();
        Task.Run(() => EngineClient.Instance.Quit()).ContinueWith(_ => Dispatcher.BeginInvoke(() => Application.Current.Shutdown(0)));
    }
}

/// <summary>The logo: a white tick on a rounded-square tile (24-unit view box, as in mark.svg).</summary>
public sealed class Mark : Viewbox
{
    public Mark()
    {
        var c = new Canvas { Width = 24, Height = 24 };
        var tile = new System.Windows.Shapes.Path { Data = Geometry.Parse("M12 0.96C22.49 0.96 23.04 1.51 23.04 12C23.04 22.49 22.49 23.04 12 23.04C1.51 23.04 0.96 22.49 0.96 12C0.96 1.51 1.51 0.96 12 0.96Z") };
        tile.SetResourceReference(Shape.FillProperty, "Logo");
        var tick = new System.Windows.Shapes.Path { Data = Geometry.Parse("M8.1 12.1 10.85 14.85 15.9 9.15"), Stroke = Brushes.White, StrokeThickness = 2.2, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };
        c.Children.Add(tile); c.Children.Add(tick);
        Child = c;
    }
}

/// <summary>Draws the tray icon in the protection colour, like app.py's draw_mark.</summary>
public static class MarkIcon
{
    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

    public static System.Drawing.Icon Make(int size, System.Drawing.Color colour)
    {
        using var bmp = new System.Drawing.Bitmap(size, size);
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            float k = size / 24f;
            using var path = new System.Drawing.Drawing2D.GraphicsPath();
            // the squircle tile, approximated with a rounded rectangle
            float r = 7f * k, x0 = 0.96f * k, x1 = 23.04f * k;
            path.AddArc(x0, x0, r, r, 180, 90);
            path.AddArc(x1 - r, x0, r, r, 270, 90);
            path.AddArc(x1 - r, x1 - r, r, r, 0, 90);
            path.AddArc(x0, x1 - r, r, r, 90, 90);
            path.CloseFigure();
            using var b = new System.Drawing.SolidBrush(colour);
            g.FillPath(b, path);
            using var pen = new System.Drawing.Pen(System.Drawing.Color.White, 2.4f * k) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round, LineJoin = System.Drawing.Drawing2D.LineJoin.Round };
            g.DrawLines(pen, new[] { new System.Drawing.PointF(8.1f * k, 12.1f * k), new System.Drawing.PointF(10.85f * k, 14.85f * k), new System.Drawing.PointF(15.9f * k, 9.15f * k) });
        }
        var h = bmp.GetHicon();
        var icon = (System.Drawing.Icon)System.Drawing.Icon.FromHandle(h).Clone();
        DestroyIcon(h);
        return icon;
    }
}

/// <summary>The few things only this window remembers (%LOCALAPPDATA%\Ellis\native\native.json).</summary>
public static class NativePrefs
{
    static string File => System.IO.Path.Combine(DataDir.Path, "native", "native.json");
    static JsonObject Load()
    {
        try { return JsonNode.Parse(System.IO.File.ReadAllText(File)) as JsonObject ?? new(); } catch { return new(); }
    }
    public static bool Get(string key) => J.Bool(Load(), key);
    public static void Set(string key, bool v)
    {
        try
        {
            var o = Load(); o[key] = v;
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(File)!);
            System.IO.File.WriteAllText(File, o.ToJsonString());
        }
        catch (Exception ex) { App.LogUi("native prefs", ex); }
    }
}

/// <summary>The file dialogs the engine asks for (pick files or a folder to scan, settings export/import, history
/// export), as Windows' own dialogs. Called on the UI thread; returns the chosen paths or null.</summary>
public static class Dialogs
{
    public static string[]? Handle(JsonObject d)
    {
        var kind = J.Str(d, "kind", "open");
        var dir = J.Str(d, "directory");
        var types = J.Arr(d, "file_types").Select(x => x?.ToString() ?? "").Where(x => x != "").ToList();
        var owner = Application.Current.MainWindow is { IsVisible: true } w ? new WindowInteropHelper(w).Handle : IntPtr.Zero;
        var wrap = new Win32Owner(owner);
        if (kind == "folder")
        {
            using var f = new WF.FolderBrowserDialog { UseDescriptionForTitle = true, Description = "Choose a folder", ShowNewFolderButton = false };
            if (dir != "") f.InitialDirectory = dir;
            return f.ShowDialog(wrap) == WF.DialogResult.OK ? new[] { f.SelectedPath } : null;
        }
        string filter = string.Join("|", types.Select(PyFilter));
        if (kind == "save")
        {
            using var s = new WF.SaveFileDialog { FileName = J.Str(d, "save_filename"), OverwritePrompt = true, AddExtension = true };
            if (filter != "") s.Filter = filter;
            if (dir != "") s.InitialDirectory = dir;
            return s.ShowDialog(wrap) == WF.DialogResult.OK ? new[] { s.FileName } : null;
        }
        using var o = new WF.OpenFileDialog { Multiselect = J.Bool(d, "multiple"), CheckFileExists = true };
        if (filter != "") o.Filter = filter;
        if (dir != "") o.InitialDirectory = dir;
        return o.ShowDialog(wrap) == WF.DialogResult.OK ? o.FileNames : null;
    }

    /// <summary>pywebview's "Description (*.a;*.b)" becomes WinForms' "Description (*.a;*.b)|*.a;*.b".</summary>
    static string PyFilter(string t)
    {
        var m = System.Text.RegularExpressions.Regex.Match(t, @"\(([^)]*)\)\s*$");
        var pat = m.Success ? m.Groups[1].Value.Replace(' ', ';') : "*.*";
        return t + "|" + pat;
    }

    sealed class Win32Owner : WF.IWin32Window { public Win32Owner(IntPtr h) { Handle = h; } public IntPtr Handle { get; } }
}
