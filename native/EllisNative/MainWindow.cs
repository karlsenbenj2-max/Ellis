// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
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

namespace Ellis;

/// <summary>
/// The Ellis window: the menu (the sections, the state of the protection and, at the foot, Settings), the notices and the page
/// for the open section. The name and the logo are in the title bar, as in Windows' own apps.
/// </summary>
public sealed class MainWindow : Window
{
    readonly bool _tray;
    readonly Store S = Store.I;
    readonly Dictionary<string, RadioButton> _nav = new();
    readonly Dictionary<string, TextBlock> _navN = new();
    readonly Dictionary<string, FrameworkElement> _views = new();
    readonly ContentControl _host = new() { Focusable = false };
    readonly StackPanel _notices = new() { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 14, 16, 0), MaxWidth = 520 };
    readonly Grid _overlay = new() { Visibility = Visibility.Collapsed };
    /// <summary>The menu and the pages: what lies under the page on top (the rules, the first-run pages).</summary>
    UIElement[] _below = Array.Empty<UIElement>();
    IInputElement? _before;
    /// <summary>Was a key used last, and not the mouse?</summary>
    bool _byKeys;
    readonly Akari _buddy = new() { Width = 112, Height = 112, HorizontalAlignment = HorizontalAlignment.Left, Visibility = Visibility.Collapsed };
    readonly TranslateTransform _hop = new();
    readonly TextBlock _say = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0), Visibility = Visibility.Collapsed };
    readonly Ellipse _watchDot = new() { Width = 8, Height = 8, Margin = new Thickness(4, 5, 12, 0), VerticalAlignment = VerticalAlignment.Top };
    readonly TextBlock _watch = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap };
    Button _ease = null!;
    readonly Grid _marker = new() { VerticalAlignment = VerticalAlignment.Top, IsHitTestVisible = false, Visibility = Visibility.Collapsed, RenderTransform = new TranslateTransform() };
    Grid _menu = null!;
    TrayIcon? _ni;
    bool _quitting;

    public MainWindow(bool tray)
    {
        _tray = tray;
        Title = "Ellis";
        // A small or strongly scaled screen has less room than the usual minimum (1920x1080 at 200% leaves 960x492):
        // a taller window is centred with its title bar above the edge of the screen, out of reach.
        var wa = SystemParameters.WorkArea;
        Smallest();
        Width = Math.Max(MinWidth, Math.Min(1440 * TextSize.Factor, wa.Width - 40));
        Height = Math.Max(MinHeight, Math.Min(920 * TextSize.Factor, wa.Height - 80));
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Icon = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Resources/ellis.ico"));
        SetResourceReference(FontFamilyProperty, "FText");
        FontSize = 14;
        SetResourceReference(BackgroundProperty, "Ground");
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
        Theme.Changed += () => { RenderSide(); Theme.TitleBar(this); };
        TextSize.Changed += () => { TextSize.Set((FrameworkElement)Content); Smallest(); };
        SourceInitialized += (_, _) => { Theme.TitleBar(this); FitScreen(); };
        Loaded += (_, _) => FitScreen();                    // (on a screen of another scaling Windows has changed the size by now)
        Activated += (_, _) => TextSize.Again();            // (Windows does not tell every program when its text size changes)
        // a screen turned, unplugged, or set to another resolution or scaling
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += (_, _) => Dispatcher.BeginInvoke(() => { TextSize.Again(); Smallest(); BackOnScreen(); });
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            // (light or dark; a contrast theme switched on or off; its colours)
            if (e.Category is Microsoft.Win32.UserPreferenceCategory.General or Microsoft.Win32.UserPreferenceCategory.Accessibility or Microsoft.Win32.UserPreferenceCategory.Color) Dispatcher.BeginInvoke(() => { Theme.Reapply(); TextSize.Again(); Buddy.Tick(); });
        };
    }

    // ================================================================= layout

    /// <summary>The smallest window that a page fits in: larger with larger text.</summary>
    void Smallest()
    {
        var wa = SystemParameters.WorkArea;
        MinWidth = Math.Min(980 * TextSize.Factor, wa.Width); MinHeight = Math.Min(620 * TextSize.Factor, wa.Height);
        if (!IsLoaded || WindowState != WindowState.Normal) return;
        // a window that had to grow must not hang over the edge of its screen; one on another screen stays where it is
        if (Left >= wa.Left && Left < wa.Right && Left + Math.Max(Width, MinWidth) > wa.Right) Left = Math.Max(wa.Left, wa.Right - Math.Max(Width, MinWidth));
        if (Top >= wa.Top && Top < wa.Bottom && Top + Math.Max(Height, MinHeight) > wa.Bottom) Top = Math.Max(wa.Top, wa.Bottom - Math.Max(Height, MinHeight));
    }

    [StructLayout(LayoutKind.Sequential)] struct Box { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out Box r);
    [DllImport("user32.dll")] static extern IntPtr MonitorFromRect(ref Box r, uint flags);

    /// <summary>True when enough of a window's title bar lies on some screen to see it and to move it by.</summary>
    public static bool CanBeReached(int left, int top, int right)
    {
        int edge = Math.Min(80, (right - left) / 4);
        var bar = new Box { Left = left + edge, Top = top + 4, Right = right - edge, Bottom = top + 28 };
        return MonitorFromRect(ref bar, 0) != IntPtr.Zero;
    }

    [StructLayout(LayoutKind.Sequential)] struct Screen { public int Size; public Box All, Work; public uint Flags; }
    [DllImport("user32.dll", EntryPoint = "GetMonitorInfoW")] static extern bool GetMonitorInfo(IntPtr screen, ref Screen info);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int wide, int high, uint flags);

    /// <summary>Where a window goes that is too large for the free part of its screen: 20 from the edges, in the middle of what was too narrow.
    /// One that fits keeps its size, and only moves as far as it hangs over.</summary>
    public static (int X, int Y, int Wide, int High) Inside((int X, int Y, int Wide, int High) window, (int X, int Y, int Wide, int High) free)
    {
        static (int, int) One(int at, int size, int from, int room)
        {
            if (size > room) { size = room > 200 ? room - 40 : room; return (from + (room - size) / 2, size); }
            return (Math.Clamp(at, from, from + room - size), size);
        }
        var (x, wide) = One(window.X, window.Wide, free.X, free.Wide);
        var (y, high) = One(window.Y, window.High, free.Y, free.High);
        return (x, y, wide, high);
    }

    /// <summary>Windows opens Ellis on the screen where the mouse is. That one may be narrower than the main screen (one that stands upright):
    /// then the window would hang over its edges, with the button to close it out of reach.</summary>
    void FitScreen()
    {
        var h = new System.Windows.Interop.WindowInteropHelper(this).Handle;
        if (WindowState != WindowState.Normal || h == IntPtr.Zero || !GetWindowRect(h, out var r)) return;
        var info = new Screen { Size = Marshal.SizeOf<Screen>() };
        if (MonitorFromRect(ref r, 0) is var on && (on == IntPtr.Zero || !GetMonitorInfo(on, ref info))) return;        // (on no screen: pictures and tests)
        var (work, now) = (info.Work, (r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top));
        var to = Inside(now, (work.Left, work.Top, work.Right - work.Left, work.Bottom - work.Top));
        if (to == now) return;
        var scale = VisualTreeHelper.GetDpi(this);
        MinWidth = Math.Min(MinWidth, to.Wide / scale.DpiScaleX); MinHeight = Math.Min(MinHeight, to.High / scale.DpiScaleY);
        SetWindowPos(h, IntPtr.Zero, to.X, to.Y, to.Wide, to.High, 0x14);          // no change of order, not activated
    }

    /// <summary>Windows does not move a window that was hidden (near the clock) when its screen was unplugged.</summary>
    void BackOnScreen()
    {
        var h = new System.Windows.Interop.WindowInteropHelper(this).Handle;
        if (!ShowTray || WindowState != WindowState.Normal || h == IntPtr.Zero || !GetWindowRect(h, out var r) || CanBeReached(r.Left, r.Top, r.Right)) return;
        var wa = SystemParameters.WorkArea;
        Width = Math.Max(MinWidth, Math.Min(Width, wa.Width)); Height = Math.Max(MinHeight, Math.Min(Height, wa.Height));
        Left = wa.Left + (wa.Width - Width) / 2; Top = wa.Top + (wa.Height - Height) / 2;
    }

    UIElement Build()
    {
        var root = new Grid();
        root.SetResourceReference(Panel.BackgroundProperty, "Ground");
        root.SetResourceReference(TextElement.ForegroundProperty, "Ink");
        root.SetResourceReference(TextElement.FontFamilyProperty, "FText");
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(MenuWidth) });
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        root.PreviewKeyDown += (_, _) => _byKeys = true;
        root.PreviewMouseDown += (_, _) => _byKeys = false;
        var side = BuildSide();
        root.Children.Add(side);
        var main = new Grid();
        // below every page: what was checked last, in a strip of its own, so it never covers anything
        var body = new Grid();
        body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        body.Children.Add(_host);
        Grid.SetRow(_strip, 1); body.Children.Add(_strip);
        BuildStrip();
        var page = new Border { Child = body };
        page.SetResourceReference(Border.BackgroundProperty, "Page");
        page.SetResourceReference(Border.BorderBrushProperty, "Line");
        page.SetResourceReference(Border.BorderThicknessProperty, "BPage");
        page.SetResourceReference(Border.CornerRadiusProperty, "RPage");
        main.Children.Add(page);
        main.Children.Add(_sidePanel);
        // (never wider than the page it lies on)
        main.SizeChanged += (_, e) => _sidePanel.MaxWidth = Math.Max(1, e.NewSize.Width);
        Grid.SetColumn(main, 1);
        root.Children.Add(main);
        _below = new[] { side, main };
        // above the first-run pages too: they tell with a notice what is missing or went wrong
        Grid.SetColumn(_notices, 1);
        Panel.SetZIndex(_notices, 60);
        root.Children.Add(_notices);
        Grid.SetColumnSpan(_overlay, 2);
        Panel.SetZIndex(_overlay, 50);
        _overlay.SetResourceReference(Panel.BackgroundProperty, "Ground");
        root.Children.Add(_overlay);
        TextSize.Set(root);
        return root;
    }

    // ================================================================= the strip below the pages, and the panel beside them

    readonly Border _strip = new();
    readonly TextBlock _lastChecked = new() { FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(32, 0, 16, 0) };
    Button _ask = null!;
    /// <summary>The round button for a question, at the foot of the menu. It does not scroll with the menu, so it is there in a low window too.</summary>
    readonly StackPanel _askRow = new() { Visibility = Visibility.Collapsed };
    /// <summary>The panel over the right part of the page, in its full height (the questions).</summary>
    readonly Border _sidePanel = new() { HorizontalAlignment = HorizontalAlignment.Right, BorderThickness = new Thickness(1, 0, 0, 0), Visibility = Visibility.Collapsed };
    IInputElement? _beforeSide;
    static MainWindow? _me;
    public const double SideWidth = 400;
    /// <summary>The panel was closed, by whatever way.</summary>
    public static event Action? SideClosed;
    public static bool SideShown => _me is { } w && w._sidePanel.Visibility == Visibility.Visible;

    void BuildStrip()
    {
        _me = this;
        _lastChecked.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        _strip.Child = _lastChecked;
        _strip.SetResourceReference(Border.BorderBrushProperty, "Line");
        _sidePanel.SetResourceReference(Border.BackgroundProperty, "Sheet");
        _sidePanel.SetResourceReference(Border.BorderBrushProperty, "Line3");
        Actions.QuestionsChanged += RenderStrip;
        Theme.Changed += RenderStrip;
        Motion.Changed += RenderStrip;
        KeyDown += Keys;
        RenderStrip();
    }

    /// <summary>F1 asks a question, Esc closes the panel. Only what nobody else had a use for arrives here: Esc first closes a list that
    /// has dropped down.</summary>
    void Keys(object sender, KeyEventArgs e)
    {
        if (e.Handled || _overlay.Visibility == Visibility.Visible) return;
        if (e.Key == Key.F1 && Actions.OpenQuestions != null)
        {
            e.Handled = true;
            if (SideShown) CloseSide(); else Actions.OpenQuestions();
        }
        else if (e.Key == Key.Escape && SideShown) { e.Handled = true; CloseSide(); }
    }

    /// <summary>The line below every page: the last thing that was checked, and how many today. The console has it as soon as
    /// there is something to say; the other looks do without.</summary>
    void RenderStrip()
    {
        _askRow.Visibility = Actions.OpenQuestions != null ? Visibility.Visible : Visibility.Collapsed;
        _strip.MinHeight = 36;
        _strip.BorderThickness = new Thickness(0, 1, 0, 0);
        if (!Motion.Seen) { _strip.Visibility = Theme.IsTerminal && _lastChecked.Text != "" ? Visibility.Visible : Visibility.Collapsed; return; }     // (Motion.Changed comes back to it)
        var (_, total, _) = S.Today();
        // (Home shows both itself in the console)
        var last = S.Checks.Count > 0 ? S.Checks[^1] : null;
        var said = S.View == "overview" && Theme.IsTerminal || last == null && total == 0 ? ""
            : (total > 0 ? Fmt.Num(total) + " checked today" : "") + (last == null ? "" : (total > 0 ? "   " : "") + string.Join("  ", new[] { last.At, last.Name, last.Result }.Where(x => x != "")));
        if (_lastChecked.Text != said) _lastChecked.Text = said;
        _strip.Visibility = Theme.IsTerminal && said != "" ? Visibility.Visible : Visibility.Collapsed;
        _lastChecked.SetResourceReference(TextBlock.ForegroundProperty, last is { Stands: true } ? last.Key : "Ink2");
    }

    /// <summary>Shows this panel over the right part of the page (400 wide unless it says otherwise, full height) in place of the one that
    /// is there. Esc closes it.</summary>
    public static void ShowSide(FrameworkElement panel) => _me?.SideShow(panel);
    public static void CloseSide() => _me?.SideClose();

    AskView? _questions;

    /// <summary>The questions about Ellis. What was talked about is still there when the panel is opened again.</summary>
    void OpenQuestions()
    {
        if (_questions == null)
        {
            _questions = new AskView(CloseSide);
            // (in a very narrow window the words wrap earlier instead of being cut off)
            _questions.SetBinding(MaxWidthProperty, new System.Windows.Data.Binding(nameof(MaxWidth)) { Source = _sidePanel });
        }
        ShowSide(_questions);
        _questions.Opened();
    }

    void SideShow(FrameworkElement panel)
    {
        bool was = _sidePanel.Visibility == Visibility.Visible;
        if (!was) _beforeSide = Keyboard.FocusedElement;
        if (double.IsNaN(panel.Width)) panel.Width = SideWidth;
        _sidePanel.Child = panel;
        _sidePanel.Visibility = Visibility.Visible;
        if (!was) Feel.Enter(_sidePanel, 32, 0);
        // the keyboard goes along, unless the panel has taken it already
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            if (ReferenceEquals(_sidePanel.Child, panel) && !_sidePanel.IsKeyboardFocusWithin) panel.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
        });
    }

    void SideClose()
    {
        if (_sidePanel.Visibility != Visibility.Visible) return;
        bool had = _sidePanel.IsKeyboardFocusWithin;
        _sidePanel.Visibility = Visibility.Collapsed;
        _sidePanel.Child = null;
        if (had || Keyboard.FocusedElement is null or Window) KeyboardBack(_beforeSide);
        _beforeSide = null;
        SideClosed?.Invoke();
    }

    const double MenuWidth = 264;

    UIElement BuildSide()
    {
        var side = new Border();
        side.SetResourceReference(Border.BackgroundProperty, "Side");
        var upper = new StackPanel { VerticalAlignment = VerticalAlignment.Top };
        var lower = new StackPanel { VerticalAlignment = VerticalAlignment.Bottom };

        FrameworkElement Face(string sign, string label, Border? end)
        {
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(32) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var t = new TextBlock { Text = label, TextTrimming = TextTrimming.CharacterEllipsis, VerticalAlignment = VerticalAlignment.Center };
            Grid.SetColumn(t, 1);
            row.Children.Add(Ui.Icon(sign, 16, "Ink")); row.Children.Add(t);
            if (end != null) { Grid.SetColumn(end, 2); row.Children.Add(end); }
            return row;
        }
        (string key, string sign, string label)[] items =
        {
            ("overview", "\uE80F", "Home"), ("scan", "\uE721", "Scan"), ("check", "\uE9D5", "System check"), ("realtime", "\uEA18", "Real-time protection"),
            ("quarantine", "\uE7B8", "Quarantine"), ("blocked", "\uE733", "Blocked programs"), ("other", "\uE90F", "Tools"), ("harden", "\uE72E", "Harden Windows"),
            ("settings", "\uE713", "Settings"),
        };
        foreach (var (key, sign, label) in items)
        {
            var c = Ui.Even(new TextBlock { FontSize = 11, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center });
            var badge = Ui.Small(new Border { Child = c, MinWidth = 16, Height = 16, Padding = new Thickness(5, 0, 5, 1), Margin = new Thickness(8, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center, Visibility = Visibility.Collapsed }, "RBadge");
            var rb = new RadioButton { Style = Ui.S("NavButton"), Content = Face(sign, label, badge), Tag = key };
            AutomationName(rb, label);
            rb.Checked += (_, _) => { if (S.View != key) Go(key); };
            _nav[key] = rb; _navN[key] = c;
            if (key == "settings") continue;
            if (key == "other") upper.Children.Add(Rule());
            upper.Children.Add(rb);
        }

        // at the foot: what the protection is doing, the way to the pages that the simple view leaves out, and Settings
        _buddy.RenderTransform = _hop;
        _buddy.Margin = new Thickness(16, 8, 0, 0);
        _buddy.MouseLeftButtonUp += (_, _) => Buddy.Review(Buddy.ReviewMs);       // click Akari: she has a think
        _buddy.ToolTip = "Akari";
        lower.Children.Add(_buddy);
        _say.Margin = new Thickness(16, 6, 12, 0);
        _say.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        lower.Children.Add(_say);
        var wl = new DockPanel { Margin = new Thickness(18, 10, 12, 10) };
        DockPanel.SetDock(_watchDot, Dock.Left);
        wl.Children.Add(_watchDot);
        wl.Children.Add(_watch);
        Ui.Live(_watch, urgent: true);
        lower.Children.Add(wl);
        lower.Children.Add(Rule());
        _ease = new Button { Style = Ui.S("NavLine"), Content = Face("\uE712", "Show all pages", null), ToolTip = "Adds two pages, points, fingerprints and more settings. Settings, Appearance changes it back." };
        AutomationName(_ease, "Show all pages");
        _ease.Click += (_, _) => _ = Ease.Set(false);
        lower.Children.Add(_ease);
        lower.Children.Add(_nav["settings"]);
        Ease.Changed += ShowMenu;

        // the open page's line in the menu has one marker, which glides to the next line
        var face = new Border { Margin = new Thickness(6, 2, 6, 2) };
        face.SetResourceReference(Border.BackgroundProperty, "Raised2");
        face.SetResourceReference(Border.CornerRadiusProperty, "RNav");
        var bar = Ui.Small(new Border { Width = 3, Height = 16, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(6, 0, 0, 0) }, "RLine");
        bar.SetResourceReference(Border.BackgroundProperty, "Rust");
        _marker.Children.Add(face); _marker.Children.Add(bar);
        var menu = _menu = new Grid();
        menu.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        menu.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        Grid.SetRowSpan(_marker, 2);
        Grid.SetRow(lower, 1);
        menu.Children.Add(_marker); menu.Children.Add(upper); menu.Children.Add(lower);
        menu.SizeChanged += (_, _) => PlaceMarker(false);
        upper.SizeChanged += (_, _) => PlaceMarker(false);
        lower.SizeChanged += (_, _) => PlaceMarker(false);
        // as high as the window, so that the foot is at its foot; in a low window the whole menu scrolls
        var scroll = new ScrollViewer { Content = menu, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Focusable = false, Margin = new Thickness(0, 4, 0, 4) };
        // Akari takes the room that is left, up to her size, and goes when that is too little
        void MakeRoom()
        {
            menu.MinHeight = scroll.ActualHeight;
            double others = upper.DesiredSize.Height + lower.DesiredSize.Height - (_buddy.Visibility == Visibility.Visible ? _buddy.DesiredSize.Height : 0);
            var size = Math.Clamp(Math.Floor(scroll.ActualHeight - others - 8), 0, 112);
            _buddy.Visibility = Buddy.Shown && size >= 48 ? Visibility.Visible : Visibility.Collapsed;
            if (size >= 48) _buddy.Width = _buddy.Height = size;
        }
        foreach (var x in new FrameworkElement[] { scroll, upper, lower }) x.SizeChanged += (_, _) => MakeRoom();
        Buddy.ShownChanged += () => { MakeRoom(); OnBuddy(); };
        _ask = new Button { Style = Ui.S("AskBtn"), Content = "Ask a question", ToolTip = "Ask a question (F1)" };
        AutomationName(_ask, "Ask a question");
        System.Windows.Automation.AutomationProperties.SetAcceleratorKey(_ask, "F1");
        _ask.Click += (_, _) => Actions.OpenQuestions?.Invoke();
        _askRow.Children.Add(Rule()); _askRow.Children.Add(_ask);
        _askRow.Margin = new Thickness(0, 0, 0, 6);
        var foot = new DockPanel();
        DockPanel.SetDock(_askRow, Dock.Bottom);
        foot.Children.Add(_askRow); foot.Children.Add(scroll);
        side.Child = foot;
        // in a low window the lines move closer together before the menu has to scroll
        side.Resources["NavHeight"] = 42.0;
        side.SizeChanged += (_, e) => { var h = e.NewSize.Height < 560 ? 34.0 : 42.0; if (!h.Equals(side.Resources["NavHeight"])) side.Resources["NavHeight"] = h; };
        Buddy.Changed += OnBuddy;
        return side;

        static Border Rule()
        {
            var b = new Border { Height = 1, Margin = new Thickness(0, 6, 0, 6) };
            b.SetResourceReference(Border.BackgroundProperty, "Line");
            return b;
        }
    }

    static void AutomationName(DependencyObject d, string name) => System.Windows.Automation.AutomationProperties.SetName(d, name);

    // ================================================================= start

    public async void Boot()
    {
        var api = EngineClient.Instance;
        api.UiMessage += OnUi;
        api.DialogHandler = Dialogs.Handle;
        api.Exited += code => Dispatcher.BeginInvoke(() => _ = EngineEnded(code));
        S.Flushed += OnFlush;
        S.NoticeRaised += (l, t, s) => Notice(l, t, s);
        S.GoRequested += v => Go(v);
        if (Buddy.Shown) Akari.Preload();
#if DEBUG
        if (Environment.GetCommandLineArgs().Contains("--snap"))
        {
            // the pictures are taken beside the screen, out of the way of whatever is going on there
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = -6000; Top = 0;
            ShowActivated = ShowInTaskbar = false;
        }
#endif
        if (!_tray) Show();
        // The icon comes first: with an engine that never answers, everything below waits, and an Ellis started with
        // Windows would then run without a window, an icon or a word.
        StartTray();
        WatchContact();
        DrawingWatch.Watch(this, DrawAnew);
        Border? slow = null;
        var first = S.RefreshState();
        if (await Task.WhenAny(first, Task.Delay(FirstAnswerMs)) != first && !_quitting)
        {
            S.ContactLost();
            UpdateTray();
            slow = Notice("critical", NoAnswerText, true);
            _ni?.Notify("Ellis is not protecting this PC", NoAnswerText, true);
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
        var how = Environment.GetCommandLineArgs();
        if (!_tray && how.Contains(DrawnAnew))
            S.Notice("info", "The part of Windows that draws the screen had stopped and left this window blank, so Ellis closed and opened again."
                + (how.Contains(ScanLost) ? " This ended the scan that was running. Please start it again." : ""), true);
        else if (!_tray && !J.Bool(S.State, "started_hidden")) PlayIntro();
        TellUnapplied();
        foreach (var v in ViewKeys.All) ViewFor(v);
        Actions.OpenQuestions = OpenQuestions;
        Actions.OpenSetting = label => ((SettingsView)ViewFor("settings")).Show(label);
        Pending.Changed += () =>
        {
            // the web page's "•" on Settings while changes wait for Apply
            var n = Pending.Items.Count;
            NavCount("settings", n > 0 ? "•" : "", true);
            _navN["settings"].ToolTip = n > 0 ? "Changes not applied yet" : null;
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

    DateTime _goneAt;
    bool _goneWatching, _goneBusy;

    /// <summary>The engine ended by itself. Without it nothing is watched, so a new one is started at once; the user only hears of it in
    /// the window, unless it does not come back. Whatever the old one was doing is not done again by itself.</summary>
    async Task EngineEnded(int code)
    {
        if (_quitting) { App.FreeWindow(); return; }
        if (!S.EngineGone) (_goneAt, _goneWatching, _goneBusy) = (DateTime.UtcNow, J.Bool(S.State, "realtime_on"), S.Scanning || S.Checking);
        var wait = Comeback.Next(code, DateTime.UtcNow);
        Store.ComingBack = wait != null;
        S.EngineStopped();
        UpdateTray();
        if (wait is not { } pause) { GiveUp(code); return; }
        App.LogUi("engine", new InvalidOperationException("The engine ended by itself (exit code " + code + ") and is started again."));
        await Task.Delay(pause);
        if (_quitting) return;
        try { await Task.Run(() => EngineClient.Instance.StartAgain(_goneWatching)); }
        catch (Exception ex) { App.LogUi("engine start", ex); GiveUp(code); return; }
        var back = S.EngineBack();
        if (await Task.WhenAny(back, Task.Delay(FirstAnswerMs)) != back && !_quitting) _ni?.Notify("Ellis is not protecting this PC", NoAnswerText, true);
        if (!await back || _quitting) return;                   // (it ended again: this is called once more)
        UpdateTray();
        int s = Math.Max(1, (int)Math.Round((DateTime.UtcNow - _goneAt).TotalSeconds));
        S.Notice("medium", "The Ellis engine stopped by itself, and Ellis started it again." + (_goneWatching ? " Nothing was being watched for " + Fmt.Plural(s, "second") + "." : "")
            + (_goneBusy ? " The scan or check that was running ended with it. Please start it again." : "")
            + (S.Results.Count + S.Findings.Count > 0 ? " Results from before can only be looked at: scan again to act on them." : ""), true);
    }

    void GiveUp(int code)
    {
        Store.ComingBack = false;
        App.FreeWindow();                               // a window without an engine must not keep a new Ellis from starting
        S.EngineStopped();
        UpdateTray();
        S.Notice("critical", "The Ellis engine stopped (exit code " + code + "), so real-time protection is off. Close Ellis and open it again.", true);
        // the notice is inside the window, and most of the time Ellis is only an icon in the tray
        _ni?.Notify("Ellis is not protecting this PC", "The Ellis engine stopped. Quit Ellis from its tray icon and open it again.", true);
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
        if (int.TryParse(Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap-dpi").Skip(1).FirstOrDefault(), out var dots)) await SnapDpi(dots);
        if (Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap-readme").Skip(1).FirstOrDefault() is { } sample)
        {
            await SnapReadme((JsonObject)JsonNode.Parse(File.ReadAllText(sample))!, dir);
            QuitAll();
            return;
        }
        if (Environment.GetCommandLineArgs().Contains("--snap-fill")) await SnapFill();
        foreach (var v in ViewKeys.All)
        {
            Go(v);
            await Task.Delay(2500);
            Save(System.IO.Path.Combine(dir, v + ".png"));
            if (Grid1() is { Items.Count: > 0 } rows)
            {
                rows.SelectedIndex = 0;
                await Task.Delay(700);
                Save(System.IO.Path.Combine(dir, v + "-details.png"));
            }
        }
        if (Environment.GetCommandLineArgs().Contains("--snap-fill"))
        {
            if (J.Obj(S.State, "last_check") is { } last)
            {
                last["lowers"] ??= JsonNode.Parse("""[{"level":"high","title":"The firewall is off for public networks","points":15,"fix":"Turn it on in Windows Security.","page":"firewall"},{"level":"medium","title":"SmartScreen is off for apps and files","points":8,"fix":"Turn it on in Windows Security.","page":"smartscreen"}]""");
                Go("overview"); ((OverviewView)ViewFor("overview")).OpenWhy(); await Task.Delay(900);
                Save(System.IO.Path.Combine(dir, "why.png"));
            }
            Go("other"); ((ToolsView)ViewFor("other")).ShowExtensions((JsonObject)JsonNode.Parse("""
                {"ok":true,"later":false,"items":[
                {"name":"Free PDF Helper","level":"critical","points":100,"browsers":["Chrome"],"read":true,"says":"This is malware. Remove it in the browser now, then change the passwords you used in that browser.","why":["its browser's maker lists it as malware"],"may":["read and change every website you open","read what keeps you signed in on websites"]},
                {"name":"Tab Tidy","level":"medium","points":35,"browsers":["Chrome","Edge"],"read":true,"says":"Ellis cannot say that it is safe. Keep it only if you know it and need it.","why":["sends your chats with an AI assistant to an address on the internet"],"may":["read and change every website you open"]},
                {"name":"uBlock Origin Lite","level":"low","points":0,"browsers":["Chrome","Edge","Firefox"],"read":true,"says":"","why":[],"may":["read and change every website you open"]},
                {"name":"Dark Pages","level":"low","points":0,"browsers":["Firefox"],"read":true,"says":"","why":[],"may":[]}]}
                """)!); await Task.Delay(900);
            Save(System.IO.Path.Combine(dir, "extensions.png"));
            Go("settings"); ((SettingsView)ViewFor("settings")).ShowAppearance(); await Task.Delay(900);
            Save(System.IO.Path.Combine(dir, "appearance.png"));
            ((SettingsView)ViewFor("settings")).Show("Save camera RAW photos too"); await Task.Delay(900);
            Save(System.IO.Path.Combine(dir, "rewind.png"));
            // the question sheet, and the two older looks
            _ = Dispatcher.BeginInvoke(async () =>
            {
                await Task.Delay(1200);
                foreach (var w in Application.Current.Windows.OfType<SheetWindow>().ToList()) { Save(System.IO.Path.Combine(dir, "sheet.png"), w); w.Close(); }
            });
            Go("scan");
            Actions.AskScan("full");
            foreach (var dark in new[] { true, false })
            {
                Theme.DarkForPictures = dark;
                Theme.Apply("legacy");
                foreach (var v in new[] { "overview", "scan", "settings", "other" })
                {
                    Go(v); await Task.Delay(1200);
                    Save(System.IO.Path.Combine(dir, "legacy-" + (dark ? "dark-" : "light-") + v + ".png"));
                }
            }
            Theme.Apply(J.Obj(S.State, "settings"));
            await SnapMotion(dir);
        }
        if (Environment.GetCommandLineArgs().Contains("--snap-fill")) await SnapLive(dir);
        ShowOverlay(new AgreeView(HideOverlay)); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "agree.png"));
        var first = new WelcomeView(HideOverlay); ShowOverlay(first); await Task.Delay(2500); Save(System.IO.Path.Combine(dir, "welcome.png"));
        first.Go(WelcomeView.Last); await Task.Delay(600); Save(System.IO.Path.Combine(dir, "welcome-last.png"));
        HideOverlay();
        Width = 980; Height = 620; Go("realtime"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-realtime.png"));
        RealtimeView.WantLog = true; Go("realtime"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-realtime-log.png"));
        // live events arriving while the log tab is open, and after leaving and coming back
        for (int k = 0; k < 3; k++)
            S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = new JsonObject { ["time"] = DateTime.Now.ToString("HH:mm:ss"), ["level"] = k == 0 ? "critical" : "medium", ["title"] = "Test event " + k, ["detail"] = "", ["path"] = "" } });
        await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-realtime-log-live.png"));
        Go("overview"); await Task.Delay(800); Save(System.IO.Path.Combine(dir, "small-overview.png"));
        S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = new JsonObject { ["time"] = DateTime.Now.ToString("HH:mm:ss"), ["level"] = "medium", ["title"] = "Test event while away", ["detail"] = "", ["path"] = "" } });
        await Task.Delay(800); RealtimeView.WantLog = true; Go("realtime"); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-realtime-log-back.png"));
        // how many events the app holds and how many the list shows: they must be the same, however many there are
        var log = Grid1();
        File.WriteAllText(System.IO.Path.Combine(dir, "eventlog.txt"), $"events {S.Events.Count}, shown {log?.Items.Count ?? -1}");
        Go("settings"); await Task.Delay(2000); Save(System.IO.Path.Combine(dir, "small-settings.png"));
        Go("scan"); await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "small-scan.png"));
        if (Environment.GetCommandLineArgs().Contains("--snap-fill"))
        {
            SampleScan("threat", 40); await Task.Delay(900); Save(System.IO.Path.Combine(dir, "small-scanning.png"));
            S.HandleEvent(new JsonObject { ["type"] = "scan_done", ["files"] = 900, ["scanned"] = 900, ["counts"] = new JsonObject { ["low"] = 900 } });
        }
        await WheelCheck(System.IO.Path.Combine(dir, "wheel.txt"));
        if (Environment.GetCommandLineArgs().Contains("--snap-scan"))
        {
            Width = 1440; Height = 920;
            await Actions.StartScan("threat");
            await Task.Delay(6000); Save(System.IO.Path.Combine(dir, "scan-anim-1.png"));
            for (int i = 0; i < 40 && S.Scanning; i++) await Task.Delay(3000);
            Save(System.IO.Path.Combine(dir, "scan-anim-2.png"));
            if (S.Scanning) { await S.Call("stop_scan"); await Task.Delay(3000); }
            Go("scan"); await Task.Delay(2500); Save(System.IO.Path.Combine(dir, "scan-done.png"));
        }
        QuitAll();
    }

    /// <summary>Test aid (--snap-dpi <96 to 288>): draws the pages as on a screen with this scaling (120 is 125%, 144 is 150%), in the size
    /// Ellis opens in on a laptop screen of 1920 x 1080 dots. The window is told so as Windows does when it moves to such a screen.</summary>
    async Task SnapDpi(int dots)
    {
        var k = dots / 96.0;
        Width = Math.Max(MinWidth, Math.Min(1440, 1920 / k - 40)); Height = Math.Max(MinHeight, Math.Min(920, 1032 / k - 80));
        await Task.Delay(300);
        var place = new[] { -6000, 0, -6000 + (int)(Width * k), (int)(Height * k) };
        SendMessage(new System.Windows.Interop.WindowInteropHelper(this).Handle, 0x02E0, dots | dots << 16, place);       // WM_DPICHANGED
        await Task.Delay(800);
        if (VisualTreeHelper.GetDpi(this).PixelsPerInchX != dots) throw new InvalidOperationException("the scaling was not taken over");
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, nint w, int[] place);

    /// <summary>The README's pictures (--snap-readme <json>), with the made-up data of the web preview: nothing of this PC is in them.</summary>
    async Task SnapReadme(JsonObject d, string dir)
    {
        Width += 1280 - ((FrameworkElement)Content).ActualWidth; Height += 800 - ((FrameworkElement)Content).ActualHeight;
        var layers = J.Arr(S.State, "layers").DeepClone();
        foreach (var l in ((JsonArray)layers).OfType<JsonObject>()) l["state"] = J.Str(l, "name") == "Rewind" ? "off" : "on";
        void Fill()
        {
            var st = (JsonObject)d["st"]!.DeepClone();
            st["layers"] = layers.DeepClone();
            S.State = st;
            S.QItems = ((JsonArray)d["quarantine"]!).Select(q => (JsonObject)q!.DeepClone()).ToList();
            S.UnseenAlerts = 0;
            S.Mark("side", "navn", "overview", "realtime", "quarantine", "scan", "check", "rtlog", "harden");
        }
        async Task Shot(string page, string name, bool pick)
        {
            Go(page); Fill();
            await Task.Delay(1200);
            if (pick && Grid1() is { Items.Count: > 0 } rows) rows.SelectedIndex = 0;
            Fill();
            await Task.Delay(500);
            Save(System.IO.Path.Combine(dir, name));
        }
        int n = 0;
        foreach (var r in ((JsonArray)d["rtSeed"]!).Select(x => (JsonArray)x!))
            S.HandleEvent(new JsonObject { ["type"] = "rt_event", ["item"] = new JsonObject { ["time"] = $"{9 + n:00}:{(47 + 17 * n++) % 60:00}:12", ["level"] = r[1]!.DeepClone(), ["title"] = r[2]!.DeepClone(), ["detail"] = r[3]!.DeepClone(), ["path"] = r[4]?.DeepClone() } });
        // made-up names again: what Home shows of a day at work
        string[] seen = { "program|printer-driver.msi|low", "download|holiday-photos.zip|low", "start-up|OneDrive.exe|low", "download|invoice_2291.pdf.exe|high", "command|backup.ps1|low",
            "download|budget.xlsx|low", "program|music-player.exe|low", "download|game-save.7z|low", "program|notepad.exe|low", "download|recipe.pdf|low" };
        var hours = new JsonArray();
        int[] day = { 0, 0, 0, 0, 0, 0, 0, 14, 62, 148, 211, 96, 173, 120, 244, 188, 71, 0, 0, 0, 0, 0, 0, 0 };
        foreach (var x in day) hours.Add(x);
        for (int i = 0; i < seen.Length; i++)
        {
            var x = seen[i].Split('|');
            S.HandleEvent(new JsonObject { ["type"] = "checked", ["items"] = new JsonArray(new JsonObject { ["at"] = $"16:{12 + i * 2}:{(7 + i * 23) % 60:00}", ["what"] = x[0], ["name"] = x[1], ["level"] = x[2] }) });
        }
        ((JsonObject)d["st"]!)["today"] = new JsonObject { ["date"] = DateTime.Now.ToString("yyyy-MM-dd"), ["total"] = day.Sum(), ["hours"] = hours };
        await Shot("overview", "overview.png", false);
        Actions.OpenQuestions?.Invoke();
        await Shot("overview", "questions.png", false);
        CloseSide();
        RealtimeView.WantLog = true;
        await Shot("realtime", "realtime.png", true);
        await Shot("harden", "harden.png", false);
        var items = new JsonArray();
        foreach (var (_, area) in (JsonObject)d["FIND"]!)
            foreach (var f in ((JsonArray)area![1]!).Select(x => (JsonArray)x!))
                items.Add(new JsonObject { ["id"] = "f" + items.Count, ["area"] = area[0]!.DeepClone(), ["level"] = f[0]!.DeepClone(), ["title"] = f[1]!.DeepClone(), ["detail"] = f[2]?.DeepClone(), ["fix"] = f[3]?.DeepClone(), ["path"] = f.Count > 4 ? f[4]?.DeepClone() : null });
        S.HandleEvent(new JsonObject { ["type"] = "findings", ["label"] = "System check", ["items"] = items });
        await Shot("check", "check.png", true);
        S.HandleEvent(new JsonObject { ["type"] = "scan_start", ["label"] = "Threat scan", ["kind"] = "quick", ["total"] = 3880 });
        var counts = new JsonObject { ["critical"] = 0, ["high"] = 0, ["medium"] = 0, ["low"] = 0 };
        foreach (var t in ((JsonArray)d["THREATS"]!).Select(x => (JsonObject)x![1]!))
        {
            var it = (JsonObject)t.DeepClone();
            if (it["id"] == null) it["id"] = "t" + J.Str(it, "path");
            var lv = J.Str(it, "level");
            counts[lv] = J.Long(counts, lv) + 1;
            S.HandleEvent(new JsonObject { ["type"] = "scan_result", ["item"] = it });
        }
        S.HandleEvent(new JsonObject { ["type"] = "scan_done", ["label"] = "Threat scan", ["kind"] = "quick", ["files"] = 3880, ["scanned"] = 3880, ["seconds"] = 7, ["counts"] = counts });
        await Shot("scan", "results.png", true);
    }

    /// <summary>Test aid (--snap-fill): made-up rows, so the pictures show the lists as they look in use.</summary>
    async Task SnapFill()
    {
        void Ev(string json) => S.HandleEvent((JsonObject)JsonNode.Parse(json)!);
        string[] levels = { "critical", "high", "medium", "medium" }, scores = { "96", "71", "44", "38" };
        string[] files = { "invoice_2291.pdf.exe", "setup-helper.scr", "report-final.docm", "old-tool.zip" };
        Ev("""{"type":"scan_start","label":"Threat scan","kind":"quick","total":1840}""");
        Go("scan");
        Ev("""{"type":"scan_stage","stages":[{"key":"a","label":"Running programs","state":"done"},{"key":"b","label":"Start-up items","state":"done"},{"key":"c","label":"Downloads and Desktop","state":"run"},{"key":"d","label":"Start-up folders","state":"wait"}]}""");
        Ev("""{"type":"scan_progress","done":612,"total":1840,"scanned":702,"detections":0,"path":"C:\\Users\\Public\\Downloads\\photos-2026.zip"}""");
        await Task.Delay(1500);
        Save(System.IO.Path.Combine(Environment.GetCommandLineArgs().SkipWhile(x => x != "--snap").Skip(1).First(), "scanning.png"));
        for (int i = 0; i < files.Length; i++)
            Ev($$"""{"type":"scan_result","item":{"id":"t{{i}}","path":"C:\\Users\\Public\\Downloads\\{{files[i]}}","level":"{{levels[i]}}","score":{{scores[i]}},"verdict":"{{(i == 0 ? "Very likely malware" : i == 1 ? "High risk" : "Needs a look")}}","sha256":"{{new string('a', 64)}}","reasons":[[40,"Two file endings: it pretends to be a document",true],[12,"Came from the internet",false]]} }""");
        Ev("""{"type":"scan_done","files":1840,"scanned":1840,"counts":{"critical":1,"high":1,"medium":2,"low":1836},"errors":0}""");
        Ev("""{"type":"findings","items":[{"id":"f1","level":"high","area":"Start-up items","title":"A program in the Temp folder starts with Windows","path":"C:\\Users\\Public\\x.exe"},{"id":"f2","level":"medium","area":"Windows security","title":"The firewall is off for public networks"},{"id":"f3","level":"info","area":"Drivers","title":"No unusual drivers"}]}""");
        string[] titles = { "Program started: notepad.exe", "New start-up entry added", "New download checked: photo.jpg", "A script asked to run hidden" }, lv = { "low", "medium", "low", "high" };
        for (int i = 0; i < titles.Length; i++)
            Ev($$"""{"type":"rt_event","item":{"time":"14:0{{i}}:27","level":"{{lv[i]}}","title":"{{titles[i]}}","detail":"","path":""} }""");
        await Task.Delay(2000);                 // the end of a scan asks the engine for its state again
        Ev("""{"type":"score","score":74}""");
    }

    static readonly string[] SampleNames = { "photo.zip", "Spotify.exe", "setup.exe", "report-final.docm", "holiday 2026.jpg.zip", "printer-driver.msi", "notes.pdf", "invoice_2291.pdf.exe", "OneDrive.exe", "budget.xlsx", "game-save.7z", "update.ps1" };

    /// <summary>Test aid: made-up checks of a day, as the engine tells of them.</summary>
    void SampleDay(int lines)
    {
        var hours = new JsonArray(0, 0, 0, 0, 0, 0, 3, 41, 96, 130, 88, 142, 61, 174, 212, 117, 84, 36, 0, 0, 0, 0, 0, 0);
        int now = DateTime.Now.Hour;
        for (int i = now + 1; i < 24; i++) hours[i] = 0;
        if (J.Long(new JsonObject { ["n"] = hours[now]!.DeepClone() }, "n") == 0) hours[now] = 57;
        long total = hours.Sum(x => x!.GetValue<int>());
        var items = new JsonArray();
        string[] what = { "download", "program", "program", "download", "download", "program", "scan", "download", "start-up", "scan", "scan", "command" };
        for (int i = 0; i < lines; i++)
            items.Add(new JsonObject { ["at"] = DateTime.Now.AddSeconds(-7 * (lines - i)).ToString("HH:mm:ss"), ["name"] = SampleNames[i % 12], ["what"] = what[i % 12], ["level"] = i % 12 == 7 ? "high" : "low" });
        S.HandleEvent(new JsonObject { ["type"] = "checked", ["items"] = items, ["today"] = new JsonObject { ["date"] = DateTime.Now.ToString("yyyy-MM-dd"), ["total"] = total, ["hours"] = hours } });
    }

    void SampleScan(string kind, int files)
    {
        S.HandleEvent(new JsonObject { ["type"] = "scan_start", ["label"] = kind == "threat" ? "Threat scan" : "Quick scan", ["kind"] = kind, ["total"] = 41200 });
        if (kind == "threat")
            S.HandleEvent((JsonObject)JsonNode.Parse("""{"type":"scan_stage","stages":[{"key":"a","label":"Running programs","state":"done"},{"key":"b","label":"Start-up items","state":"done"},{"key":"c","label":"Downloads and Desktop","state":"run"},{"key":"d","label":"Start-up folders","state":"wait"}]}""")!);
        S.HandleEvent((JsonObject)JsonNode.Parse("""{"type":"scan_result","item":{"id":"s1","path":"C:\\Users\\Public\\Downloads\\invoice_2291.pdf.exe","level":"critical","score":96,"verdict":"Very likely malware"}}""")!);
        for (int i = 0; i < files; i += 8)
        {
            var recent = new JsonArray();
            for (int k = i; k < i + 8; k++) recent.Add(new JsonArray("C:\\Users\\Public\\" + new[] { "Downloads\\", "Desktop\\old things\\", "Downloads\\from the camera 2026\\July\\" }[k % 3] + SampleNames[k % 12], k % 12 == 7 ? "high" : "low"));
            S.HandleEvent(new JsonObject { ["type"] = "scan_progress", ["done"] = 17600 + i, ["total"] = 41200, ["scanned"] = 18210 + i, ["detections"] = 1, ["path"] = "C:\\Users\\Public\\Downloads\\photo.zip", ["rate"] = 3180, ["reused"] = 15904, ["recent"] = recent });
        }
    }

    /// <summary>Test aid: what moves while Ellis is at work, and what Home says when there is nothing to show or the protection is off.</summary>
    async Task SnapLive(string dir)
    {
        foreach (var dark in new[] { false, true })
        {
            Theme.DarkForPictures = dark; Theme.Reapply();
            await SnapLive(dir, dark ? "dark-" : "light-");
        }
        Theme.DarkForPictures = null; Theme.Reapply();
    }

    async Task SnapLive(string dir, string kind)
    {
        string At(string name) => System.IO.Path.Combine(dir, kind + name + ".png");
        void Set(bool on)
        {
            S.State!["realtime_on"] = on;
            S.State["protection"] = JsonNode.Parse(on ? """{"state":"protected","problems":[]}""" : """{"state":"off","problems":["Real-time protection is off."]}""");
            S.Mark("overview", "side");
        }
        S.Checks.Clear(); S.State!.Remove("today");
        S.State["today"] = new JsonObject { ["date"] = DateTime.Now.ToString("yyyy-MM-dd"), ["total"] = 0, ["hours"] = new JsonArray() };
        Go("overview"); Set(true); await Task.Delay(900); Save(At("home-empty"));
        SampleDay(26); Set(true); await Task.Delay(900); Save(At("home-on"));
        Actions.OpenQuestions!(); await Task.Delay(700); Save(At("side")); CloseSide();
        Set(false); await Task.Delay(700); Save(At("home-off"));
        Set(true);
        Go("scan"); SampleScan("threat", 40); await Task.Delay(1000); Save(At("live-threat"));
        S.HandleEvent(new JsonObject { ["type"] = "scan_done", ["files"] = 41200, ["scanned"] = 41200, ["seconds"] = 13, ["counts"] = new JsonObject { ["critical"] = 1, ["low"] = 41199 } });
        await Task.Delay(700); Save(At("live-threat-done"));
        foreach (var page in new[] { "settings", "realtime", "harden", "quarantine", "check" }) { Go(page); await Task.Delay(700); Save(At(page)); }
        Go("scan");
        SampleScan("quick", 40); await Task.Delay(1000); Save(At("live-quick"));
        S.HandleEvent(new JsonObject { ["type"] = "scan_done", ["files"] = 41200, ["scanned"] = 41200, ["seconds"] = 13, ["counts"] = new JsonObject { ["critical"] = 1, ["low"] = 41199 } });
        await Task.Delay(1500);
    }

    /// <summary>Test aid: a PC on which all is well, and what moves as a row of pictures: a page coming in, and the end of a scan.</summary>
    async Task SnapMotion(string dir)
    {
        void Ev(string json) => S.HandleEvent((JsonObject)JsonNode.Parse(json)!);
        async Task Film(string name, int pictures, int between)
        {
            for (int i = 0; i < pictures; i++) { Save(System.IO.Path.Combine(dir, name + "-" + i + ".png")); await Task.Delay(between); }
        }
        Go("quarantine"); await Task.Delay(800);
        void Well()
        {
            S.State!["realtime_on"] = true;
            S.State["protection"] = JsonNode.Parse("""{"state":"protected","problems":[]}""");
        }
        Well(); Go("overview"); await Film("motion-home", 5, 30);
        await Task.Delay(1800); Well(); Go("overview"); await Task.Delay(150); Save(System.IO.Path.Combine(dir, "armed.png"));
        // what the moving parts of Home cost, beside a page on which nothing moves
        var cost = "";
        foreach (var page in new[] { "overview", "other", "overview", "other" })
        {
            Go(page); await Task.Delay(2000);
            var me = System.Diagnostics.Process.GetCurrentProcess();
            var t0 = me.TotalProcessorTime; var w = System.Diagnostics.Stopwatch.StartNew();
            await Task.Delay(5000); me.Refresh();
            cost += $"{page} {(me.TotalProcessorTime - t0).TotalMilliseconds / w.ElapsedMilliseconds * 100:0.0}% of one core, seen {Motion.Seen}\n";
        }
        File.WriteAllText(System.IO.Path.Combine(dir, "cost.txt"), cost);
        Go("scan");
        Ev("""{"type":"scan_start","label":"Threat scan","kind":"threat","total":900}""");
        Ev("""{"type":"scan_stage","stages":[{"key":"a","label":"Running programs","state":"done"},{"key":"b","label":"Downloads and Desktop","state":"done"}]}""");
        Ev("""{"type":"scan_progress","done":900,"total":900,"scanned":900,"detections":0,"path":""}""");
        Go("overview"); await Task.Delay(900); Save(System.IO.Path.Combine(dir, "home-scanning.png"));
        Go("scan"); await Task.Delay(900);
        Ev("""{"type":"scan_done","files":900,"scanned":900,"counts":{"low":900},"errors":0}""");
        await Film("motion-well", 4, 60);
        await Task.Delay(1500); Save(System.IO.Path.Combine(dir, "scan-well.png"));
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

    /// <summary>The list of the page that is open.</summary>
    DataGrid? Grid1()
    {
        DataGrid? found = null;
        void Look(DependencyObject d)
        {
            for (int i = 0, n = VisualTreeHelper.GetChildrenCount(d); i < n && found == null; i++)
            {
                var c = VisualTreeHelper.GetChild(d, i);
                if (c is DataGrid g && g.IsVisible) { found = g; return; }
                Look(c);
            }
        }
        Look((DependencyObject)_host.Content);
        return found;
    }

    void Save(string path, Window? other = null)
    {
        var el = (FrameworkElement)(other ?? this).Content;
        var dpi = VisualTreeHelper.GetDpi(this);
        var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap((int)(el.ActualWidth * el.LayoutTransform.Value.M11 * dpi.DpiScaleX), (int)(el.ActualHeight * el.LayoutTransform.Value.M22 * dpi.DpiScaleY), dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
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
        if (_overlay.Visibility != Visibility.Visible) _before = Keyboard.FocusedElement;
        _overlay.Visibility = Visibility.Visible;
        // what lies below is covered, but the Tab key and a screen reader would still go there
        foreach (var x in _below) x.Visibility = Visibility.Hidden;
        if (_overlay.IsVisible) Feel.Enter(el, 0, 18, 0, 320);
    }
    public void HideOverlay()
    {
        _overlay.Children.Clear();
        _overlay.Visibility = Visibility.Collapsed;
        foreach (var x in _below) x.Visibility = Visibility.Visible;
        KeyboardBack(_before);
        _before = null;
        S.Mark("side", "overview", "settings");
    }

    /// <summary>The keyboard goes back to where it was, or to the open page's line in the menu if that is gone. (That only for somebody
    /// who uses the keyboard: with the mouse, the frame around the line would be a riddle.)</summary>
    void KeyboardBack(IInputElement? to)
    {
        if (to is UIElement { IsVisible: true, Focusable: true } e && e is not Window && e.Focus()) return;
        if (_byKeys && _nav.TryGetValue(S.View, out var line)) line.Focus();
    }

    void PlayIntro()
    {
        if (Buddy.ReducedMotion || !Buddy.Shown) return;
        var intro = new Grid { IsHitTestVisible = false };
        intro.SetResourceReference(Panel.BackgroundProperty, "Ground");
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
        var keys = _nav.Keys.ToList();
        int way = Math.Sign(keys.IndexOf(view) - keys.IndexOf(S.View));
        S.View = view;
        ShowMenu();
        if (_nav.TryGetValue(view, out var rb) && rb.IsChecked != true) rb.IsChecked = true;
        if (rb != null) rb.BringIntoView();                    // in a low window the menu scrolls
        var el = ViewFor(view);
        bool other = !ReferenceEquals(_host.Content, el);
        _host.Content = el;
        PlaceMarker(other);
        if (other && _host.IsVisible) Feel.Enter(_host, 0, 16 * way);          // from below when it is further down in the menu, else from above
        if (view == "realtime") { S.UnseenAlerts = 0; S.Mark("navn"); }
        (el as IView)?.Shown();
        S.Mark(view, "overview", "scan", "rtlog");
        if (view == "realtime") S.Mark("realtime", "rtlog");
    }

    /// <summary>Puts the marker behind the open page's line in the menu. glide: on its way there from the last one.</summary>
    void PlaceMarker(bool glide)
    {
        if (!_nav.TryGetValue(S.View, out var line) || _menu.ActualHeight <= 0) return;
        _menu.UpdateLayout();
        if (line.ActualHeight <= 0 || line.Visibility != Visibility.Visible) { _marker.Visibility = Visibility.Collapsed; return; }
        double y = line.TranslatePoint(new Point(0, 0), _menu).Y;
        var t = (TranslateTransform)_marker.RenderTransform;
        bool shown = _marker.Visibility == Visibility.Visible;
        _marker.Height = line.ActualHeight;
        _marker.Visibility = Visibility.Visible;
        if (glide && shown) Feel.Glide(t, TranslateTransform.YProperty, y, 320);
        else if (t.Y != y && !t.HasAnimatedProperties) t.Y = y;
        else if (!glide) { t.BeginAnimation(TranslateTransform.YProperty, null); t.Y = y; }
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
        if (d.Contains("live") || d.Contains("overview")) RenderStrip();
        foreach (var v in _views.Values) if (v is IView iv) { try { iv.Render(d); } catch (Exception ex) { App.LogUi("render " + iv.Key, ex); } }
        if (d.Contains("side")) UpdateTray();
    }

    void RenderSide()
    {
        var st = S.State;
        if (st == null) return;
        bool lost = S.Lost && !S.EngineGone;            // then what was last heard is not known to be true any more
        bool on = J.Bool(st, "realtime_on") && !lost, quiet = J.Bool(st, "quiet");
        var prot = S.Protection();
        var problem = prot.state == "partial" ? prot.problems.FirstOrDefault() : null;      // ("checking" is none)
        _watchDot.Fill = Theme.Brush(lost || on && problem != null ? "High" : on ? "Ok" : "Critical");
        var line = lost ? "Ellis is not answering" : !on ? "Real-time protection off" : "Real-time protection on" + (problem != null ? ", with a problem" : "") + (quiet ? " · quiet mode" : "");
        // (on Home the large line above the buttons is read out)
        if (S.View == "overview" || _watch.Text == "") _watch.Text = line; else Ui.Say(_watch, line);
        _watch.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        _watch.ToolTip = lost || on && problem != null ? problem : on && quiet ? "A full-screen app is running, so notifications are held until it closes." : null;
        if (Buddy.SayKey is "watch" or "off" or "") Buddy.IdleSay();
    }

    /// <summary>The simple view leaves two pages out of the menu: Harden Windows, and Blocked programs while nothing is blocked. A page
    /// that is open, because a button led to it, is in the menu too.</summary>
    void ShowMenu()
    {
        _ease.Visibility = Ease.Simple ? Visibility.Visible : Visibility.Collapsed;
        _nav["harden"].Visibility = Ease.Simple && S.View != "harden" ? Visibility.Collapsed : Visibility.Visible;
        _nav["blocked"].Visibility = Ease.Simple && S.View != "blocked" && S.GateHeld + S.GateLocked == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    void RenderNavCounts()
    {
        ShowMenu();
        void Set(string key, long n, bool hot)
        {
            NavCount(key, n > 0 ? Fmt.Num(n) : "", hot);
        }
        Set("scan", S.OpenThreats(), true);
        Set("check", S.SeriousFindings(), true);
        Set("realtime", S.UnseenAlerts, true);
        Set("quarantine", J.Long(S.State, "quarantine_count"), false);
        Set("blocked", S.GateHeld > 0 ? S.GateHeld : S.GateLocked, S.GateHeld > 0);
        Set("other", S.UpdatesPending, false);
    }

    /// <summary>The number (or dot) at the end of a line of the menu. hot: something there wants a look.</summary>
    void NavCount(string key, string text, bool hot)
    {
        var t = _navN[key];
        var badge = (Border)t.Parent;
        t.Text = text;
        t.SetResourceReference(TextBlock.ForegroundProperty, hot ? "OnRust" : "Ink2");
        badge.SetResourceReference(Border.BackgroundProperty, hot ? "Rust" : "Raised2");
        badge.Visibility = text == "" ? Visibility.Collapsed : Visibility.Visible;
        // a screen reader says the name of the line and not the number in it
        System.Windows.Automation.AutomationProperties.SetHelpText(_nav[key], text == "" ? "" : key switch
        {
            "scan" => "Threats found: " + text, "check" => "Problems found: " + text, "realtime" => "New alerts: " + text, "quarantine" => "Items: " + text,
            "blocked" => "Programs: " + text, "other" => "Updates: " + text, _ => "Changes not applied yet",
        });
    }

    void OnBuddy()
    {
        if (_buddy.Clip != Buddy.Clip) _buddy.Clip = Buddy.Clip;
        _hop.Y = Buddy.Hopping ? -5 : 0;
        _say.Text = Buddy.SayText;
        // on her own she would only repeat the line about real-time protection right below her
        _say.Visibility = _buddy.Visibility != Visibility.Visible || Buddy.SayKey is "watch" or "off" or "" ? Visibility.Collapsed : Visibility.Visible;
    }

    // ================================================================= notices

    public Border Notice(string level, string text, bool sticky)
    {
        var l = (level ?? "info").ToLowerInvariant();
        var card = new Border { BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, 0, 8) };
        card.SetResourceReference(Border.BackgroundProperty, "Float");
        card.SetResourceReference(Border.CornerRadiusProperty, "RSheet");
        var key = l switch { "critical" or "error" => "Critical", "high" or "warning" => "High", "medium" => "Medium", "ok" or "low" => "Ok", _ => "Info" };
        card.SetResourceReference(Border.BorderBrushProperty, "Line3");
        card.Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 16, ShadowDepth = 4, Opacity = 0.2, Direction = 270 };
        var tint = new Border { Padding = new Thickness(14, 8, 8, 8) };
        tint.SetResourceReference(Border.BackgroundProperty, key == "Info" ? "Raised" : key + "Soft");
        tint.SetResourceReference(Border.CornerRadiusProperty, "RSheet");
        card.Child = tint;
        var dp = new DockPanel();
        var x = new Button { Content = Ui.Icon("\uE711", 12), Style = Ui.S("BtnBare"), Margin = new Thickness(8, 0, 0, 0), VerticalAlignment = VerticalAlignment.Top, ToolTip = "Dismiss" };
        System.Windows.Automation.AutomationProperties.SetName(x, "Dismiss");
        IInputElement? before = null;
        x.GotKeyboardFocus += (_, e) => { if (e.OldFocus is not Button { Tag: Border }) before = e.OldFocus; };
        x.Tag = card;
        x.Click += (_, _) => { if (x.IsKeyboardFocused) KeyboardBack(before); Feel.Leave(card, _notices); };
        DockPanel.SetDock(x, Dock.Right);
        dp.Children.Add(x);
        var sign = Ui.LevelSign(key == "Ok" ? "low" : key.ToLowerInvariant());
        sign.Margin = new Thickness(0, 8, 12, 0);
        sign.VerticalAlignment = VerticalAlignment.Top;
        DockPanel.SetDock(sign, Dock.Left);
        dp.Children.Add(sign);
        var t = Ui.T(text ?? "", "Body");
        t.Margin = new Thickness(0, 6, 0, 6);
        Ui.Live(t, urgent: l is "critical" or "high" or "error" or "warning");
        ContextMenu CopyMenu()
        {
            var copy = new MenuItem { Header = "Copy" };
            copy.Click += (_, _) => { try { Clipboard.SetText(text ?? ""); } catch { } };
            return new ContextMenu { Items = { copy } };
        }
        t.ContextMenu = CopyMenu();
        // the text can't have the keyboard: the menu key on Dismiss has the same menu. A right click there does nothing, as before.
        x.ContextMenu = CopyMenu();
        x.ContextMenuOpening += (_, e) => { if (e.CursorLeft >= 0) e.Handled = true; };        // (below 0: asked for with a key)
        dp.Children.Add(t);
        tint.Child = dp;
        _notices.Children.Add(card);
        if (_notices.IsVisible) Feel.Enter(card, 36, 0);
        Ui.Announce(t);
        while (_notices.Children.Count > 4) _notices.Children.RemoveAt(0);
        if (!sticky && l is not ("critical" or "high" or "error" or "warning"))
        {
            var tm = new DispatcherTimer { Interval = TimeSpan.FromSeconds(9) };
            tm.Tick += (_, _) => { tm.Stop(); Feel.Leave(card, _notices); };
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
        BackOnScreen();
        Activate();
        Topmost = true; Topmost = false;
        Focus();
        _ = S.Call("host_visible", true);
    }

    /// <summary>False in the unit tests: no icon, no window and no Windows notification of theirs belongs on anyone's desktop.</summary>
    public static bool ShowTray = true;

    void StartTray()
    {
        _ni = new TrayIcon(ShowFromTray, TrayMenu, ShowTray);
        UpdateTray();
    }

    IReadOnlyList<TrayIcon.Item> TrayMenu() => new TrayIcon.Item[]
    {
        new("Open", ShowFromTray, true),
        new(J.Bool(S.State, "realtime_on") ? "Pause protection" : "Resume protection", () => _ = ToggleFromTray()),
        new(null),
        new("Quit", () => { if (Pending.Items.Count > 0) ShowFromTray(); if (LeaveChanges()) QuitAll(); }),
    };

    async Task ToggleFromTray()
    {
        bool on = J.Bool(S.State, "realtime_on");
        // nothing is watched before the rules are agreed: the window shows them
        if (!on && S.State?["rules_agreed"] is JsonValue ra && ra.TryGetValue(out bool agreed) && !agreed) { ShowFromTray(); return; }
        var r = await S.Call("set_realtime", !on);
        if (J.IsErr(r) && J.Str(r, "error") != "cancelled")
            S.Notice("high", "Could not switch real-time protection " + (on ? "off" : "on") + ": " + J.ErrText(r));
        await S.RefreshState();
        S.Mark("side", "overview", "realtime");
    }

    string _trayKey = "";
    void UpdateTray()
    {
        if (_ni == null) return;
        var st = S.Protection().state;
        if (st == _trayKey) return;
        _trayKey = st;
        var colour = st switch { "protected" => Color.FromRgb(0xd9, 0x53, 0x2c), "off" => Color.FromRgb(0x8a, 0x87, 0x80), _ => Color.FromRgb(0xe6, 0xb8, 0x2e) };
        _ni.Set(colour, st switch
        {
            "protected" => "Ellis - real-time watch on",
            "checking" => "Ellis - checking protection",
            "partial" => "Ellis - partly protected: open Ellis to see why",
            _ => "Ellis - real-time watch off",
        });
    }

    void RemoveTray()
    {
        if (_ni == null) return;
        _ni.Dispose();
        _ni = null;
    }

    /// <summary>Changes that were not applied would be lost without a word, although the window already shows them (a new look does so at
    /// once). False: the user goes back to them.</summary>
    bool LeaveChanges()
    {
        int n = Pending.Items.Count;
        if (n == 0) return true;
        if (_asking) return false;
        _asking = true;
        try
        {
            if (S.View is not ("settings" or "realtime")) Go("settings");       // (both have the bar with "Apply changes")
            if (!AskToLeave(n == 1 ? "1 change is not applied yet" : n + " changes are not applied yet",
                            "If you close Ellis now, " + (n == 1 ? "it is" : "they are") + " lost. To keep " + (n == 1 ? "it" : "them") + ", choose Cancel and then Apply changes.")) return false;
            Pending.Discard();
            return true;
        }
        finally { _asking = false; }
    }
    bool _asking;
    /// <summary>(The unit tests answer in the user's place: none of their windows belongs on anyone's desktop.)</summary>
    public static Func<string, string, bool> AskToLeave = (title, text) => Ui.Confirm(title, new object[] { text }, "Close without " + (title.StartsWith("1 ") ? "it" : "them"), focusCancel: true).Result;

    void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_quitting) return;
        if (Pending.Items.Count > 0)
        {
            e.Cancel = true;                            // (no question can be asked while a window closes)
            Dispatcher.BeginInvoke(() => { if (LeaveChanges()) Close(); });
            return;
        }
        if ((J.Bool(S.State, "realtime_on") || Store.ComingBack && _goneWatching) && _ni != null)
        {
            e.Cancel = true;
            Hide();
            if (!NativePrefs.Get("tray_notice_shown"))
            {
                NativePrefs.Set("tray_notice_shown", true);
                _ni.Notify("Ellis is still running", "Real-time watch is still on. Right-click the tray icon to open Ellis or quit.", false);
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
            NoteUnapplied();
            RemoveTray();
            EngineClient.Instance.Quit();
        }
        Application.Current.Shutdown(0);
    }

    /// <summary>Changes in Settings that wait for Apply when Windows shuts down: they are neither applied, as nobody said so, nor do
    /// they hold Windows up. Only that there were some is written down, and the next start says so.</summary>
    public static void NoteUnapplied()
    {
        if (Pending.Items.Count > 0) NativePrefs.Set("changes_lost", true);
    }

    public static void TellUnapplied()
    {
        if (!NativePrefs.Get("changes_lost")) return;
        NativePrefs.Set("changes_lost", false);
        Store.I.Notice("info", "Windows shut down before your last changes in Settings were applied, so they were not saved. Make them again if you still want them.", true);
    }

    const string DrawnAnew = "--drawn-anew", ScanLost = "--scan-lost";
    static readonly TimeSpan NotAgainWithin = TimeSpan.FromMinutes(2);

    /// <summary>
    /// The window stays blank for good (see DrawingWatch): closes Ellis and starts it again, in the tray if it was there. Not
    /// more than once in two minutes, so an unstable graphics driver cannot keep Ellis starting. What the engine is just
    /// doing for the window is finished first, and so is a scan when nobody has the window open.
    /// </summary>
    async void DrawAnew()
    {
        var early = NotAgainWithin - (DateTime.Now - Started());
        if (early > TimeSpan.Zero) await Task.Delay(early);
        while (!Open() && S.Scanning && !_quitting) await Task.Delay(1000);
        for (int i = 0; i < 50 && EngineClient.Instance.Busy && !_quitting; i++) await Task.Delay(200);
        if (_quitting) return;
        _quitting = true;
        var args = new List<string> { DrawnAnew };
        if (!Open()) args.Add("--tray");
        else if (S.Scanning) args.Add(ScanLost);
        RemoveTray();
        Hide();
        await Task.Run(() => EngineClient.Instance.Quit());
        App.FreeWindow();                               // the new one must not hand over to this one
        try { System.Diagnostics.Process.Start(Environment.ProcessPath!, args)?.Dispose(); }
        catch (Exception ex)
        {
            App.LogUi("start again", ex);
            MessageBox.Show("Ellis had to close, because Windows no longer drew its window, and could not start again. Please open Ellis yourself: until then it does not protect this PC.",
                            "Ellis", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        // Not Shutdown: closing its windows, WPF fails once more over its drawing, and Windows records that as a crash of Ellis.
        Environment.Exit(0);

        bool Open() => IsVisible && WindowState != WindowState.Minimized;
        static DateTime Started() { using var p = System.Diagnostics.Process.GetCurrentProcess(); return p.StartTime; }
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
        var owner = Application.Current.MainWindow is { IsVisible: true } w ? w : null;
        // (without a window of its own a dialog belongs to the desktop)
        bool Chosen(Microsoft.Win32.CommonDialog x) => (owner != null ? x.ShowDialog(owner) : x.ShowDialog()) == true;
        if (kind == "folder")
        {
            var f = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder" };
            if (dir != "") f.InitialDirectory = dir;
            return Chosen(f) ? new[] { f.FolderName } : null;
        }
        string filter = string.Join("|", types.Select(PyFilter));
        if (kind == "save")
        {
            var s = new Microsoft.Win32.SaveFileDialog { FileName = J.Str(d, "save_filename"), OverwritePrompt = true, AddExtension = true };
            if (filter != "") s.Filter = filter;
            if (dir != "") s.InitialDirectory = dir;
            return Chosen(s) ? new[] { s.FileName } : null;
        }
        var o = new Microsoft.Win32.OpenFileDialog { Multiselect = J.Bool(d, "multiple"), CheckFileExists = true };
        if (filter != "") o.Filter = filter;
        if (dir != "") o.InitialDirectory = dir;
        return Chosen(o) ? o.FileNames : null;
    }

    /// <summary>pywebview's "Description (*.a;*.b)" becomes Windows' "Description (*.a;*.b)|*.a;*.b".</summary>
    static string PyFilter(string t)
    {
        var m = System.Text.RegularExpressions.Regex.Match(t, @"\(([^)]*)\)\s*$");
        var pat = m.Success ? m.Groups[1].Value.Replace(' ', ';') : "*.*";
        return t + "|" + pat;
    }
}
