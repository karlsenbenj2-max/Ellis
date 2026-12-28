// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using Ellis.Controls;

using System.Text;

namespace Ellis.Setup;

/// <summary>
/// The frame Setup and the uninstaller share (installer/wizard/wizard.css): a fixed-size window with the step list and
/// Akari on the left, the page on the right, and a bar of buttons at the bottom that can turn into a yes/no question.
/// It follows Windows' light or dark setting, as the web wizard did.
/// </summary>
public class WizardShell : Window
{
    protected readonly StackPanel Steps = new() { Margin = new Thickness(0, 18, 0, 0) };
    protected readonly ContentControl Page = new() { Focusable = false };
    protected readonly TextBlock Status = new() { VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, FontSize = 12.5 };
    protected readonly Button BackBtn, NextBtn, CancelBtn;
    readonly StackPanel _navBtns, _askBtns;
    readonly TextBlock _askText = new() { VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold };
    readonly Button _askYes, _askNo;
    Action? _onYes;
    protected readonly Akari Buddy = new() { Width = 120, Height = 120, HorizontalAlignment = HorizontalAlignment.Left };
    public bool Busy;                                            // no closing mid-copy

    protected WizardShell(string title, string product, double w, double h, string railNote)
    {
#if DEBUG
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ELLIS_SETUP_SNAP")))
        {
            // the pictures are taken beside the screen
            Loaded += (_, _) => Left = -6000;
            ShowActivated = ShowInTaskbar = false;
        }
#endif
        Title = title;
        Width = w; Height = h;
        ResizeMode = ResizeMode.CanMinimize;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        UseLayoutRounding = true;
        SetResourceReference(BackgroundProperty, "Ground");
        SetResourceReference(ForegroundProperty, "Ink");
        try { Icon = System.Windows.Media.Imaging.BitmapFrame.Create(new Uri("pack://application:,,,/Resources/ellis.ico")); } catch { }

        var root = new Grid();
        root.SetResourceReference(Panel.BackgroundProperty, "Ground");
        root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(206) });
        root.ColumnDefinitions.Add(new ColumnDefinition());

        // ---- the rail
        var rail = new DockPanel { Margin = new Thickness(20, 22, 16, 16) };
        var railBg = new Border { Child = rail, BorderThickness = new Thickness(0, 0, 1, 0) };
        railBg.SetResourceReference(Border.BackgroundProperty, "Side");
        railBg.SetResourceReference(Border.BorderBrushProperty, "Line");
        var brand = new StackPanel { Orientation = Orientation.Horizontal };
        brand.Children.Add(new Mark { Width = 26, Height = 26, Margin = new Thickness(0, 0, 10, 0) });
        var bt = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        bt.Children.Add(Ui.T(product, size: 14, weight: FontWeights.SemiBold, wrap: false));
        bt.Children.Add(Ui.T(Inst.Version, size: 11.5, brush: "Ink3", wrap: false));
        brand.Children.Add(bt);
        DockPanel.SetDock(brand, Dock.Top);
        rail.Children.Add(brand);
        DockPanel.SetDock(Steps, Dock.Top);
        rail.Children.Add(Steps);
        var note = Ui.T(railNote, size: 11.5, brush: "Ink3");
        DockPanel.SetDock(note, Dock.Bottom);
        rail.Children.Add(note);
        Buddy.Margin = new Thickness(-6, 0, 0, 8);
        Buddy.VerticalAlignment = VerticalAlignment.Bottom;
        rail.Children.Add(Buddy);
        root.Children.Add(railBg);

        // ---- page and bar
        var right = new Grid();
        right.RowDefinitions.Add(new RowDefinition());
        right.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var scroll = new ScrollViewer { Content = Page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(30, 26, 30, 12), Focusable = false };
        right.Children.Add(scroll);
        var bar = new DockPanel { Margin = new Thickness(30, 10, 22, 14), LastChildFill = true };
        var barBg = new Border { Child = bar, BorderThickness = new Thickness(0, 1, 0, 0) };
        barBg.SetResourceReference(Border.BorderBrushProperty, "Line");
        Grid.SetRow(barBg, 1);
        right.Children.Add(barBg);
        BackBtn = Ui.Btn("Back", () => OnBack());
        NextBtn = Ui.Btn("Next", () => OnNext(), "BtnPrimary");
        CancelBtn = Ui.Btn("Cancel", () => OnCancel());
        NextBtn.IsDefault = false;
        foreach (var b in new[] { BackBtn, NextBtn, CancelBtn }) { b.MinWidth = 86; b.Margin = new Thickness(8, 0, 0, 0); }
        _navBtns = new StackPanel { Orientation = Orientation.Horizontal };
        _navBtns.Children.Add(BackBtn); _navBtns.Children.Add(NextBtn); _navBtns.Children.Add(CancelBtn);
        _askNo = Ui.Btn("Keep going", () => CloseAsk());
        _askYes = Ui.Btn("Yes", () => { var f = _onYes; CloseAsk(); f?.Invoke(); }, "BtnPrimary");
        foreach (var b in new[] { _askNo, _askYes }) { b.MinWidth = 86; b.Margin = new Thickness(8, 0, 0, 0); }
        _askBtns = new StackPanel { Orientation = Orientation.Horizontal, Visibility = Visibility.Collapsed };
        _askBtns.Children.Add(_askNo); _askBtns.Children.Add(_askYes);
        var btns = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        btns.Children.Add(_navBtns); btns.Children.Add(_askBtns);
        DockPanel.SetDock(btns, Dock.Right);
        bar.Children.Add(btns);
        _askText.Visibility = Visibility.Collapsed;
        var left = new Grid();
        left.Children.Add(Status); left.Children.Add(_askText);
        Status.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        bar.Children.Add(left);
        Grid.SetColumn(right, 1);
        root.Children.Add(right);
        Content = root;

        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { e.Handled = true; if (_askBtns.IsVisible) CloseAsk(); else OnCancel(); }
            else if (e.Key == Key.Enter && e.OriginalSource is not Button && e.OriginalSource is not CheckBox && !_askBtns.IsVisible) { e.Handled = true; OnNext(); }
        };
        Closing += (_, e) => { if (Busy) e.Cancel = true; };
        SourceInitialized += (_, _) => DarkTitle();
    }

    protected void SetSteps(IEnumerable<string> labels, int now, int doneBefore)
    {
        Steps.Children.Clear();
        int i = 0;
        foreach (var l in labels)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 9) };
            var dot = new Border { Width = 18, Height = 18, CornerRadius = new CornerRadius(9), Margin = new Thickness(0, 0, 10, 0), BorderThickness = new Thickness(1.5) };
            var num = new TextBlock { Text = i < doneBefore ? "✓" : (i + 1).ToString(CultureInfo.InvariantCulture), FontSize = 10, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            dot.Child = num;
            var t = Ui.T(l, size: 13, wrap: false);
            if (i == now)
            {
                dot.SetResourceReference(Border.BackgroundProperty, "Rust"); dot.SetResourceReference(Border.BorderBrushProperty, "Rust");
                num.Foreground = Brushes.White; t.FontWeight = FontWeights.SemiBold;
            }
            else if (i < doneBefore)
            {
                dot.SetResourceReference(Border.BorderBrushProperty, "Rust"); num.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
            }
            else
            {
                dot.SetResourceReference(Border.BorderBrushProperty, "Line2"); num.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
                t.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            }
            row.Children.Add(dot); row.Children.Add(t);
            Steps.Children.Add(row);
            i++;
        }
    }

    protected void Ask(string text, string yes, Action onYes, string no = "Keep going")
    {
        _askText.Text = text; _askYes.Content = yes; _askNo.Content = no; _onYes = onYes;
        _askText.Visibility = Visibility.Visible; Status.Visibility = Visibility.Collapsed;
        _askBtns.Visibility = Visibility.Visible; _navBtns.Visibility = Visibility.Collapsed;
        _askNo.Focus();
    }

    protected void CloseAsk()
    {
        _askText.Visibility = Visibility.Collapsed; Status.Visibility = Visibility.Visible;
        _askBtns.Visibility = Visibility.Collapsed; _navBtns.Visibility = Visibility.Visible;
        _onYes = null;
    }

#if DEBUG
    /// <summary>Test aid (Debug builds only): ELLIS_SETUP_SNAP=&lt;folder&gt; renders the given pages to PNG files.</summary>
    protected async Task SnapPages(IEnumerable<(string name, Action show)> pages)
    {
        var dir = Environment.GetEnvironmentVariable("ELLIS_SETUP_SNAP");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        foreach (var (name, show) in pages)
        {
            show();
            await Task.Delay(700);
            var c = (FrameworkElement)Content;
            var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap((int)c.ActualWidth, (int)c.ActualHeight, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(c);
            var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
            enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
            using var fs = File.Create(System.IO.Path.Combine(dir, name + ".png"));
            enc.Save(fs);
        }
        Busy = false;
        Close();
    }
#endif

    protected virtual void OnBack() { }
    protected virtual void OnNext() { }
    protected virtual void OnCancel() { }

    // ------------------------------------------------------------------ page parts
    protected static TextBlock H1(string text) => Ui.T(text, size: 22, weight: FontWeights.SemiBold);

    protected static TextBlock Lede(string text)
    {
        var t = Ui.T(text, size: 13.5, brush: "Ink2");
        t.Margin = new Thickness(0, 6, 0, 16);
        t.LineHeight = 20;
        return t;
    }

    /// <summary>A note box: kind "err", "warn" or "note".</summary>
    protected static Border Msg(string kind, params UIElement[] kids)
    {
        var sp = new StackPanel();
        foreach (var k in kids) sp.Children.Add(k);
        var b = new Border { Child = sp, Padding = new Thickness(14, 10, 14, 10), CornerRadius = new CornerRadius(8), Margin = new Thickness(0, 10, 0, 0) };
        b.SetResourceReference(Border.BackgroundProperty, kind switch { "err" => "CriticalSoft", "warn" => "HighSoft", _ => "RustSoft" });
        return b;
    }

    /// <summary>A label and its text, for the fact lists on the first pages.</summary>
    protected static Grid Facts(params (string label, string text)[] rows)
    {
        var g = new Grid { Margin = new Thickness(0, 4, 0, 0) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(124) });
        g.ColumnDefinitions.Add(new ColumnDefinition());
        int r = 0;
        foreach (var (l, t) in rows)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var lt = Ui.T(l, size: 12.5, brush: "Ink3"); lt.Margin = new Thickness(0, 5, 10, 5);
            var tt = Ui.T(t, size: 13); tt.Margin = new Thickness(0, 5, 0, 5); tt.LineHeight = 19;
            Grid.SetRow(lt, r); Grid.SetRow(tt, r); Grid.SetColumn(tt, 1);
            g.Children.Add(lt); g.Children.Add(tt);
            r++;
        }
        return g;
    }

    /// <summary>A checkbox with a title and a hint line under it.</summary>
    protected static CheckBox Option(string title, string hint, bool on)
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.T(title, size: 13.5, weight: FontWeights.SemiBold));
        var h = Ui.T(hint, size: 12.5, brush: "Ink2"); h.Margin = new Thickness(0, 2, 0, 0);
        sp.Children.Add(h);
        return new CheckBox { Content = sp, IsChecked = on, Margin = new Thickness(0, 0, 0, 14), VerticalContentAlignment = VerticalAlignment.Top };
    }

    /// <summary>The task list on the install and removal pages.</summary>
    protected static void RenderTasks(StackPanel host, IEnumerable<TaskItem> tasks)
    {
        host.Children.Clear();
        var word = new Dictionary<string, string> { ["wait"] = "", ["run"] = "working", ["ok"] = "done", ["skip"] = "skipped", ["bad"] = "failed" };
        foreach (var t in tasks)
        {
            var d = new DockPanel { Margin = new Thickness(0, 3, 0, 3) };
            var w = Ui.T(word.GetValueOrDefault(t.State, ""), size: 12, wrap: false);
            w.SetResourceReference(TextBlock.ForegroundProperty, t.State switch { "ok" => "Ok", "bad" => "Critical", "run" => "Rust", _ => "Ink3" });
            DockPanel.SetDock(w, Dock.Right);
            d.Children.Add(w);
            var l = Ui.T((t.State == "ok" ? "✓  " : t.State == "bad" ? "✕  " : t.State == "run" ? "›  " : "·  ") + t.Label, size: 13);
            if (t.State == "wait" || t.State == "skip") l.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            d.Children.Add(l);
            host.Children.Add(d);
        }
    }

    // ------------------------------------------------------------------ dark title bar on a dark Windows theme
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);

    void DarkTitle()
    {
        if (!Theme.WindowsDark()) return;
        try { int v = 1; DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 20, ref v, 4); } catch { }
    }
}

/// <summary>installer/wizard/setup.html and setup.js, natively.</summary>
public sealed class SetupWindow : WizardShell
{
    static readonly string[] Pages = { "welcome", "about", "terms", "location", "options", "install", "finish" };
    static readonly string[] Labels = { "Welcome", "What it does", "Terms", "Location", "Options", "Install", "Finish" };
    readonly Installer _inst;
    string _page = "welcome";
    bool _finished;
    readonly Dictionary<string, FrameworkElement> _views = new();
    // location
    readonly TextBox _dir = new() { FontSize = 13 };
    readonly StackPanel _dirMsg = new();
    readonly TextBlock _dirFacts = Ui.T("", size: 12.5, brush: "Ink2");
    CheckResult? _check;
    int _checkSeq;
    readonly DispatcherTimer _vTimer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    // options and terms
    CheckBox _accept = null!, _oStart = null!, _oDesktop = null!, _oAuto = null!, _oLaunch = null!;
    // install
    readonly ProgressBar _meter = new() { Style = Ui.S("Bar"), Minimum = 0, Maximum = 100, Margin = new Thickness(0, 14, 0, 6) };
    readonly TextBlock _hInstall = H1("Installing"), _cntFiles = Ui.T("", size: 12.5, brush: "Ink2"), _cntBytes = Ui.T("", size: 12.5, brush: "Ink2");
    readonly TextBlock _toDir = Ui.T("", size: 13, brush: "Ink2");
    readonly StackPanel _tasks = new() { Margin = new Thickness(0, 14, 0, 0) };
    readonly DispatcherTimer _poll = new() { Interval = TimeSpan.FromMilliseconds(120) };
    // finish and error
    readonly TextBlock _hFinish = H1("Ellis is installed"), _finDir = Ui.T("", size: 13.5, brush: "Ink2");
    readonly TextBlock _errText = Ui.T("", size: 13.5), _errLog = Ui.T("", size: 12.5, brush: "Ink3");
    readonly TextBlock _errState = Ui.T("", size: 12.5, brush: "Ink2");
    readonly StackPanel _finNotes = new();
    string _installedTo = "";
    bool _again, _starting;
    string? _closedIn, _olderOk;             // the folder of an Ellis this window closed; the folder where an older version is wanted
    Func<string, bool> _launch = LaunchInstalled;
    readonly SetupInfo _info;

    public SetupWindow(Installer inst) : base("Ellis Setup", "Ellis Setup", 800, 580, "Installs for this Windows account only. No administrator permission needed.")
    {
        _inst = inst;
        _info = SetupInfo.Read(inst);
        _vTimer.Tick += async (_, _) => { _vTimer.Stop(); await Validate(); };
        _poll.Tick += (_, _) => Poll();
        BuildPages();
        _dir.Text = _info.Dir;
        // also when the last page is closed without Finish: the box there still says that Ellis opens
        Closed += (_, _) => { if (_inst.Snapshot().State != "done" || (!_finished && _oLaunch.IsChecked == true)) StartAgain(); };
        Loaded += async (_, _) =>
        {
            if (_info.Existing != null) await Validate();
            Show("welcome");
#if DEBUG
            _accept.IsChecked = Rules.Loaded;
            await SnapPages(new (string, Action)[]
            {
                ("setup-1-welcome", () => Show("welcome")), ("setup-2-about", () => Show("about")), ("setup-3-terms", () => Show("terms")),
                ("setup-4-location", () => Show("location")), ("setup-4b-badfolder", () => { _dir.Text = @"C:\Windows\Ellis"; _ = Validate(); }),
                ("setup-5-options", () => Show("options")),
                ("setup-6-install", () => { Show("install"); _toDir.Text = _dir.Text; RenderTasks(_tasks, new[] { new TaskItem { Label = "Copy program files", State = "ok" }, new TaskItem { Label = "Add to Apps in Settings", State = "run" }, new TaskItem { Label = "Create shortcuts" }, new TaskItem { Label = "Start with Windows" } }); _meter.Value = 64; }),
                ("setup-7-finish", () => { _finDir.Text = "It's in " + _info.Dir + "."; Show("finish"); }),
                ("setup-8-ask", () => { Show("terms"); Ask("Cancel setup? Nothing has been installed yet.", "Cancel setup", () => { }); }),
                ("setup-9-error", () => { CloseAsk(); Fail("Setup cannot write to that folder. Choose a folder in your own user profile."); }),
            });
#endif
        };
    }

    void BuildPages()
    {
        // welcome
        var w = new StackPanel();
        w.Children.Add(H1("Ellis Setup " + Inst.Version));
        w.Children.Add(Lede("Ellis checks files for signs of risk, looks over Windows for weak settings and suspicious start-up entries, and can keep watch on your Downloads and start-up folders while you work."));
        w.Children.Add(Msg("note", Ui.T("It is a second opinion. Keep Microsoft Defender, or the antivirus you already use, switched on.", size: 13)));
        var wf = Facts(("Installs to", _info.Dir), ("Space needed", "about " + Inst.FmtSize(_inst.Total + Installer.EngineSize())),
            ("Who it's for", "Only this Windows account. Other people on this PC won't see it."),
            ("Takes", "Under a minute. You can remove it any time from Settings, Apps."));
        wf.Margin = new Thickness(0, 16, 0, 0);
        w.Children.Add(wf);
        _views["welcome"] = w;

        // what it does
        var a = new StackPanel();
        a.Children.Add(H1("What Ellis touches"));
        a.Children.Add(Lede("In plain terms, before anything is copied."));
        a.Children.Add(Facts(
            ("Reads", "Files you ask it to scan, plus Windows settings, start-up entries, services, drivers and browser extensions it checks for weak spots."),
            ("Never", "Uploads your files. Ellis scans on this PC. If it asks Microsoft Defender for a second look, Defender works under your own Windows settings."),
            ("Online lookups", "Off by default. If you turn them on, a file's fingerprint is sent (to CIRCL, Team Cymru and, with your keys, VirusTotal and MalwareBazaar), never the file or its name."),
            ("Changes", "Only what you ask for, with two exceptions you can switch off. A file rated critical that a threat list, Microsoft Defender, an online look-up or a documented malware family identifies as malware is moved into quarantine, where you can restore it. And Gatekeeper pauses each new program that starts from outside Windows and Program Files for up to 3 seconds while it is checked; one rated high or critical, or that could not be checked, stays paused until you choose Allow or Block. Ellis also adds Scan with Ellis to the right-click menu, which you can switch off. Hardening Windows settings happens only when you ask. Windows asks for your permission first. Most changes can be undone. Emptying the quarantine, and some clean-up actions, can't."),
            ("Keeps", $"Settings, logs and quarantined files in {_info.DataDir}. Quarantined files are scrambled so they can't run.")));
        _views["about"] = a;

        // terms
        var t = new StackPanel();
        t.Children.Add(H1(Rules.Title));
        t.Children.Add(Lede("What Ellis does to your computer, what can go wrong, and what its makers do not take responsibility for. The full terms follow below the list."));
        int n = 1;
        foreach (var r in Rules.List)
        {
            var row = new DockPanel { Margin = new Thickness(0, 0, 0, 7) };
            var num = Ui.T(n++ + ".", size: 13, weight: FontWeights.Bold, wrap: false);
            num.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
            num.Width = 22;
            row.Children.Add(num);
            row.Children.Add(Ui.T(r, size: 13));
            t.Children.Add(row);
        }
        var termsBox = new TextBox
        {
            Text = Rules.Loaded ? Rules.TermsText : "The terms of use could not be loaded, so Ellis can't be installed from this copy of Setup. Download Setup again from the Releases page of Ellis on GitHub.",
            IsReadOnly = true, TextWrapping = TextWrapping.Wrap, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Height = 150, FontFamily = Ui.Mono, FontSize = 11.5, Margin = new Thickness(0, 8, 0, 12), AcceptsReturn = true,
        };
        AutomationName(termsBox, "Terms of use");
        t.Children.Add(termsBox);
        _accept = new CheckBox
        {
            Content = Ui.T(Rules.Confirm, size: 13),
            IsEnabled = Rules.Loaded,
        };
        _accept.Checked += (_, _) => Nav();
        _accept.Unchecked += (_, _) => Nav();
        t.Children.Add(_accept);
        _views["terms"] = t;

        // location
        var l = new StackPanel();
        l.Children.Add(H1("Where to install"));
        l.Children.Add(Lede("The default folder is yours alone and needs no administrator permission. Most people keep it."));
        l.Children.Add(Ui.T("Folder", size: 12.5, brush: "Ink2"));
        var row2 = new DockPanel { Margin = new Thickness(0, 4, 0, 6) };
        var browse = Ui.Btn("Browse…", Browse);
        browse.Margin = new Thickness(8, 0, 0, 0);
        DockPanel.SetDock(browse, Dock.Right);
        row2.Children.Add(browse);
        row2.Children.Add(_dir);
        AutomationName(_dir, "Install folder");
        _dir.TextChanged += (_, _) => { _vTimer.Stop(); _vTimer.Start(); };
        l.Children.Add(row2);
        l.Children.Add(_dirFacts);
        l.Children.Add(_dirMsg);
        _views["location"] = l;

        // options
        var o = new StackPanel();
        o.Children.Add(H1("Shortcuts and start-up"));
        o.Children.Add(Lede("You can change start-up later in Ellis, under Settings."));
        _oStart = Option("Start menu shortcut", "Press Start and type Ellis to find it.", _info.StartMenu);
        _oDesktop = Option("Desktop shortcut", "An icon on your desktop.", _info.Desktop);
        _oAuto = Option("Start with Windows", "Starts quietly in the notification area when you sign in, with real-time watch on.", _info.Autostart);
        o.Children.Add(_oStart); o.Children.Add(_oDesktop); o.Children.Add(_oAuto);
        _views["options"] = o;

        // install
        var i = new StackPanel();
        i.Children.Add(_hInstall);
        var to = new TextBlock { Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap, FontSize = 13 };
        to.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        to.Inlines.Add("Copying program files to ");
        _toDir.Margin = new Thickness(0);
        i.Children.Add(to);
        i.Children.Add(_toDir);
        i.Children.Add(_meter);
        var cnt = new DockPanel();
        DockPanel.SetDock(_cntBytes, Dock.Right);
        cnt.Children.Add(_cntBytes); cnt.Children.Add(_cntFiles);
        i.Children.Add(cnt);
        i.Children.Add(_tasks);
        _views["install"] = i;

        // finish
        var f = new StackPanel();
        f.Children.Add(_hFinish);
        _finDir.Margin = new Thickness(0, 6, 0, 16);
        f.Children.Add(_finDir);
        f.Children.Add(_finNotes);
        _oLaunch = Option("Open Ellis now", "It opens with a short welcome sheet where you pick real-time watch, start-up and the tripwire.", true);
        f.Children.Add(_oLaunch);
        f.Children.Add(Ui.T("To remove it later: Settings, Apps, Installed apps, Ellis, Uninstall.", size: 12.5, brush: "Ink2"));
        var gpl = Ui.T("Ellis is free software (GNU GPL v3 or later) and comes with no warranty. It is a second opinion: keep Microsoft Defender on.", size: 12.5, brush: "Ink3");
        gpl.Margin = new Thickness(0, 10, 0, 0);
        f.Children.Add(gpl);
        _views["finish"] = f;

        // error
        var e = new StackPanel();
        e.Children.Add(H1("Setup couldn't finish"));
        _errText.Margin = new Thickness(0, 8, 0, 10);
        e.Children.Add(_errText);
        e.Children.Add(_errState);
        e.Children.Add(_errLog);
        _views["error"] = e;
    }

    static void AutomationName(UIElement e, string name) => System.Windows.Automation.AutomationProperties.SetName(e, name);

    string Mode => _check?.Mode ?? "install";
    static readonly Dictionary<string, string> Verb = new() { ["install"] = "Install", ["upgrade"] = "Upgrade", ["repair"] = "Repair", ["downgrade"] = "Replace" };

    void Show(string name)
    {
        _page = name;
        CloseAsk();                                        // a question belongs to the page it was asked on
        Page.Content = _views[name];
        int idx = Array.IndexOf(Pages, name);
        SetSteps(Labels, name == "error" ? Array.IndexOf(Pages, "install") : idx, idx >= 0 ? idx : Array.IndexOf(Pages, "install"));
        Nav();
        Status.Text = "";
        Buddy.Clip = name is "welcome" or "finish" ? "focus" : name == "install" ? "scan" : "still";
        if (name == "location") { _ = Validate(); _dir.Focus(); _dir.CaretIndex = _dir.Text.Length; }
        else NextBtn.Focus();
    }

    void Nav()
    {
        BackBtn.IsEnabled = _page is not ("welcome" or "install");
        BackBtn.Visibility = _page is "finish" or "error" ? Visibility.Collapsed : Visibility.Visible;
        NextBtn.Visibility = _page == "error" ? Visibility.Collapsed : Visibility.Visible;
        NextBtn.IsEnabled = _page != "install" && !(_page == "terms" && !Accepted()) && !(_page == "location" && _check is { Ok: false });
        CancelBtn.IsEnabled = _page != "install";
        CancelBtn.Visibility = _page == "finish" ? Visibility.Collapsed : Visibility.Visible;
        CancelBtn.Content = _page == "error" ? "Close" : "Cancel";
        NextBtn.Content = _page switch { "options" => Verb[Mode], "finish" => "Finish", _ => "Next" };
    }

    bool Accepted() => Rules.Loaded && _accept.IsChecked == true;

    // ---- location
    async Task<CheckResult> Validate()
    {
        _vTimer.Stop();
        int seq = ++_checkSeq;
        var path = _dir.Text;
        var r = await Task.Run(() => CheckResult.For(path, _inst.Total));
        if (seq != _checkSeq) return r;
        _check = r;
        RenderCheck();
        return r;
    }

    void RenderCheck()
    {
        var r = _check!;
        _dirFacts.Inlines.Clear();
        _dirMsg.Children.Clear();
        if (r.Ok)
        {
            _dirFacts.Inlines.Add("Needs ");
            _dirFacts.Inlines.Add(new System.Windows.Documents.Bold(new System.Windows.Documents.Run(r.Need)));
            _dirFacts.Inlines.Add(". ");
            _dirFacts.Inlines.Add(new System.Windows.Documents.Bold(new System.Windows.Documents.Run(r.Free)));
            _dirFacts.Inlines.Add(" free on drive " + r.Drive.Replace(":", "") + ".");
        }
        if (!r.Ok) _dirMsg.Children.Add(Msg("err", Ui.T(r.Error, size: 13, weight: FontWeights.SemiBold)));
        else if (r.Mode != "install" || r.Other != null)
        {
            var here = r.Newer ?? r.ExistingVersion ?? r.OtherVersion;
            var ver = here is null or "?" ? "" : here + " ";
            var kids = new List<UIElement>
            {
                Ui.T(r.Mode == "repair"
                    ? $"Ellis {r.ExistingVersion} is already here. Setup will repair it: the program files are replaced, your settings and quarantine are kept."
                    : r.Mode == "downgrade" ? $"A newer Ellis is installed: {ver.Trim()}. This Setup would replace it with the older {Inst.Version}, without the detections and fixes added since. Your settings and quarantine are kept."
                    : r.ExistingVersion == null ? $"Ellis {ver}is installed in another folder. Setup will move it here. Your settings and quarantine are kept."
                    : $"Ellis {ver}is already here. Setup will upgrade it to {Inst.Version}. Your settings and quarantine are kept.", size: 13),
            };
            if (r.Other != null) kids.Add(Ui.T($"The program files in {r.Other} will be removed.", size: 13));
            if (r.Running > 0)
            {
                var act = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
                act.Children.Add(Ui.T("Ellis is running and has to close first. ", size: 13, wrap: false));
                act.Children.Add(Ui.Link("Close Ellis", () => _ = CloseRunning()));
                kids.Add(act);
            }
            _dirMsg.Children.Add(Msg(r.Running > 0 || r.Mode == "downgrade" ? "warn" : "note", kids.ToArray()));
        }
        if (_page == "location") Nav();
    }

    async Task<bool> CloseRunning()
    {
        Status.Text = "Closing Ellis…";
        var folders = new[] { _check?.Path ?? _dir.Text, _check?.Other }.OfType<string>().ToList();
        var (ok, was) = await Task.Run(() =>
        {
            var on = folders.FirstOrDefault(p => Inst.FindRunning(p).Count > 0);
            return (folders.All(p => Inst.TerminateRunning(p)), on);
        });
        _closedIn ??= was;
        Status.Text = ok ? "" : "Ellis could not be closed. Quit it from its tray icon, then try again.";
        await Validate();
        return ok;
    }

    void Browse()
    {
        var d = new Microsoft.Win32.OpenFolderDialog { Title = "Choose where to install Ellis" };
        var start = Inst.NearestExisting(string.IsNullOrWhiteSpace(_dir.Text) ? Inst.DefaultInstallDir() : _dir.Text);
        if (start != null) d.InitialDirectory = start;
        if (d.ShowDialog() != true || string.IsNullOrEmpty(d.FolderName)) return;
        var p = System.IO.Path.GetFullPath(d.FolderName);
        // a chosen parent folder gets its own Ellis subfolder, like most installers do
        if (!System.IO.Path.GetFileName(p).Equals("ellis", StringComparison.OrdinalIgnoreCase) && !File.Exists(System.IO.Path.Combine(p, Inst.ExeName)))
            p = System.IO.Path.Combine(p, "Ellis");
        _dir.Text = p;
        _ = Validate();
    }

    // ---- install
    async void StartInstall()
    {
        if (_starting || _page == "install") return;       // the second click of a double click
        if (!Accepted()) { Show("terms"); return; }        // never install without the user's acceptance
        CheckResult r0;
        _starting = true;
        try { r0 = await Validate(); } finally { _starting = false; }
        if (!r0.Ok) { Show("location"); return; }
        if (Mode == "downgrade" && _olderOk != r0.Path)
        {
            Ask($"Replace Ellis {r0.Newer} with the older {Inst.Version}?", "Use the older one",
                () => { _olderOk = r0.Path; StartInstall(); }, "Go back");
            return;
        }
        if (r0.Running > 0)
        {
            Ask("Ellis is running. Close it and continue?", "Close and " + Verb[Mode].ToLowerInvariant(), async () =>
            {
                if (await CloseRunning()) StartInstall();
            });
            return;
        }
        Show("install");
        _hInstall.Text = Mode switch { "upgrade" => "Upgrading", "repair" => "Repairing", "downgrade" => "Replacing", _ => "Installing" };
        _toDir.Text = r0.Path;
        _installedTo = r0.Path;
        Inst.Log("terms of use accepted in the wizard:", Rules.TermsStamp());
        RecordRules("Setup wizard");
        bool start = _oStart.IsChecked == true, desk = _oDesktop.IsChecked == true, auto = _oAuto.IsChecked == true;
        Busy = true;
        _ = Task.Run(() => _inst.Run(r0.Path, start, desk, auto, register: true, startOff: _info.Autostart && !auto));
        _poll.Start();
    }

    void Poll()
    {
        var p = _inst.Snapshot();
        double pct = p.Total > 0 ? p.Done * 100.0 / p.Total : 0;
        _meter.Value = pct;
        _cntFiles.Text = $"{p.Files} of {p.FilesTotal} files";
        _cntBytes.Text = p.Total > 0 ? $"{Mb(p.Done)} of {Mb(p.Total)}" : "";
        RenderTasks(_tasks, p.Tasks);
        if (p.State == "done")
        {
            _poll.Stop();
            Busy = false;
            _hFinish.Text = Mode switch { "upgrade" => "Ellis is upgraded", "repair" => "Ellis is repaired", "downgrade" => $"Ellis {Inst.Version} is installed", _ => "Ellis is installed" };
            _finDir.Text = "It's in " + _installedTo + ".";
            _finNotes.Children.Clear();
            foreach (var n in p.Notes) { var m = Msg("warn", Ui.T(n, size: 13)); m.Margin = new Thickness(0, 0, 0, 14); _finNotes.Children.Add(m); }
            var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
            t.Tick += (_, _) => { t.Stop(); Show("finish"); };
            t.Start();
        }
        else if (p.State == "error")
        {
            _poll.Stop();
            Busy = false;
            Fail(p.Error);
        }
    }

    static string Mb(long n) => (n / 1048576.0).ToString("0", CultureInfo.InvariantCulture) + " MB";

    /// <summary>Starts the Ellis that was closed for this install, when the install came to nothing or the last page was
    /// closed without Finish: until it runs again nothing is watched. True when it runs.</summary>
    bool StartAgain()
    {
        var was = _closedIn ?? _inst.ClosedIn;
        if (was == null || _again) return _again;
        var folder = _inst.Placed ? _installedTo : was;
        _again = Inst.FindRunning(folder).Count > 0 || (SetupMain.ShouldLaunch(false, folder) && _launch(folder));
        Inst.Log("Ellis was closed for this install; started again:", _again);
        return _again;
    }

    /// <summary>What is true after a failed install, in words.</summary>
    string AfterFailure()
    {
        var was = _closedIn ?? _inst.ClosedIn;
        var folder = _inst.Placed ? _installedTo : was ?? (_installedTo != "" ? _installedTo : _dir.Text);
        bool there = false;
        try { there = File.Exists(System.IO.Path.Combine(folder, Inst.ExeName)); } catch { }
        if (!there)
            return (was != null ? "Ellis was closed, and its program file is gone: nothing is being watched now. Open Setup again to install it."
                                : "Ellis was not installed.") + " Setup kept only the note that you agreed, if you did, and a log of what happened in";
        var s = _inst.Placed ? "The new program files are in place, but Setup could not do the rest. Open Setup again to repair it."
                             : "Nothing was changed: the Ellis you had is still there.";
        if (Inst.FindRunning(folder).Count > 0) s += " It is running.";          // it could not be closed, or was started again
        else if (was != null) s += StartAgain() ? " Setup had closed it, and started it again."
                                                : " Setup had closed it and could not start it again, so nothing is being watched now: start it from the Start menu.";
        return s + " A log of what happened is in";
    }

    void Fail(string text)
    {
        _errState.Text = AfterFailure();
        _errText.Text = string.IsNullOrEmpty(text) ? "Something went wrong." : text;
        _errLog.Text = Inst.LogPath;
        Show("error");
    }

    // ---- navigation
    protected override async void OnNext()
    {
        if (!NextBtn.IsEnabled || NextBtn.Visibility != Visibility.Visible) return;
        int i = Array.IndexOf(Pages, _page);
        if (_page == "location")
        {
            var r = await Validate();
            if (!r.Ok) { _dir.Focus(); return; }
            _dir.Text = r.Path;
        }
        if (_page == "terms" && !Accepted()) { _accept.Focus(); return; }
        if (_page == "options") { StartInstall(); return; }
        if (_page == "finish")
        {
            _finished = true;
            if (_oLaunch.IsChecked == true && !LaunchInstalled(_installedTo))
                MessageBox.Show("Ellis is installed, but Setup could not start it. Start it from the Start menu.", "Ellis Setup", MessageBoxButton.OK, MessageBoxImage.Information);
            Close();
            return;
        }
        Show(Pages[i + 1]);
    }

    protected override void OnBack()
    {
        if (!BackBtn.IsEnabled || BackBtn.Visibility != Visibility.Visible) return;
        int i = Array.IndexOf(Pages, _page);
        if (i > 0) Show(Pages[i - 1]);
    }

    protected override void OnCancel()
    {
        if (_page == "install" || _finished) return;
        if (_page is "error" or "finish") { Close(); return; }
        Ask("Cancel setup? Nothing has been installed yet.", "Cancel setup", Close);
    }

    public bool Succeeded => _inst.Snapshot().State is "done" or "idle";

    /// <summary>Starts Ellis with the user's ordinary rights. From a Setup that runs as administrator the desktop starts
    /// it: as administrator Ellis would run code from a folder every program of this user can write to.</summary>
    public static bool LaunchInstalled(string folder)
    {
        try
        {
            var exe = System.IO.Path.Combine(folder, Inst.ExeName);
            bool ok = true;
            if (Inst.RunAsAdmin()) ok = Inst.LaunchFromDesktop(exe, folder);
            else Inst.LaunchDetached(exe, folder);
            Inst.Log(ok ? "launched" : "not launched: Setup runs as administrator and the desktop did not start it", exe);
            return ok;
        }
        catch (Exception e) { Inst.Log("launch failed", e.Message); return false; }
    }

    /// <summary>Setup showed the numbered rules, so the app doesn't ask the same question again straight after
    /// installing. Same record as the app's (agreement.txt in the data folder). Never stops the install.</summary>
    public static void RecordRules(string how)
    {
        try { Inst.Log("rules agreed:", Rules.Record(Inst.DataDirPath, $"Ellis Setup {Inst.Version} ({how})")); }
        catch (Exception e) { Inst.Log("could not record the agreement (the app will ask):", e.Message); }
    }
}

/// <summary>What setup.py's Api.info() worked out: where Ellis is (or will go) and the options to start with.</summary>
public sealed class SetupInfo
{
    public string Dir = "", DataDir = "";
    public (string dir, string version)? Existing;
    public bool StartMenu = true, Desktop, Autostart;

    public static SetupInfo Read(Installer inst)
    {
        var i = new SetupInfo { DataDir = Inst.DataDirPath };
        var d = Inst.DefaultInstallDir();
        var e = Inst.ReadUninstallEntry();
        if (e != null && e.TryGetValue("InstallLocation", out var loc) && loc is string l && l != "" && File.Exists(System.IO.Path.Combine(l, Inst.ExeName))) d = l;
        i.Dir = d;
        var ver = Inst.InstalledVersion(d);
        if (ver != null) i.Existing = (d, ver);
        i.StartMenu = ver == null || File.Exists(Inst.StartMenuLnk());
        i.Desktop = ver != null && File.Exists(Inst.DesktopLnk());
        // Ellis goes by its own setting at the next start, so the box shows that one too (also when the data was kept)
        i.Autostart = (ver != null && Inst.RunIsOurs(d)) || Inst.SavedStart();
        return i;
    }
}

/// <summary>setup.py's Api.check(): is this folder usable, and is it a fresh install, an upgrade or a repair?</summary>
public sealed class CheckResult
{
    public bool Ok;
    public string Path = "", Error = "", Mode = "install", Need = "", Free = "", Drive = "";
    public string? ExistingVersion;
    public string? Other, OtherVersion;             // Ellis in another folder, which this install replaces
    public string? Newer;                           // the version that is there, when it is newer than this Setup's
    public int Running;

    public static CheckResult For(string raw, long total)
    {
        var r = new CheckResult();
        try
        {
            var path = (raw ?? "").Trim().Trim('"');
            if (path != "") { path = Environment.ExpandEnvironmentVariables(path); try { path = System.IO.Path.GetFullPath(path); } catch { } }
            r.Path = path;
            if (Inst.InstallDirProblem(path) is { } problem) { r.Error = problem; return r; }
            if (!Inst.CanWrite(path)) { r.Error = "Setup cannot write there. Choose a folder in your own user profile."; return r; }
            long free = Inst.FreeBytes(path);
            var ver = Inst.InstalledVersion(path);
            r.ExistingVersion = ver;
            r.Other = Inst.OtherInstall(path);
            r.OtherVersion = r.Other == null ? null : Inst.InstalledVersion(r.Other);
            r.Newer = Inst.IsNewer(ver) ? ver : Inst.IsNewer(r.OtherVersion) ? r.OtherVersion : null;
            r.Mode = r.Newer != null ? "downgrade" : ver == null ? "install" : ver == Inst.Version ? "repair" : "upgrade";
            r.Running = (ver != null ? Inst.FindRunning(path).Count : 0) + (r.Other != null ? Inst.FindRunning(r.Other).Count : 0);
            r.Need = Inst.FmtSize(total);
            r.Free = Inst.FmtSize(free);
            r.Drive = path[..2].ToUpperInvariant();
            r.Ok = true;
            if (free < total + 16L * 1024 * 1024) { r.Ok = false; r.Error = $"Not enough free space on {r.Drive}: Ellis needs {r.Need}, {r.Free} is free."; }
        }
        catch (Exception e) { Inst.Log("check failed", e.Message); r.Ok = false; r.Error = e.Message; }
        return r;
    }
}
