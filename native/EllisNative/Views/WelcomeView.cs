// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>The eight-step first-run guide (index.html #welcome; app.js W, showWelcome … setupWelcome).
/// Nothing is saved until Finish setup, or a double-click on Skip setup (which saves the three basics of step 1).</summary>
public sealed class WelcomeView : UserControl
{
    readonly Action _done;
    static Store S => Store.I;

    const int N = 8;
    /// <summary>The pages in use: the short set-up, or all of them for who asks for more on its last page.</summary>
    static readonly int[] Short = { 1, 2, N }, Whole = { 1, 2, 3, 4, 5, 6, 7, N };
    int[] _flow = Short;
    int _step = 1;
    bool _hdLoaded, _busy, _tzPicked;
    DateTime _skipAt = DateTime.MinValue;
    readonly DispatcherTimer _skipTimer = new() { Interval = TimeSpan.FromMilliseconds(2500) };

    readonly List<FrameworkElement> _pages = new();
    readonly List<TextBlock> _heads = new();
    readonly TextBlock _stepText, _skipHint;
    readonly Button _back, _next, _skip;
    readonly StackPanel _dots;
    readonly ScrollViewer _scroll;

    // step 1
    readonly CheckBox _rt, _sww, _trip, _full;
    // step 2
    readonly List<(string value, CheckBox cb)> _folders = new();
    // step 3
    readonly KeyField _mb, _vt;
    readonly CheckBox _online;
    // step 4
    readonly List<(string value, CheckBox cb)> _daily = new();
    readonly TextBlock _dailyMsg, _tzAutoSub;
    readonly RadioButton _tzAuto, _tzPick;
    readonly ComboBox _tzSel;
    // step 5
    readonly CheckBox _hdOn;
    readonly StackPanel _hdList;
    readonly List<(string key, bool rec, CheckBox cb)> _hdItems = new();
    readonly Button _hdAll, _hdRec;
    // step 8
    readonly StackPanel _summary, _moreBox;
    readonly Button _more;

    public WelcomeView(Action done)
    {
        _done = done;
        SetResourceReference(BackgroundProperty, "Ground");
        var st = S.State ?? new JsonObject();
        var s = J.Obj(st, "settings");

        // ---- top: mark, step, skip
        var top = new DockPanel { Margin = new Thickness(0, 0, 0, 20), LastChildFill = false };
        var mark = new Mark { Width = 52, Height = 52, Margin = new Thickness(0, 0, 16, 0) };
        DockPanel.SetDock(mark, Dock.Left); top.Children.Add(mark);
        _stepText = StepText("");
        DockPanel.SetDock(_stepText, Dock.Left); top.Children.Add(_stepText);
        var skipBox = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _skipHint = new TextBlock { Text = "Double-click to skip", FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0), Visibility = Visibility.Hidden };
        _skipHint.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        _skip = Ui.Btn("Skip setup", SkipClick, "BtnSmall");
        _skip.ToolTip = "Double-click to skip";
        skipBox.Children.Add(_skipHint); skipBox.Children.Add(_skip);
        DockPanel.SetDock(skipBox, Dock.Right); top.Children.Add(skipBox);
        _skipTimer.Tick += (_, _) => { _skipTimer.Stop(); Arm(false); };

        // ---- 1: welcome and the three basics
        _rt = Choice("Turn on real-time protection", "Recommended. You can switch it off any time.", true);
        _sww = Choice("Start with Windows", "Keeps the watch running after a restart. Starts in the notification area.", true);
        _full = Choice("Show everything", "For people who know computers well: points, fingerprints, more settings and two more pages. You can change it at any time under Settings, Appearance.", false);
        _trip = Choice("Ransomware tripwire", "Places hidden bait files in Documents, Desktop and Pictures, and alerts you if anything changes them.", false);
        AddPage("Welcome to Ellis",
            "A file scanner, system check and real-time protection for this PC. This short setup picks the recommended settings with you. Nothing is saved until you press Finish on the last page, or Skip setup, which saves only what is ticked under The basics on this page.",
            Cols(Points(false,
                    ("It looks where trouble lands", "Quick scan checks Downloads, Desktop and start-up folders. Every result comes with its reasons, so you can judge for yourself."),
                    ("It watches quietly", "Real-time protection checks new downloads, programs and scripts as they start, new start-up entries and commands pasted into Win+R. It runs at low priority. Each new program that starts from outside Windows and Program Files is paused for up to 3 seconds while Ellis checks it, and a risky one stays paused until you decide."),
                    ("Your files stay on this PC", "Files a threat list, Microsoft Defender, an online look-up or a documented malware family identifies as malware go to quarantine, where you can restore them. Other files stay where they are until you decide. Online look-ups are off until you turn them on. They send file fingerprints, and your own key where a service needs one, never your files.")),
                Side(Fieldset("The basics", false, _rt, _sww, _trip, _full))));

        // ---- 2: folders
        var fdefs = new (string v, string t, string sub)[]
        {
            ("downloads", "Downloads", "Where most malware arrives: fake installers, cracked games, \"invoice\" files. Folders in it are watched one level deep."),
            ("desktop", "Desktop", "Files saved or dragged to the desktop itself, including the OneDrive desktop. Folders on it are not watched."),
            ("documents", "Documents", "The top of Documents (and OneDrive Documents), where fake documents and scripts often get saved."),
            ("onedrive", "OneDrive", "The top of your OneDrive folder. Quick scan also checks risky file types inside it. Files that live only in the cloud are skipped, never downloaded."),
        };
        foreach (var (v, t, sub) in fdefs)
        {
            var cb = Choice(t, sub, true);
            if (v == "onedrive" && !J.Bool(st, "has_onedrive"))
            {
                cb.IsChecked = false;
                cb.IsEnabled = false;
                SetSub(cb, "No OneDrive folder was found on this PC, so there is nothing to watch.");
            }
            _folders.Add((v, cb));
        }
        AddPage("Which folders should Ellis watch?",
            "Real-time protection watches these folders for new and changed files and warns you about anything risky. Ellis reads files to check them and never uploads them. Only files it rates critical and that a threat list, Microsoft Defender, an online look-up or a documented malware family identifies as malware are moved to quarantine on their own, and you can restore them.",
            Fieldset("Recommended: all four", true, _folders.Select(f => (UIElement)f.cb).ToArray()),
            Note("Start-up folders are always watched. Change this later in Settings › Checks."));

        // ---- 3: keys
        _mb = new KeyField("abuse.ch Auth-Key", J.Bool(s, "has_mb_key") ? "Already added. Type a new key to replace it." : "");
        _vt = new KeyField("VirusTotal API key", J.Bool(s, "has_vt_key") ? "Already added. Type a new key to replace it." : "");
        _online = Choice("Turn on online look-ups", "Sends the fingerprint of each program, script, document, shortcut or archive Ellis scans to CIRCL and Team Cymru (no key needed) and, with your keys, VirusTotal and MalwareBazaar. Off unless you tick it.", J.Bool(s, "online"));
        var keys = new StackPanel { MaxWidth = 680, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 20) };
        keys.Children.Add(KeyBlock("abuse.ch Auth-Key",
            "Downloads the newest malware fingerprints (MalwareBazaar), malware links (URLhaus) and malware sites and control servers (ThreatFox), and checks against them on this PC. For not-for-profit use, says abuse.ch: check its terms before you use it at work. Ellis keeps the lists up to date every 6 hours. Only the lists are downloaded. abuse.ch sees your key and internet address; nothing about your files is sent.",
            _mb, "abusech"));
        keys.Children.Add(KeyBlock("VirusTotal API key",
            "Asks VirusTotal how many antivirus engines flag each program, script, document, shortcut or archive Ellis scans. The file's fingerprint (its SHA-256) and your key are sent, never the file or its name. Used only when online look-ups are on. VirusTotal's free keys are for non-commercial use.",
            _vt, "virustotal"));
        keys.Children.Add(_online);
        AddPage("Add your free keys (optional)",
            "Two free services make Ellis better at spotting known malware. Each person needs their own key. Paste it here, or leave it empty and add it later in Settings › Updates.",
            keys, Note("Keys are kept only on this PC, encrypted by Windows for your user account."));
        _mb.Changed += DailyNote;

        // ---- 4: daily check
        var ddefs = new (string v, string t, string sub)[]
        {
            ("intel", "Update threat lists", "Needs the abuse.ch key. Skipped until you add one."),
            ("threat", "Threat scan", "Running programs and start-up items first, then your usual folders."),
            ("quick", "Quick scan", "Downloads, Desktop and start-up folders. Skipped when the threat scan is ticked, because it already covers them."),
            ("check", "System check", "Start-up entries, Windows protection settings, browser settings and connections."),
            ("updates", "Check for app updates", "Only checks, using winget, and accepts the terms of winget's sources for you. Installing updates stays your choice."),
        };
        foreach (var (v, t, sub) in ddefs)
        {
            var cb = Choice(t, sub, true);
            cb.Checked += (_, _) => DailyNote();
            cb.Unchecked += (_, _) => DailyNote();
            _daily.Add((v, cb));
        }
        _dailyMsg = Note("");
        _dailyMsg.Margin = new Thickness(0, 0, 0, 0);
        Ui.Live(_dailyMsg);
        _tzAuto = Radio("Automatic (recommended)", "Use the time zone Windows is set to.", true, out _tzAutoSub);
        _tzPick = Radio("Pick my time zone", "If Windows is set to a different time zone from the one you live in.", false, out _);
        _tzAuto.Checked += (_, _) => _ = Tz();
        _tzPick.Checked += (_, _) => _ = Tz();
        _tzSel = new ComboBox { IsEnabled = false, MaxWidth = 420, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(25, 4, 0, 0), MinWidth = 300 };
        System.Windows.Automation.AutomationProperties.SetName(_tzSel, "Time zone");
        _tzSel.Items.Add(new ComboBoxItem { Content = "Loading…", Tag = "" });
        _tzSel.SelectedIndex = 0;
        _tzSel.SelectionChanged += (_, _) => { if (_tzSel.IsKeyboardFocusWithin || _tzSel.IsDropDownOpen) _tzPicked = true; };
        var why = Note("The daily check and your streak go by your day: 12:00 am to 11:59 pm in this time zone, with one daily check a day. You can change it later in Settings.");
        why.Margin = new Thickness(0, 0, 0, 6);
        var tzSet = Fieldset("Your time zone", true, why, _tzAuto, _tzPick, _tzSel);
        tzSet.Margin = new Thickness(0, 22, 0, 24);
        AddPage("The daily check",
            "Threat, quick and full scans never start by themselves. When you press Run daily check (on Home or in Settings), the ticked checks run one after the other and each run is recorded.",
            Fieldset("Recommended: all of them", true, _daily.Select(f => (UIElement)f.cb).ToArray()),
            _dailyMsg, tzSet);

        // ---- 5: harden windows
        _hdOn = Choice("Harden Windows when I finish setup", "Off unless you tick it.", false);
        _hdOn.Margin = new Thickness(0, 0, 0, 12);
        _hdList = new StackPanel { IsEnabled = false, Opacity = 0.55, Margin = new Thickness(0, 0, 0, 12) };
        _hdAll = Ui.Btn("Tick all, including optional", () => { foreach (var x in _hdItems) x.cb.IsChecked = true; }, "BtnSmall");
        _hdRec = Ui.Btn("Recommended only", () => { foreach (var x in _hdItems) x.cb.IsChecked = x.rec; }, "BtnSmall");
        _hdAll.IsEnabled = _hdRec.IsEnabled = false;
        _hdOn.Checked += (_, _) => HdEnable(true);
        _hdOn.Unchecked += (_, _) => HdEnable(false);
        var hdLeft = new StackPanel();
        hdLeft.Children.Add(_hdOn);
        hdLeft.Children.Add(_hdList);
        hdLeft.Children.Add(Ui.Row(_hdAll, _hdRec));
        var facts = new StackPanel();
        facts.Children.Add(SideH("Before you tick it"));
        foreach (var (b, rest) in new[]
        {
            ("Windows will ask for administrator permission.", " Changing these settings needs it: Ellis can't do it otherwise."),
            ("It can be undone.", " Ellis saves your current settings first, somewhere only administrators can change, so the Harden Windows page can put them back."),
            ("Some need a restart", " to take effect."),
            ("Optional ones have trade-offs.", " Memory integrity can refuse some RGB and anti-cheat drivers, ransomware protection may need games allowed, and turning off Windows Script Host can break old scripts and installers."),
        })
            facts.Children.Add(Fact(b, rest));
        AddPage("Harden Windows (optional)",
            "Windows has strong security settings that are switched off by default. Ellis can turn them on for you. You can skip this and do it later from the Harden Windows page.",
            Cols(hdLeft, Side(facts)));

        // ---- 6: tools tour
        AddPage("The Tools page", "Extra checks you run when you need them. Open Tools in the menu on the left.",
            Points(false,
                ("Check a link", "Paste a link from an email, text or pop-up before you click it. Ellis spots look-alike addresses, hidden real addresses and known malware links without opening it."),
                ("Recommended add-ons", "uBlock Origin Lite, Malwarebytes Browser Guard and Bitwarden for your browser, plus the Malwarebytes and Bitwarden apps for Windows. Shows which you already have and opens the official store page."),
                ("Software updates", "Lists apps with newer versions (using Windows' own winget) and installs the ones you pick. Out-of-date apps are a common way in."),
                ("Device security", "Secure Boot, TPM, firewall, memory integrity and more, each with a button to the right Windows page."),
                ("Wi-Fi check", "Tells you whether the network you're on is encrypted properly. Useful on café and hotel Wi-Fi."),
                ("Temporary files, restore point, offline scan", "Clears old temporary files (a common hiding place), makes a Windows restore point before big changes, and can restart the PC into Microsoft Defender's offline scan for hidden malware.")));

        // ---- 7: everything else
        AddPage("Everything else", "What each part of Ellis is for.",
            Points(true,
                ("Home", "Your security score, your daily-check streak (it glows orange at 10 days, red at 30, purple at 90 and ember after a year), anything that needs attention, and one-click scans, the daily check and the weekly check."),
                ("Scan", "Threat scan (recommended), Quick, Full, or pick files and folders. Every result says why it was flagged. Scans ask before they start."),
                ("System check", "Looks at start-up entries, services, drivers, browser extensions and settings, and Windows protection."),
                ("Real-time protection", "What Ellis watches in the background, and a history of what it reported over the last 30 days, which you can export. Changes need Apply changes."),
                ("Quarantine", "Risky files are scrambled here so they can't run. Restore anything that was a false alarm, or delete it for good."),
                ("Harden Windows", "Turns on Windows' stronger security settings, and can undo most of them."),
                ("Settings", "Daily and weekly checks, reminders, folders, keys, allowed files, appearance. Nothing changes until you press Apply changes."),
                ("Outside the window", "Right-click any file, folder or drive and choose Scan with Ellis. USB sticks are checked when plugged in. Ellis keeps running in the notification area.")));

        // ---- 8: summary
        _summary = new StackPanel { MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left };
        var sumWrap = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Child = _summary, MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left };
        sumWrap.SetResourceReference(Border.BorderBrushProperty, "Line");
        _more = Ui.Btn("Show 5 more steps", () => { _flow = Whole; Go(3); });
        var moreText = Note("Free keys for online look-ups, what the daily check does, stronger Windows settings and a short tour. You can also find all of it later in the menu.");
        moreText.Margin = new Thickness(0, 24, 0, 8);
        _moreBox = new StackPanel { MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left };
        _moreBox.Children.Add(moreText); _moreBox.Children.Add(_more);
        _more.HorizontalAlignment = HorizontalAlignment.Left;
        AddPage("Ready to finish", "Check that this is what you want. Press Finish setup to save it, or go back to change something.", sumWrap, _moreBox);

        // ---- nav
        _back = Ui.Btn("Back", () => { if (Place > 0) Go(_flow[Place - 1]); });
        _dots = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _next = Ui.Btn("Next", NextClick, "BtnBig");

        var pageHost = new Grid();
        foreach (var p in _pages) pageHost.Children.Add(p);
        Content = Frame(top, pageHost, Nav(_back, _dots, _next), out _scroll);
        Go(1);
    }

    // ================================================================ shared layout (also used by AgreeView)

    internal static TextBlock StepText(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 14, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        return t;
    }

    internal static TextBlock H1(string text)
    {
        var h = Ui.T(text, "H1");
        h.FontSize = 28;
        h.Focusable = true;
        h.FocusVisualStyle = null;
        return h;
    }

    internal static TextBlock Lede(string text)
    {
        var t = Ui.T(text, "Lede");
        t.Margin = new Thickness(0, 6, 0, 32);
        t.MaxWidth = 560;
        t.HorizontalAlignment = HorizontalAlignment.Left;
        return t;
    }

    /// <summary>The overlay frame: .w-inner (top, scrolling page) with the nav pinned to the bottom.</summary>
    internal static FrameworkElement Frame(UIElement top, UIElement page, UIElement nav, out ScrollViewer scroll)
    {
        var g = new Grid();
        g.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var inner = new StackPanel { MaxWidth = 1060, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(72, 56, 48, 0) };
        inner.Children.Add(top);
        inner.Children.Add(page);
        scroll = new ScrollViewer { Content = inner, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        g.Children.Add(scroll);
        var navWrap = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Margin = new Thickness(72, 0, 48, 0), MaxWidth = 1060, HorizontalAlignment = HorizontalAlignment.Stretch, Child = nav };
        navWrap.SetResourceReference(Border.BorderBrushProperty, "Line");
        navWrap.SetResourceReference(Border.BackgroundProperty, "Bare");
        Grid.SetRow(navWrap, 1);
        g.Children.Add(navWrap);
        // the nav lines up with the page column, which is at most 1060 wide
        g.SizeChanged += (_, _) => navWrap.Width = Math.Max(0, Math.Min(1060, g.ActualWidth - 120));
        navWrap.HorizontalAlignment = HorizontalAlignment.Left;
        return g;
    }

    internal static FrameworkElement Nav(Button left, UIElement? middle, Button right)
    {
        var dp = new DockPanel { Margin = new Thickness(0, 16, 0, 24), LastChildFill = false };
        DockPanel.SetDock(left, Dock.Left); dp.Children.Add(left);
        if (middle is FrameworkElement m) { m.Margin = new Thickness(16, 0, 0, 0); DockPanel.SetDock(m, Dock.Left); dp.Children.Add(m); }
        DockPanel.SetDock(right, Dock.Right); dp.Children.Add(right);
        return dp;
    }

    static TextBlock Note(string text)
    {
        var t = Ui.T(text, size: 14, brush: "Ink2");
        t.Margin = new Thickness(0, 0, 0, 0);
        return t;
    }

    static TextBlock SideH(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 14, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 10) };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return t;
    }

    static FrameworkElement Fact(string bold, string rest)
    {
        var g = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var dot = new TextBlock { Text = "•", FontSize = 14 };
        dot.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        g.Children.Add(dot);
        var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14 };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        var b = new Run(bold) { FontWeight = FontWeights.SemiBold };
        b.SetResourceReference(TextElement.ForegroundProperty, "Ink");
        t.Inlines.Add(b); t.Inlines.Add(new Run(rest));
        Grid.SetColumn(t, 1);
        g.Children.Add(t);
        return g;
    }

    static StackPanel ChoiceContent(string title, string sub)
    {
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        var sm = new TextBlock { Text = sub, FontSize = 14, TextWrapping = TextWrapping.Wrap, Tag = "sub" };
        sm.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        sp.Children.Add(sm);
        return sp;
    }

    /// <summary>.w-choice: a tick box with a bold title and a small explanation.</summary>
    static CheckBox Choice(string title, string sub, bool on) =>
        Named(new CheckBox { Content = ChoiceContent(title, sub), IsChecked = on, Margin = new Thickness(0, 6, 0, 6), HorizontalAlignment = HorizontalAlignment.Left }, title, sub);

    /// <summary>What screen readers say: WPF finds a name only in plain text, not in the two lines of a choice.</summary>
    static T Named<T>(T c, string title, string sub) where T : DependencyObject
    {
        System.Windows.Automation.AutomationProperties.SetName(c, title);
        System.Windows.Automation.AutomationProperties.SetHelpText(c, sub);
        return c;
    }

    static RadioButton Radio(string title, string sub, bool on, out TextBlock subBlock)
    {
        var c = ChoiceContent(title, sub);
        subBlock = (TextBlock)c.Children[1];
        return Named(new RadioButton { Content = c, IsChecked = on, GroupName = "w-tz", Margin = new Thickness(0, 6, 0, 6), HorizontalAlignment = HorizontalAlignment.Left }, title, sub);
    }

    static void SetSub(ContentControl c, string text)
    {
        if (c.Content is StackPanel sp && sp.Children.Count > 1 && sp.Children[1] is TextBlock t) t.Text = text;
        System.Windows.Automation.AutomationProperties.SetHelpText(c, text);
    }

    /// <summary>A fieldset with its legend (small capitals).</summary>
    static StackPanel Fieldset(string legend, bool wide, params UIElement[] kids)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, 24) };
        if (wide) { sp.MaxWidth = 640; sp.HorizontalAlignment = HorizontalAlignment.Left; }
        var l = SideH(legend);
        l.Margin = new Thickness(0, 0, 0, 8);
        sp.Children.Add(l);
        foreach (var k in kids) sp.Children.Add(k);
        return sp;
    }

    /// <summary>.w-cols: the main column and a 380 px side column with a rule on its left.</summary>
    static Grid Cols(UIElement main, UIElement side)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(40) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MaxWidth = 380 });
        g.Children.Add(main);
        Grid.SetColumn(side, 2);
        g.Children.Add(side);
        return g;
    }

    static Border Side(UIElement content)
    {
        var b = new Border { BorderThickness = new Thickness(1, 0, 0, 0), Padding = new Thickness(28, 0, 0, 0), Child = content };
        b.SetResourceReference(Border.BorderBrushProperty, "Line");
        return b;
    }

    /// <summary>.w-points: numbered rows, each a heading and a line of text; two columns for step 7.</summary>
    static FrameworkElement Points(bool two, params (string h, string p)[] items)
    {
        var g = new Grid { MaxWidth = two ? double.PositiveInfinity : 760, HorizontalAlignment = HorizontalAlignment.Stretch };
        int cols = two ? 2 : 1;
        for (int c = 0; c < cols; c++)
        {
            if (c > 0) g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(32) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        }
        int rows = (items.Length + cols - 1) / cols;
        for (int r = 0; r < rows; r++) g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (int i = 0; i < items.Length; i++)
        {
            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var n = new TextBlock { Text = (i + 1).ToString(), FontSize = 14, FontWeight = FontWeights.SemiBold };
            n.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
            row.Children.Add(n);
            var body = new StackPanel();
            body.Children.Add(new TextBlock { Text = items[i].h, FontSize = 14, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 2) });
            ((TextBlock)body.Children[0]).SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            body.Children.Add(Ui.T(items[i].p, size: 14, brush: "Ink2"));
            Grid.SetColumn(body, 1);
            row.Children.Add(body);
            var cell = new Border { BorderThickness = new Thickness(0, r0(i, cols) ? 1 : 0, 0, 1), Padding = new Thickness(0, 14, 0, 14), Child = row };
            cell.SetResourceReference(Border.BorderBrushProperty, "Line");
            Grid.SetRow(cell, i / cols);
            Grid.SetColumn(cell, (i % cols) * 2);
            g.Children.Add(cell);
        }
        return g;
        static bool r0(int i, int cols) => i < cols;
    }

    void AddPage(string title, string lede, params UIElement[] body)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, 32), Visibility = Visibility.Collapsed };
        var h = H1(title);
        sp.Children.Add(h);
        sp.Children.Add(Lede(lede));
        foreach (var b in body) sp.Children.Add(b);
        _pages.Add(sp);
        _heads.Add(h);
    }

    // ================================================================ the key fields (password with Show/Hide)

    sealed class KeyField
    {
        public readonly PasswordBox Pw = new() { Width = 340, MaxWidth = 340 };
        public readonly TextBox Tx = new() { Width = 340, MaxWidth = 340, Visibility = Visibility.Collapsed };
        public readonly TextBlock Ph;
        public readonly Grid Host = new();
        public readonly Button Reveal;
        public event Action? Changed;
        bool _sync;

        public KeyField(string label, string placeholder)
        {
            System.Windows.Automation.AutomationProperties.SetName(Pw, label);
            System.Windows.Automation.AutomationProperties.SetName(Tx, label);
            Tx.Tag = placeholder;
            Ph = new TextBlock { Text = placeholder, IsHitTestVisible = false, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(9, 0, 0, 0), FontSize = 14 };
            Ph.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
            Host.Children.Add(Pw); Host.Children.Add(Tx); Host.Children.Add(Ph);
            Host.HorizontalAlignment = HorizontalAlignment.Left;
            Pw.PasswordChanged += (_, _) => { if (_sync) return; _sync = true; Tx.Text = Pw.Password; _sync = false; Paint(); Changed?.Invoke(); };
            Tx.TextChanged += (_, _) => { if (_sync) return; _sync = true; Pw.Password = Tx.Text; _sync = false; Paint(); Changed?.Invoke(); };
            Reveal = Ui.Btn("Show", Toggle, "BtnSmall");
            System.Windows.Automation.AutomationProperties.SetName(Reveal, "Show " + label);
            Paint();
        }

        public bool Shown => Tx.Visibility == Visibility.Visible;
        public string Value => (Pw.Password ?? "").Trim();

        void Paint() => Ph.Visibility = !Shown && string.IsNullOrEmpty(Pw.Password) ? Visibility.Visible : Visibility.Collapsed;

        void Toggle()
        {
            bool show = !Shown;
            Tx.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            Pw.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
            Reveal.Content = show ? "Hide" : "Show";
            Paint();
            (show ? (UIElement)Tx : Pw).Focus();
        }

        /// <summary>Typed keys do not stay in the window after Finish.</summary>
        public void Clear()
        {
            _sync = true; Pw.Password = ""; Tx.Text = ""; _sync = false;
            Tx.Visibility = Visibility.Collapsed; Pw.Visibility = Visibility.Visible;
            Reveal.Content = "Show";
            Paint();
        }
    }

    FrameworkElement KeyBlock(string label, string sub, KeyField f, string keylink)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 0, 0, 22) };
        sp.Children.Add(new TextBlock { Text = label, FontWeight = FontWeights.SemiBold, FontSize = 14 });
        ((TextBlock)sp.Children[0]).SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        var s = Ui.T(sub, size: 14, brush: "Ink2");
        s.Margin = new Thickness(0, 2, 0, 8); s.MaxWidth = 620; s.HorizontalAlignment = HorizontalAlignment.Left;
        sp.Children.Add(s);
        var link = Ui.Link("Get a free key", async () =>
        {
            var r = await S.Call("open_pick", keylink);
            if (J.IsErr(r)) S.Notice("medium", "Could not open the page: " + J.ErrText(r));
        });
        link.VerticalAlignment = VerticalAlignment.Center;
        f.Reveal.VerticalAlignment = VerticalAlignment.Center;
        var ctl = new WrapPanel();
        f.Host.Margin = new Thickness(0, 0, 8, 6);
        f.Reveal.Margin = new Thickness(0, 0, 8, 6);
        link.Margin = new Thickness(0, 0, 0, 6);
        ctl.Children.Add(f.Host); ctl.Children.Add(f.Reveal); ctl.Children.Add(link);
        sp.Children.Add(ctl);
        return sp;
    }

    // ================================================================ steps

    List<string> Picked(List<(string value, CheckBox cb)> set) => set.Where(x => x.cb.IsChecked == true).Select(x => x.value).ToList();

    int Place => Array.IndexOf(_flow, _step);

    internal void Go(int n)
    {
        _step = n;
        for (int i = 0; i < _pages.Count; i++) _pages[i].Visibility = i + 1 == n ? Visibility.Visible : Visibility.Collapsed;
        _stepText.Text = "Step " + (Place + 1) + " of " + _flow.Length;
        _moreBox.Visibility = _flow == Short ? Visibility.Visible : Visibility.Collapsed;
        while (_dots.Children.Count < _flow.Length) _dots.Children.Add(new Ellipse { Width = 7, Height = 7, Margin = new Thickness(0, 0, 6, 0) });
        _back.Visibility = n == 1 ? Visibility.Hidden : Visibility.Visible;
        _next.Content = n == N ? "Finish setup" : "Next";
        for (int i = 0; i < _dots.Children.Count; i++)
            ((Ellipse)_dots.Children[i]).SetResourceReference(Shape.FillProperty, i == Place ? "Rust" : i < Place ? "Ink3" : "Line3");
        if (n == 4) { DailyNote(); _ = Tz(); }
        if (n == 5) _ = LoadHarden();
        if (n == N) Summary();
        _scroll?.ScrollToTop();
        var h = _heads[n - 1];
        Dispatcher.BeginInvoke(DispatcherPriority.Input, () => h.Focus());
    }

    void NextClick()
    {
        if (_step == 4 && Picked(_daily).Count == 0) { S.Notice("medium", "The daily check needs at least one thing to do."); return; }
        if (_step < N) Go(_flow[Place + 1]);
        else _ = Finish(false);
    }

    // skip needs a double-click (or two presses close together), so one stray click can't throw the setup away
    void SkipClick()
    {
        var now = DateTime.UtcNow;
        if ((now - _skipAt).TotalMilliseconds < 600)
        {
            _skipAt = DateTime.MinValue;
            Arm(false);
            _ = Finish(true);
            return;
        }
        _skipAt = now;
        Arm(true);
        _skipTimer.Stop();
        _skipTimer.Start();
    }

    void Arm(bool on)
    {
        _skipHint.Visibility = on ? Visibility.Visible : Visibility.Hidden;
        _skipHint.SetResourceReference(TextBlock.ForegroundProperty, on ? "Rust" : "Ink2");
    }

    void DailyNote()
    {
        bool has = _mb.Value.Length > 0 || J.Bool(J.Obj(S.State, "settings"), "has_mb_key");
        bool intel = _daily.First(x => x.value == "intel").cb.IsChecked == true;
        Ui.Say(_dailyMsg, intel && !has ? "You have not added an abuse.ch key, so \"Update threat lists\" will be skipped until you do." : "");
        _dailyMsg.Visibility = _dailyMsg.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        _dailyMsg.Margin = new Thickness(0, -12, 0, 0);
    }

    bool _zonesFilled;
    async Task Tz()
    {
        var zones = await Pending.LoadZones();
        var tz = J.Obj(S.State, "tz");
        SetSub(_tzAuto, "Use the time zone Windows is set to: " + (J.Str(tz, "windows_display") is { Length: > 0 } wd ? wd : "unknown") + ".");
        if (!_zonesFilled && zones.Count > 0)
        {
            _zonesFilled = true;
            _tzSel.Items.Clear();
            foreach (var z in zones) _tzSel.Items.Add(new ComboBoxItem { Content = J.Str(z, "display"), Tag = J.Str(z, "key") });
        }
        if (!_tzPicked && _zonesFilled)
        {
            var want = J.Str(tz, "windows_key") is { Length: > 0 } wk ? wk : (zones.Count > 0 ? J.Str(zones[0], "key") : "");
            var item = _tzSel.Items.OfType<ComboBoxItem>().FirstOrDefault(i => (string)i.Tag == want);
            _tzSel.SelectedItem = item;
        }
        _tzSel.IsEnabled = _tzPick.IsChecked == true;
    }

    string TzValue()
    {
        bool pick = _tzPick.IsChecked == true;
        var v = (_tzSel.SelectedItem as ComboBoxItem)?.Tag as string ?? "";
        return pick && v != "" ? v : "auto";
    }

    void HdEnable(bool on)
    {
        _hdList.IsEnabled = on;
        _hdList.Opacity = on ? 1 : 0.55;
        _hdAll.IsEnabled = on;
        _hdRec.IsEnabled = on;
    }

    async Task LoadHarden()
    {
        if (_hdLoaded) return;
        var items = await S.Call("harden_items");
        if (items is not JsonArray arr)
        {
            _hdList.Children.Clear();
            _hdList.Children.Add(Note("Could not load the list: " + J.ErrText(items) + ". You can harden Windows later from its page."));
            return;
        }
        _hdLoaded = true;
        _hdList.Children.Clear();
        _hdItems.Clear();
        var all = arr.OfType<JsonObject>().ToList();
        var rec = all.Where(x => J.Bool(x, "default")).ToList();
        var opt = all.Where(x => !J.Bool(x, "default")).ToList();
        void Add(JsonObject x, bool optional)
        {
            var dp = new DockPanel { LastChildFill = true };
            if (optional)
            {
                var o = new TextBlock { Text = "Optional", FontSize = 12, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
                o.SetResourceReference(TextBlock.ForegroundProperty, "Ink3");
                DockPanel.SetDock(o, Dock.Right);
                dp.Children.Add(o);
            }
            dp.Children.Add(new TextBlock { Text = J.Str(x, "label"), TextWrapping = TextWrapping.Wrap });
            var cb = new CheckBox { Content = dp, IsChecked = J.Bool(x, "default"), Margin = new Thickness(0, 4, 0, 4), HorizontalContentAlignment = HorizontalAlignment.Stretch };
            Named(cb, J.Str(x, "label"), optional ? "Optional" : "");
            _hdItems.Add((J.Str(x, "key"), J.Bool(x, "default"), cb));
            _hdList.Children.Add(cb);
        }
        TextBlock Group(string t)
        {
            var g = SideH(t);
            g.Margin = new Thickness(0, _hdList.Children.Count > 0 ? 12 : 0, 0, 4);
            return g;
        }
        if (rec.Count > 0) { _hdList.Children.Add(Group("Recommended")); foreach (var x in rec) Add(x, false); }
        if (opt.Count > 0) { _hdList.Children.Add(Group("Optional, with trade-offs")); foreach (var x in opt) Add(x, true); }
    }

    JsonObject? HardenChoices()
    {
        if (_hdOn.IsChecked != true) return null;
        var c = new JsonObject();
        int n = 0;
        foreach (var (key, _, cb) in _hdItems) { bool on = cb.IsChecked == true; c[key] = on; if (on) n++; }
        return n > 0 ? c : null;
    }

    static string ListWords(IList<string> a) => a.Count <= 1 ? string.Concat(a) : string.Join(", ", a.Take(a.Count - 1)) + " and " + a[^1];

    void Summary()
    {
        var folders = Picked(_folders);
        var daily = Picked(_daily);
        var mb = _mb.Value; var vt = _vt.Value;
        var ss = J.Obj(S.State, "settings");
        var hd = HardenChoices();
        int nHd = hd == null ? 0 : hd.Count(kv => kv.Value is JsonValue v && v.TryGetValue(out bool b) && b);
        _summary.Children.Clear();
        void Row(string k, string v, bool off = false)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(170) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.Children.Add(Ui.T(k, size: 14, brush: "Ink2"));
            var vt2 = Ui.T(v, size: 14, brush: off ? "Ink2" : "Ink");
            Grid.SetColumn(vt2, 2);
            g.Children.Add(vt2);
            var b = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 10, 0, 10), Child = g };
            b.SetResourceReference(Border.BorderBrushProperty, "Line");
            _summary.Children.Add(b);
        }
        void Yes(string k, bool on) => Row(k, on ? "On" : "Off", !on);
        Yes("Real-time protection", _rt.IsChecked == true);
        Yes("Start with Windows", _sww.IsChecked == true);
        Yes("Ransomware tripwire", _trip.IsChecked == true);
        Row("Watched folders", folders.Count > 0 ? ListWords(folders.Select(f => Pending.FolderNames[f]).ToList()) + ", plus start-up folders" : "Start-up folders only");
        Row("What Ellis shows", _full.IsChecked == true ? "Everything" : "The simple view", _full.IsChecked != true);
        if (_flow == Short) return;                     // only what the pages in use asked about
        if (mb.Length > 0) Row("abuse.ch key", "Added"); else if (J.Bool(ss, "has_mb_key")) Row("abuse.ch key", "Already added"); else Row("abuse.ch key", "Not added", true);
        if (vt.Length > 0) Row("VirusTotal key", "Added"); else if (J.Bool(ss, "has_vt_key")) Row("VirusTotal key", "Already added"); else Row("VirusTotal key", "Not added", true);
        if (_online.IsChecked == true) Row("Online look-ups", "On: sends fingerprints and your keys, never files"); else Row("Online look-ups", "Off", true);
        Row("Daily check runs", ListWords(daily.Select(t => Pending.DailyNames.TryGetValue(t, out var nm) ? nm : t).ToList()));
        Row("Time zone for the daily check", Pending.ZoneName(TzValue()));
        if (hd != null) Row("Harden Windows", Fmt.Plural(nHd, "change") + " now. Windows will ask for administrator permission, and a restart finishes it.");
        else Row("Harden Windows", "Not now (you can do it later from its page)", true);
    }

    // ================================================================ finish

    async Task Finish(bool skipped)
    {
        if (_busy) return;
        _busy = true;
        _next.IsEnabled = false;
        _skip.IsEnabled = false;
        var errs = new List<string>();
        if (!skipped)
        {
            var sets = new List<(string k, object v)>
            {
                ("watch_folders", string.Join(",", Picked(_folders))),
            };
            if (_flow == Whole)                             // what was never shown is not saved: it keeps its usual value
            {
                sets.Add(("daily_tasks", string.Join(",", Picked(_daily))));
                sets.Add(("online", _online.IsChecked == true));
            }
            var mb = _mb.Value; var vt = _vt.Value;
            if (mb.Length > 0) sets.Add(("mb_key", mb));
            if (vt.Length > 0) sets.Add(("vt_key", vt));
            foreach (var (k, v) in sets)
            {
                var r0 = await S.Call("set_setting", k, v);
                if (J.IsErr(r0)) errs.Add(k + ": " + J.ErrText(r0));
            }
        }
        var choices = new JsonObject
        {
            ["realtime"] = _rt.IsChecked == true,
            ["start_with_windows"] = _sww.IsChecked == true,
            ["tripwire"] = _trip.IsChecked == true,
            ["view"] = _full.IsChecked == true ? "full" : "simple",
            ["time_zone"] = skipped ? "auto" : TzValue(),
        };
        var r = await S.Call("finish_onboarding", choices);
        bool saved = J.IsOk(r), startSet = saved && J.Str(r, "warning") == "";
        if (!saved) errs.Add(J.ErrText(r));
        else if (J.Str(r, "warning") is { Length: > 0 } w) S.Notice("high", w);
        var hd = skipped ? null : HardenChoices();
        _busy = false;
        _next.IsEnabled = true;
        _skip.IsEnabled = true;
        _mb.Clear(); _vt.Clear();                       // typed keys do not stay in the window
        if (errs.Count > 0) S.Notice("high", "Some choices could not be saved: " + string.Join("; ", errs) + ". You can set them in Settings.");
        _done();
        await S.RefreshState();
        S.Mark("settings");
        var hs = hd != null ? await S.Call("harden_status") : null;
        if (hd != null && J.Bool(hs, "managed"))
        {
            S.Notice("high", "This PC is managed by an organisation, so Windows hardening was not started. Ask its IT staff first; you can apply it later from Harden Windows.");
            S.Go("harden");
        }
        else if (hd != null)
        {
            S.Notice("info", "Approve the Windows prompt to harden Windows.");
            var hr = await S.Call("harden_apply", hd);
            if (J.IsOk(hr)) S.Notice("info", "Hardening is running in the PowerShell window. Restart the PC when it says Done.");
            else if (J.Bool(hr, "cancelled")) S.Notice("info", J.ErrText(hr) + " You can try again from Harden Windows.");
            else S.Notice("high", "Could not start hardening: " + J.ErrText(hr) + ". You can try again from Harden Windows.");
            S.Go("harden");
        }
        else S.Go("overview");
        if (skipped) S.Notice("info", SkippedText(_rt.IsChecked == true, _sww.IsChecked == true && startSet, _trip.IsChecked == true, saved));
    }

    /// <summary>What Skip setup did. The basics of step 1 are saved with it, and two of them start ticked. The tripwire
    /// is part of real-time protection: without that it is only saved, not running.</summary>
    static string SkippedText(bool rt, bool sww, bool trip, bool saved)
    {
        var on = new List<string>();
        if (rt) on.Add("real-time protection");
        if (sww) on.Add("start with Windows");
        if (trip && rt) on.Add("the ransomware tripwire");
        return "Setup skipped. "
            + (!saved ? "" : (on.Count > 0 ? "Switched on: " + ListWords(on) + ". " : "") + (rt ? "" : "Real-time protection is off" + (trip ? ", so the ransomware tripwire is not running either" : "") + ". "))
            + "The recommended folders, keys and daily check can be set any time in Settings.";
    }
}
