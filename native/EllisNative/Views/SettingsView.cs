// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;

namespace Ellis.Views;

/// <summary>
/// The Settings page (index.html #view-settings; app.js setupSettings/renderSettings, setupDaily…onDaily,
/// setupRewind/renderRewind/renderGate, renderIntel/renderUpdate/renderAllowed/renderKeyRow, loadAbout).
/// Split over SettingsView.cs (layout and the plain settings rows), SettingsRoutines.cs (daily and weekly check,
/// time zone) and SettingsExtras.cs (Gatekeeper, Rewind, updates, threat lists and keys, allow list, appearance,
/// data, about).
/// </summary>
public sealed partial class SettingsView : ViewBase
{
    public override string Key => "settings";

    readonly StackPanel _page = new() { Margin = new Thickness(24, 0, 24, 28) };
    readonly ScrollViewer _scroll;
    /// <summary>True while controls are set from the settings, so their change handlers do not stage anything.</summary>
    bool _sync;

    readonly Dictionary<string, CheckBox> _checks = new();     // input[type=checkbox][data-setting]
    readonly Dictionary<string, ComboBox> _selects = new();    // select[data-setting] (not the time zone)
    readonly List<CheckBox> _watch = new();                    // input[name=watch-folder]
    TextBox _launchers = null!;

    public SettingsView()
    {
        var lede = Ui.Rich("Changes here only take effect when you press **Apply changes** and confirm.", "Lede");
        lede.Margin = new Thickness(0, 0, 0, 4);
        _page.Children.Add(lede);

        BuildDaily();
        BuildWeekly();
        BuildScanning();
        BuildGate();
        BuildRewind();
        BuildUpdates();
        BuildIntel();
        BuildAllowed();
        BuildWindows();
        BuildAppearance();
        BuildData();
        BuildAbout();

        // The header sits inside the scrolling page; the apply bar stays at the bottom (position: sticky).
        var whole = new StackPanel();
        whole.Children.Add(Header("Settings", null));
        whole.Children.Add(_page);
        _scroll = Scroller(whole, 1000);
        var root = new DockPanel();
        var bar = Pending.ApplyBar();
        DockPanel.SetDock(bar, Dock.Bottom);
        root.Children.Add(bar);
        root.Children.Add(_scroll);
        Content = root;

        S.EventArrived += OnEvent;
        S.StateRefreshed += ScheduleLockTick;
        Pending.Changed += OnPendingChanged;
        Pending.Reset += () => { if (S.State != null && Visible) RenderSettings(); };
        Actions.OpenRoutine = OpenRoutine;
    }

    // ================================================================= page parts

    public override void Shown() => _ = LoadAbout();

    public override void Render(HashSet<string> dirty)
    {
        if (S.State == null) return;
        if (dirty.Contains("blocked") && Visible) DrawGate();
        if (dirty.Contains("settings"))
        {
            if (Visible) RenderSettings();
            else { RenderDaily(); RenderWeekly(); }
        }
        else if (dirty.Contains("overview") || dirty.Contains("scanprog") || dirty.Contains("checkprog") || dirty.Contains("scan") || dirty.Contains("check"))
            SyncRoutineButtons();          // scans and checks keep the routine buttons off
    }

    void OnEvent(JsonObject ev)
    {
        switch (J.Str(ev, "type"))
        {
            case "daily": OnDaily(ev); break;
            case "weekly": OnWeekly(ev); break;
            case "ellis_update_progress":
                _updPct = J.Long(ev, "total") > 0 ? (int)Math.Floor(100.0 * J.Long(ev, "done") / J.Long(ev, "total")) : null;
                RenderUpdate();
                break;
        }
    }

    void OnPendingChanged()
    {
        if (S.State == null) return;
        foreach (var kr in _keys.Values) kr.Render();
        RenderTzNow();
        RenderThemePick();
    }

    /// <summary>renderSettings(): every row from the saved settings plus what is staged.</summary>
    void RenderSettings()
    {
        _sync = true;
        try
        {
            RenderDaily();
            RenderWeekly();
            RenderIntel();
            RenderUpdate();
            RenderAllowed();
            foreach (var (k, cb) in _checks) cb.IsChecked = Pending.CurBool(k);
            if (!_launchers.IsKeyboardFocusWithin) { var v = Pending.CurStr("trusted_launchers"); if (_launchers.Text != v) _launchers.Text = v; }
            foreach (var kr in _keys.Values) kr.Render();
            foreach (var (k, sel) in _selects)
            {
                var v = Pending.CurStr(k);
                if (!sel.IsKeyboardFocusWithin && !sel.IsDropDownOpen && v != "") SelectTag(sel, v);
            }
            var wf = Pending.CurStr("watch_folders").Split(',');
            bool hasOd = J.Bool(S.State, "has_onedrive");
            foreach (var cb in _watch)
            {
                var val = (string)cb.Tag;
                cb.IsChecked = wf.Contains(val);
                if (val == "onedrive")
                {
                    cb.IsEnabled = hasOd || cb.IsChecked == true;
                    cb.ToolTip = hasOd ? null : "No OneDrive folder was found on this PC";
                }
            }
            _appDir.Text = J.Str(S.State, "app_dir");
            RenderThemePick();
        }
        finally { _sync = false; }
        _ = RenderTz();
        _ = RenderGate();
        _ = RenderRewind();
    }

    // ================================================================= layout helpers (.h-sec, .form, .row)

    StackPanel Section(string title)
    {
        _page.Children.Add(Ui.HSec(title, new Thickness(0, 28, 0, 10)));
        var form = new StackPanel();
        var b = new Border { BorderThickness = new Thickness(0, 1, 0, 0), Child = form };
        b.SetResourceReference(Border.BorderBrushProperty, "Line");
        _page.Children.Add(b);
        return form;
    }

    /// <summary>.row: the label and hints on the left, the control on the right (360 px at most).</summary>
    static Border Row(StackPanel form, string label, IEnumerable<string> hints, UIElement ctl, params UIElement[] extraLeft)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 160 });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MaxWidth = 360 });
        var left = new StackPanel();
        left.Children.Add(Ui.T(label, "Body", size: 14, weight: FontWeights.SemiBold));
        foreach (var h in hints) left.Children.Add(Hint(h));
        foreach (var e in extraLeft) left.Children.Add(e);
        g.Children.Add(left);
        if (ctl is FrameworkElement fe) { fe.Margin = new Thickness(0, 3, 0, 0); fe.VerticalAlignment = VerticalAlignment.Top; }
        Grid.SetColumn(ctl, 2);
        g.Children.Add(ctl);
        var b = new Border { BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(0, 14, 0, 14), Child = g };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        form.Children.Add(b);
        return b;
    }

    static TextBlock Hint(string text, string brush = "Ink2")
    {
        var t = Ui.Rich(text, "Hint");
        t.SetResourceReference(TextBlock.ForegroundProperty, brush);
        return t;
    }

    /// <summary>A checkbox bound to one setting (input[data-setting]): changing it stages the change.</summary>
    CheckBox Chk(string key, string label)
    {
        var cb = new CheckBox { HorizontalAlignment = HorizontalAlignment.Left };
        AutomationProperties.SetName(cb, label);
        Pending.Names[key] = label;
        cb.Checked += (_, _) => { if (!_sync) Pending.Stage(key, true); };
        cb.Unchecked += (_, _) => { if (!_sync) Pending.Stage(key, false); };
        _checks[key] = cb;
        return cb;
    }

    /// <summary>A select bound to one setting (select[data-setting]).</summary>
    ComboBox Sel(string key, string label, params (string value, string text)[] opts)
    {
        var c = new ComboBox { HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 160 };
        AutomationProperties.SetName(c, label);
        Pending.Names[key] = label;
        foreach (var (v, t) in opts) c.Items.Add(new ComboBoxItem { Content = t, Tag = v });
        c.SelectionChanged += (_, _) => { if (!_sync && c.SelectedItem is ComboBoxItem it) Pending.Stage(key, (string)it.Tag); };
        _selects[key] = c;
        return c;
    }

    static void SelectTag(ComboBox c, string v)
    {
        foreach (var o in c.Items)
            if (o is ComboBoxItem it && (string)it.Tag == v) { if (!ReferenceEquals(c.SelectedItem, it)) c.SelectedItem = it; return; }
    }

    /// <summary>A checkbox label with a smaller second line (label.check span.sub).</summary>
    static FrameworkElement CheckText(string name, string? sub)
    {
        var sp = new StackPanel();
        sp.Children.Add(Ui.T(name, "Body"));
        if (sub != null) { var s = Ui.T(sub, null, 12, "Ink3"); sp.Children.Add(s); }
        return sp;
    }

    static Button Small(string text, Action onClick, bool primary = false) => Ui.Btn(text, onClick, primary ? "BtnPrimarySmall" : "BtnSmall");

    /// <summary>.chip ok|warn|bad: Modern draws a coloured outline, Legacy a coloured square before the word.</summary>
    static Border Chip(string cls, string text)
    {
        string key = cls == "ok" ? "Ok" : cls == "warn" ? "Medium" : cls == "bad" ? "Critical" : "Info";
        bool modern = Theme.IsModern;
        var b = new Border { BorderThickness = new Thickness(modern ? 1 : 0), CornerRadius = new CornerRadius(2), Padding = modern ? new Thickness(6, 1, 7, 2) : new Thickness(0), Margin = new Thickness(0, 0, 4, 0) };
        b.SetResourceReference(Border.BorderBrushProperty, key);
        var sp = new StackPanel { Orientation = Orientation.Horizontal };
        if (!modern)
        {
            var sq = new System.Windows.Shapes.Rectangle { Width = 8, Height = 8, Margin = new Thickness(0, 0, 6, 0), VerticalAlignment = VerticalAlignment.Center };
            sq.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, cls == "ok" ? "Low" : key);
            sp.Children.Add(sq);
        }
        var t = new TextBlock { Text = text, FontSize = 12, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, modern ? key : "Ink");
        sp.Children.Add(t);
        b.Child = sp;
        return b;
    }

    static InlineUIContainer ChipInline(string cls, string text) => new(Chip(cls, text)) { BaselineAlignment = BaselineAlignment.Center };

    static Run Colored(string text, string brush)
    {
        var r = new Run(text);
        r.SetResourceReference(TextElement.ForegroundProperty, brush);
        return r;
    }

    /// <summary>A status line (.daily-status): a TextBlock built from inlines.</summary>
    static TextBlock Status()
    {
        var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13, LineHeight = 22 };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return t;
    }

    // ================================================================= Scanning

    void BuildScanning()
    {
        var f = Section("Scanning");
        var folders = new StackPanel();
        foreach (var (v, t) in new[] { ("downloads", "Downloads"), ("desktop", "Desktop"), ("documents", "Documents"), ("onedrive", "OneDrive (also added to Quick scan)") })
        {
            var cb = new CheckBox { Content = Ui.T(t, "Body"), Tag = v, Margin = new Thickness(0, 0, 0, 6), HorizontalAlignment = HorizontalAlignment.Left };
            ToolTipService.SetShowOnDisabled(cb, true);
            AutomationProperties.SetName(cb, t);
            cb.Checked += (_, _) => StageWatch();
            cb.Unchecked += (_, _) => StageWatch();
            _watch.Add(cb);
            folders.Children.Add(cb);
        }
        Row(f, "Folders real-time protection watches",
            new[] { "New and changed files here are checked as they appear: in Downloads and the folders directly in it, and at the top level of Desktop, Documents and OneDrive. Files in deeper folders are checked when you scan them. Start-up folders are always watched." },
            folders);
        Row(f, "Double-check with Microsoft Defender",
            new[] { "Also asks the Microsoft Defender on this PC about files that Ellis rates Medium or higher, that came from the internet, that are part of a small scan, or that are named like a program but have content Ellis doesn't recognise. Defender works under your own Windows settings, which may include Microsoft's cloud checks." },
            Chk("defender", "Double-check with Microsoft Defender"));
        Row(f, "Online reputation look-ups",
            new[] { "Looks up the SHA-256 fingerprint of each program, script, document, shortcut or archive it scans with CIRCL, Team Cymru and, if you add keys, VirusTotal and MalwareBazaar. The fingerprint and, for services that need one, your own key are sent: never the file, its name or its location. Each service also sees your internet address. VirusTotal, abuse.ch and Team Cymru are for non-commercial use: check their terms before you turn this on at work. Team Cymru gets the shorter MD5 fingerprint over ordinary DNS, so your network can see that one." },
            Chk("online", "Online reputation look-ups"));
        Row(f, "Aegis learned check",
            new[] { "A small model built into Ellis that rates how much a program's structure looks like malware it learned from. It runs on this PC only and adds a warning, never a verdict on its own." },
            Chk("aegis", "Aegis learned check"));
        Row(f, "Spectre: new and rare programs",
            new[] { "Remembers, on this PC only, when each program was first seen and how many copies there are. A program that is brand new here gets a few extra points, too few to matter unless other reasons already come close." },
            Chk("prevalence", "Spectre: new and rare programs"));
    }

    void StageWatch()
    {
        if (_sync) return;
        Pending.Stage("watch_folders", string.Join(",", _watch.Where(c => c.IsChecked == true).Select(c => (string)c.Tag)));
    }

    // ================================================================= Windows

    void BuildWindows()
    {
        var f = Section("Windows");
        Row(f, "Start with Windows",
            new[] { "Starts in the notification area when you sign in, so real-time protection keeps running after a restart." },
            Chk("start_with_windows", "Start with Windows"));
        Row(f, "\"Scan with Ellis\" in File Explorer",
            new[] { "Adds it to the right-click menu of files, folders and drives. On Windows 11 it is under \"Show more options\"." },
            Chk("explorer_menu", "\"Scan with Ellis\" in File Explorer"));
    }

    // ================================================================= Pending helper

    /// <summary>Pending has no public way to stage '' for an API key ("Remove") and raise Changed, so after setting
    /// Items directly this re-stages the current look (a no-op that only raises Changed).</summary>
    static void NudgePending() => Pending.RaiseChanged();
}
