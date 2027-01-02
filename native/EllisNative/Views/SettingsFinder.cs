// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;

namespace Ellis.Views;

/// <summary>The Settings page in tabs, with a search box over all of them. In the simple view the settings that need some knowledge
/// are left out of the tabs; the search still finds them.</summary>
public sealed partial class SettingsView
{
    /// <summary>A heading with its card of rows, on one of the tabs.</summary>
    sealed class Part
    {
        public string Tab = "", Title = "";
        public Border Head = new();
        public FrameworkElement Body = null!;
        /// <summary>Each row in a border of its own: a row also hides itself, when there is nothing to show in it.</summary>
        public readonly List<(string label, Border host)> Rows = new();
    }

    static readonly (string key, string name)[] Tabs =
        { ("general", "General"), ("checks", "Checks"), ("protection", "Protection"), ("updates", "Updates"), ("about", "Data and about") };

    /// <summary>Settings that the simple view leaves out, as long as they are as Ellis came (<see cref="InUse"/>).</summary>
    public static readonly HashSet<string> FullOnly = new()
    {
        "Online reputation look-ups", "Aegis learned check", "Spectre: new and rare programs", "Disk space Rewind may use", "Save camera RAW photos too",
        "VirusTotal API key", "Trusted command launchers", "Data folder", "Settings file",
    };

    /// <summary>What the headings with a name of their own are called in the simple view.</summary>
    static readonly Dictionary<string, string> PlainTitles = new()
    {
        ["Gatekeeper (trial)"] = "Risky programs (trial)", ["Rewind (trial)"] = "Earlier versions of your files (trial)", ["Threat lists and keys"] = "Threat lists",
    };

    /// <summary>Other words that people look for.</summary>
    static readonly Dictionary<string, string> AlsoCalled = new()
    {
        ["Text size"] = "font zoom bigger larger letters scale", ["Look"] = "theme skin dark light mode", ["Colour"] = "color accent",
        ["What Ellis shows"] = "advanced expert beginner mode", ["Start with Windows"] = "autostart startup boot sign in", ["Trusted by you"] = "whitelist exclusions exceptions ignore",
        ["Remind me to do my checks"] = "notifications reminders", ["Check automatically"] = "auto update version", ["Ellis version"] = "update upgrade",
        ["Settings file"] = "backup export import", ["Data folder"] = "log", ["Pause risky programs and ask me"] = "gatekeeper block",
        ["Keep earlier versions of my documents and pictures"] = "rewind backup ransomware restore",
        ["Save camera RAW photos too"] = "rewind photographs pictures dng cr2 nef arw",
    };

    /// <summary>What somebody turned on or off, or filled in, is never left out: nothing works or sends anything unseen.</summary>
    bool InUse(string label)
    {
        bool Either(string k, bool usual) => Pending.CurBool(k) != usual || Pending.Saved(k)?.ToString() is { } s && s != "" && s != (usual ? "true" : "false");
        return S.State != null && label switch
        {
            "Online reputation look-ups" => Either("online", false),
            "Aegis learned check" => Either("aegis", true),
            "Spectre: new and rare programs" => Either("prevalence", true),
            "Disk space Rewind may use" => Either("rewind", false),
            "Save camera RAW photos too" => Either("rewind", false) || Either("rewind_raw", false),
            "VirusTotal API key" => J.Bool(J.Obj(S.State, "settings"), "has_vt_key") || Pending.Items.ContainsKey("vt_key"),
            "Trusted command launchers" => Pending.CurStr("trusted_launchers") != "" || Pending.Saved("trusted_launchers")?.ToString() is { Length: > 0 },
            _ => false,
        };
    }

    readonly List<Part> _parts = new();
    readonly Dictionary<string, RadioButton> _tabs = new();
    readonly StackPanel _tabRow = new() { Orientation = Orientation.Horizontal };
    TextBox _find = null!;
    TextBlock _none = null!;
    StackPanel _hidden = null!;
    /// <summary>The tab that the next sections belong to.</summary>
    string _buildTab = "general";
    string _tab = "general";
    /// <summary>A setting that a button led to: it shows until another tab is opened.</summary>
    string _ledTo = "";

    FrameworkElement FinderBar()
    {
        foreach (var (key, name) in Tabs)
        {
            var rb = new RadioButton { Content = name, Style = Ui.S("Tab"), GroupName = "settings-tab", IsChecked = key == _tab, Tag = key };
            rb.Checked += (_, _) => { _tab = key; _ledTo = ""; _find.Text = ""; Sift(); _scroll.ScrollToTop(); };
            // a press on the tab that is already chosen also ends a search
            rb.Click += (_, _) => { if (_find.Text != "") _find.Text = ""; };
            _tabs[key] = rb;
            _tabRow.Children.Add(rb);
        }
        AutomationProperties.SetName(_tabRow, "Parts of the settings");
        _find = new TextBox { Tag = "Search settings", Width = 220, VerticalAlignment = VerticalAlignment.Center };
        AutomationProperties.SetName(_find, "Search settings");
        _find.TextChanged += (_, _) => { Sift(); _scroll.ScrollToTop(); };
        _find.PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape && _find.Text != "") { _find.Text = ""; e.Handled = true; } };
        var dp = new DockPanel { Margin = new Thickness(12, 0, 24, 6), LastChildFill = false };
        DockPanel.SetDock(_find, Dock.Right);
        dp.Children.Add(_find);
        dp.Children.Add(_tabRow);
        // the tabs come first: in a narrow window, with wide letters, the field gives way
        void Fit() => _find.Width = Math.Clamp(dp.ActualWidth - _tabRow.ActualWidth - 12, 130, 220);
        dp.SizeChanged += (_, _) => Fit(); _tabRow.SizeChanged += (_, _) => Fit();
        return dp;
    }

    /// <summary>What stands below the last card: nothing found, and what the simple view leaves out.</summary>
    void FinderEnd()
    {
        _none = Ui.T("", "Lede");
        _none.Margin = new Thickness(0, 24, 0, 0);
        Ui.Live(_none);
        _page.Children.Add(_none);
        _hidden = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 22, 0, 0) };
        var t = Ui.T("The simple view leaves some settings out.", size: 14, brush: "Ink2", wrap: false);
        t.Margin = new Thickness(0, 0, 8, 0);
        _hidden.Children.Add(t);
        _hidden.Children.Add(Ui.Link("Show everything", () => _ = Ease.Set(false)));
        _page.Children.Add(_hidden);
    }

    Part NewPart(string title, FrameworkElement body)
    {
        var p = new Part { Tab = _buildTab, Title = title, Body = body };
        _page.Children.Add(p.Head);
        _page.Children.Add(body);
        _parts.Add(p);
        return p;
    }

    /// <summary>Shows what belongs to the open tab, or what fits the words in the search box.</summary>
    void Sift()
    {
        var words = _find.Text.ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        bool search = words.Length > 0, simple = Ease.Simple, any = false, left = false;
        foreach (var p in _parts)
        {
            var title = simple && PlainTitles.TryGetValue(p.Title, out var plain) ? plain : p.Title;
            if (p.Head.Tag as string != title) { p.Head.Tag = title; p.Head.Child = Ui.HSec(title, new Thickness(0, 26, 0, 10)); }
            bool here = search || p.Tab == _tab, shown = false;
            foreach (var (label, host) in p.Rows)
            {
                bool hide = simple && !search && FullOnly.Contains(label) && label != _ledTo && !InUse(label);
                bool on = here && !hide && (!search || Fits(words, p, label, host));
                if (here && hide) left = true;
                host.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
                shown |= on;
            }
            p.Head.Visibility = p.Body.Visibility = shown ? Visibility.Visible : Visibility.Collapsed;
            any |= shown;
        }
        Ui.Say(_none, search && !any ? "No setting has “" + _find.Text.Trim() + "” in it. Try another word." : "");
        _none.Visibility = _none.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        _hidden.Visibility = left ? Visibility.Visible : Visibility.Collapsed;
        _tabRow.Opacity = search ? 0.55 : 1;                    // the results come from every tab
    }

    static bool Fits(string[] words, Part p, string label, Border host)
    {
        var sb = new System.Text.StringBuilder(p.Title + " " + label + " ");
        if (AlsoCalled.TryGetValue(label, out var more)) sb.Append(more).Append(' ');
        Words(host, sb);
        var all = sb.ToString().ToLowerInvariant();
        return words.All(all.Contains);
    }

    static void Words(DependencyObject d, System.Text.StringBuilder sb)
    {
        foreach (var c in LogicalTreeHelper.GetChildren(d))
        {
            if (c is TextBox or PasswordBox) continue;          // what somebody typed, a file's text or a key is not the name of a setting
            if (c is TextBlock { Text.Length: > 0 } t) sb.Append(t.Text).Append(' ');           // a text of one piece has no children,
            else if (c is Run r) sb.Append(r.Text);                                             // one made of pieces says nothing itself
            else if (c is string s) sb.Append(s).Append(' ');
            else if (c is DependencyObject o) { Words(o, sb); if (c is not Inline) sb.Append(' '); }
        }
    }

    /// <summary>Opens the page at a setting, by its label (Home's and Tools' buttons).</summary>
    public void Show(string label)
    {
        S.Go("settings");
        if (_parts.SelectMany(p => p.Rows).FirstOrDefault(r => r.label == label).host is not { } host) return;
        OpenTabOf(host);
        _ledTo = label;
        Sift();
        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, new Action(() => ScrollToCenter(host)));
    }

    /// <summary>Opens the tab that something is on, for whoever jumps to it from another page.</summary>
    void OpenTabOf(FrameworkElement row)
    {
        _find.Text = "";
        for (DependencyObject? d = row; d != null; d = LogicalTreeHelper.GetParent(d))
            if (_parts.FirstOrDefault(p => ReferenceEquals(p.Body, d)) is { } part) { _tabs[part.Tab].IsChecked = true; return; }
    }
}
