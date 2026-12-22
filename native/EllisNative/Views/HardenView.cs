// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;

namespace Ellis.Views;

/// <summary>
/// Harden Windows (index.html #view-harden; app.js loadHarden, renderHarden, setupHarden): the list of protections
/// (harden_items), Apply selected (harden_apply), Undo (harden_undo) and the backup status (harden_status).
/// </summary>
public sealed class HardenView : ViewBase
{
    public override string Key => "harden";

    readonly Button _apply, _undo;
    readonly Border _passive;
    readonly TextBlock _passiveText;
    readonly StackPanel _list;
    readonly TextBlock _status;
    readonly Dictionary<string, CheckBox> _boxes = new();
    bool _loaded;
    JsonObject? _hs;            // S.hardenStatus

    public HardenView()
    {
        _apply = Ui.Btn("Apply selected", () => _ = Once(ApplySelected), "BtnPrimary");
        _undo = Ui.Btn("Undo", () => _ = Once(Undo));
        var header = Header("Harden Windows", null, _apply, _undo);

        var page = new StackPanel { Margin = new Thickness(24, 0, 24, 24), MaxWidth = 860, HorizontalAlignment = HorizontalAlignment.Left };
        var lede = Ui.T("Turns on protections Windows already has but leaves off. Ellis writes a PowerShell script, saves your current settings first, and Windows asks for administrator permission before anything changes. Some items need a restart.", "Lede");
        lede.Margin = new Thickness(0, 0, 0, 16);
        page.Children.Add(lede);

        _passiveText = Ui.T("", "Body");
        _passive = new Border { Style = Ui.S("Callout"), Child = _passiveText, Visibility = Visibility.Collapsed };
        page.Children.Add(_passive);

        _list = new StackPanel();
        var listBorder = new Border { Child = _list, BorderThickness = new Thickness(0, 1, 0, 0) };
        listBorder.SetResourceReference(Border.BorderBrushProperty, "Line");
        System.Windows.Automation.AutomationProperties.SetName(_list, "Protections to turn on");
        page.Children.Add(listBorder);

        var foot = new WrapPanel { Margin = new Thickness(0, 14, 0, 0) };
        _status = Ui.T("", wrap: true, size: 13, brush: "Ink2");
        _status.Margin = new Thickness(0, 0, 16, 4);
        _status.VerticalAlignment = VerticalAlignment.Center;
        foot.Children.Add(_status);
        var folder = Ui.Link("Open script folder", () => QuarantineView.OpenFolder("hardening"));
        folder.VerticalAlignment = VerticalAlignment.Center;
        foot.Children.Add(folder);
        page.Children.Add(foot);

        var root = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        root.Children.Add(header);
        root.Children.Add(Scroller(page));
        Content = root;
    }

    public override void Shown() => _ = LoadHarden();

    public override void Render(HashSet<string> dirty)
    {
        if (dirty.Contains("harden") && Visible) RenderHarden();
    }

    async Task LoadHarden()
    {
        Task<JsonNode>? itemsTask = _loaded ? null : S.Call("harden_items");
        var statusTask = S.Call("harden_status");
        JsonNode? items = itemsTask == null ? null : await itemsTask;
        var status = await statusTask;
        if (items is JsonArray arr)
        {
            _loaded = true;
            BuildList(arr.OfType<JsonObject>().ToList());
        }
        else if (items != null && !_loaded)
        {
            S.Notice("medium", "Could not load the hardening list: " + J.ErrText(items));
        }
        if (status is JsonObject so && J.IsOk(so)) _hs = so;
        RenderHarden();
    }

    void BuildList(List<JsonObject> items)
    {
        _list.Children.Clear();
        _boxes.Clear();
        var rec = items.Where(x => J.Bool(x, "default")).ToList();
        var opt = items.Where(x => !J.Bool(x, "default")).ToList();
        if (rec.Count > 0) { _list.Children.Add(Group("Recommended")); foreach (var x in rec) _list.Children.Add(Item(x, false)); }
        if (opt.Count > 0) { _list.Children.Add(Group("Optional, with trade-offs")); foreach (var x in opt) _list.Children.Add(Item(x, true)); }
    }

    static FrameworkElement Group(string text)
    {
        var t = Ui.T(text.ToUpperInvariant(), "HSec", wrap: false);
        t.Margin = new Thickness(0);
        var b = new Border { Child = t, Padding = new Thickness(12, 16, 12, 8), BorderThickness = new Thickness(0, 0, 0, 1) };
        b.SetResourceReference(Border.BorderBrushProperty, "Line");
        return b;
    }

    FrameworkElement Item(JsonObject x, bool optional)
    {
        var key = J.Str(x, "key");
        var cb = new CheckBox { IsChecked = J.Bool(x, "default"), VerticalAlignment = VerticalAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetName(cb, J.Str(x, "label"));
        _boxes[key] = cb;
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(30) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.Children.Add(cb);
        var label = Ui.T(J.Str(x, "label"), size: 13);
        label.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(label, 1); g.Children.Add(label);
        if (optional)
        {
            var o = Ui.T("OPTIONAL", wrap: false, size: 11.5, brush: "Ink2");
            o.Margin = new Thickness(12, 0, 0, 0);
            o.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(o, 2); g.Children.Add(o);
        }
        var row = new Border { Child = g, Padding = new Thickness(12, 9, 12, 9), BorderThickness = new Thickness(0, 0, 0, 1), Background = System.Windows.Media.Brushes.Transparent, Cursor = System.Windows.Input.Cursors.Hand };
        row.SetResourceReference(Border.BorderBrushProperty, "Line2");
        row.MouseEnter += (_, _) => row.SetResourceReference(Border.BackgroundProperty, "Hover");
        row.MouseLeave += (_, _) => row.Background = System.Windows.Media.Brushes.Transparent;
        // the whole row is the label: a click anywhere toggles the box
        row.MouseLeftButtonUp += (_, e) => { if (!cb.IsMouseOver) { cb.IsChecked = cb.IsChecked != true; e.Handled = true; } };
        return row;
    }

    void RenderHarden()
    {
        var st = S.State;
        if (J.Str(st, "defender_mode") == "passive")
        {
            var avName = J.Str(st, "av_name");
            var av = !string.IsNullOrEmpty(avName) && !Regex.IsMatch(avName, "defender", RegexOptions.IgnoreCase) ? avName : "Another antivirus (for example Malwarebytes)";
            _passiveText.Text = av + " is your main real-time antivirus, so Microsoft Defender is on standby. The Defender items below (unwanted-app blocking, attack-surface rules, controlled folder access) are saved but only take effect if Defender becomes active again. The Windows items work either way.";
            _passive.Visibility = Visibility.Visible;
        }
        else _passive.Visibility = Visibility.Collapsed;
        var hs = _hs;
        bool backup = J.Bool(hs, "backup_exists");
        _status.Text = backup
            ? "Your previous settings are backed up, so Undo can put them back."
            : "No backup yet. One is saved automatically the first time you apply.";
        _undo.IsEnabled = backup && (hs?["undo_exists"] == null || J.Bool(hs, "undo_exists"));
    }

    bool _busy;

    /// <summary>One at a time: a second click while Windows' prompt was open started a second script next to the first.</summary>
    async Task Once(Func<Task> run)
    {
        if (_busy) return;
        _busy = true;
        try { await run(); } finally { _busy = false; }
    }

    async Task ApplySelected()
    {
        var choices = new JsonObject();
        int n = 0;
        foreach (var (k, cb) in _boxes) { bool on = cb.IsChecked == true; choices[k] = on; if (on) n++; }
        if (n == 0) { S.Notice("info", "Nothing is ticked."); return; }
        var body = new List<object?>();
        if (J.Bool(_hs, "managed"))
        {
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13.5, Margin = new Thickness(0, 0, 0, 8) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            t.Inlines.Add(new Run("This PC is managed by an organisation. ") { FontWeight = FontWeights.SemiBold });
            t.Inlines.Add(new Run("Its IT staff may set these settings themselves, and changing them could break something they rely on. Ask them before you continue."));
            body.Add(t);
        }
        body.Add("Windows will ask for administrator permission, then a PowerShell window shows each change as it is made. Your current settings are saved first, in a place only administrators can change, so you can undo.");
        body.Add("Restart the PC afterwards to finish.");
        var ok = await Ui.Confirm("Apply " + Fmt.Plural(n, "change") + "?", body, "Continue");
        if (!ok) return;
        S.Notice("info", "Approve the Windows prompt to continue.");
        var r = await S.Call("harden_apply", choices);
        if (J.IsOk(r)) S.Notice("info", "Hardening is running in the PowerShell window. Restart the PC when it says Done.");
        else if (J.Bool(r, "cancelled")) S.Notice("info", J.ErrText(r));
        else S.Notice("high", "Could not start hardening: " + J.ErrText(r));
        await Task.Delay(1500);
        await LoadHarden();
    }

    async Task Undo()
    {
        var ok = await Ui.Confirm("Undo hardening?", new object[]
        {
            "Puts back each setting Ellis changed, the way it was before Ellis first changed it. Attack-surface rules added by you or your organisation are left alone. Windows will ask for administrator permission.",
            Ui.P("Ellis never switches protections off, so the firewall, UAC and Defender scanning stay on, and SMBv1 and PowerShell 2.0 stay removed.", "Ink3"),
        }, "Undo");
        if (!ok) return;
        S.Notice("info", "Approve the Windows prompt to continue.");
        var r = await S.Call("harden_undo");
        if (J.IsOk(r)) S.Notice("info", "Undo is running in the PowerShell window. Restart the PC afterwards.");
        else if (J.Bool(r, "cancelled")) S.Notice("info", J.ErrText(r));
        else S.Notice("high", "Could not start undo: " + J.ErrText(r));
        await Task.Delay(1500);
        await LoadHarden();
    }
}
