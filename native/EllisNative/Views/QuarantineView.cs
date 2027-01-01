// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;

namespace Ellis.Views;

/// <summary>
/// Quarantine (index.html #view-quarantine; app.js setupQuarantine, renderQuarantine, qDetail, restoreFlow,
/// deleteFlow, openFolder, zoneFrom). The list comes from S.QItems (quarantine_list), refreshed when the page opens.
/// </summary>
public sealed class QuarantineView : ViewBase
{
    public override string Key => "quarantine";

    readonly ListGridA _grid;
    readonly Button _restore, _delete;
    readonly StackPanel _detail;
    readonly ScrollViewer _detailScroll;

    public QuarantineView()
    {
        _restore = Ui.Btn("Restore", () => _ = RestoreFlow(_grid!.Selected()));
        _restore.IsEnabled = false;
        _delete = Ui.Btn("Delete permanently", () => _ = DeleteFlow(_grid!.Selected()), "BtnDangerText");
        _delete.IsEnabled = false;
        var open = Ui.Btn("Open folder", () => OpenFolder("quarantine"));
        var header = Header("Quarantine", null, _restore, _delete, open);

        var sub = Ui.T("Quarantined files are stored scrambled so they cannot run. Restoring puts a file back where it was found.", "Body", brush: "Ink2");
        sub.Margin = new Thickness(24, 0, 24, 12);

        _grid = new ListGridA("item", "Quarantine is empty.",
            "Ctrl/Shift+click selects several · Enter opens · Delete removes permanently",
            m => J.Str(m, "id"),
            new[]
            {
                new ListGridA.Col("Date", 138, -1, m => J.Str(m, "quarantined_at") is { Length: > 0 } q ? q : J.Str(m, "id"),
                    m => { var t = Ui.T(Fmt.Short(m["quarantined_at"]), wrap: false, brush: "Ink2"); return Ui.Even(t); }),
                new ListGridA.Col("Risk", 100, -1, m => Fmt.Rank(J.Str(m, "level")) * 1000 + (J.Num(m, "score") ?? 0), m => Ui.Risk(J.Str(m, "level"))),
                new ListGridA.Col("Name", null, 1, m => J.Str(m, "name"), m => Ui.Mid(J.Str(m, "name"))),
                new ListGridA.Col("Original location", null, 1, m => J.Str(m, "original_path"), m =>
                {
                    var t = Ui.Mid(Fmt.ParentOf(J.Str(m, "original_path")));
                    t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
                    return t;
                }, Star: 0.9),
            }, sortCol: 0, sortDir: -1);
        _grid.SelectionChanged += sel =>
        {
            QDetail(sel);
            _restore.IsEnabled = sel.Count > 0;
            _delete.IsEnabled = sel.Count > 0;
        };
        _grid.OnOpen = () => _detailScroll?.Focus();
        _grid.OnDelete = sel => _ = DeleteFlow(sel);

        (_detailScroll, _detail) = DetailA.Pane("Details");
        ListKeys.EscapeTo(_detailScroll, () => _grid.Row());
        var split = DetailA.Split(_grid, _detailScroll);

        var page = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        page.Children.Add(header);
        DockPanel.SetDock(sub, Dock.Top);
        page.Children.Add(sub);
        page.Children.Add(split);
        Content = page;
        QDetail(new List<JsonObject>());
        Ease.Changed += () => QDetail(_grid.Selected());
    }

    public override void Shown() => _ = S.RefreshQuarantine();

    public override void Render(HashSet<string> dirty)
    {
        if (!dirty.Contains("quarantine")) return;
        _grid.SetRows(S.QItems);
        var sel = _grid.Selected();
        _restore.IsEnabled = sel.Count > 0;
        _delete.IsEnabled = sel.Count > 0;
        QDetail(sel);
    }

    /// <summary>zoneFrom(): the HostUrl or ReferrerUrl line of the file's Zone.Identifier.</summary>
    static string ZoneFrom(string? zone)
    {
        var m = Regex.Match(zone ?? "", @"^(?:HostUrl|ReferrerUrl)=(.+)$", RegexOptions.Multiline);
        return m.Success ? m.Groups[1].Value.Trim() : "";
    }

    static string ReasonText(JsonNode? t) => t is JsonArray a ? (a.Count > 1 ? a[1]?.ToString() ?? "" : "") : t?.ToString() ?? "";

    void QDetail(List<JsonObject> sel)
    {
        var pane = _detail;
        using var keep = Ui.KeepKeyboard(pane, () => _grid.Row());
        pane.Children.Clear();
        if (sel.Count == 0)
        {
            if (S.QError != "") pane.Children.Add(Ui.P("Ellis could not read the quarantine folder: " + S.QError + " Your quarantined files are still there.", "High"));
            pane.Children.Add(DetailA.Empty(S.QItems.Count > 0 || S.QError != "" ? "Select an item to see why it was quarantined." : "Files you quarantine are kept here until you restore or delete them."));
            return;
        }
        if (sel.Count > 1)
        {
            var items = sel.ToList();
            pane.Children.Add(DetailA.Title(Fmt.Plural(sel.Count, "item") + " selected"));
            pane.Children.Add(DetailA.Btns(
                Ui.Btn("Restore " + Fmt.Num(sel.Count), () => _ = RestoreFlow(items), "BtnSmall"),
                Ui.Btn("Delete " + Fmt.Num(sel.Count) + " permanently", () => _ = DeleteFlow(items), "BtnDangerText")));
            pane.Children.Add(DetailA.MultiList(sel.Take(40).Select(m => (J.Str(m, "level"), J.Str(m, "name"), J.Str(m, "original_path")))));
            return;
        }
        var q = sel[0];
        pane.Children.Add(DetailA.Title(J.Str(q, "name")));
        pane.Children.Add(DetailA.Path(J.Str(q, "original_path")));
        double? score = J.Num(q, "score");
        pane.Children.Add(DetailA.Verdict(
            Ui.Risk(J.Str(q, "level"), J.Bool(q, "damaged") ? "Details lost" : J.Str(q, "level") == "unknown" ? "Unknown" : null),
            score != null && !Ease.Simple ? Quiet(Fmt.Num(score.Value) + " / 100") : null,
            string.IsNullOrEmpty(J.Str(q, "verdict")) ? null : J.Str(q, "verdict")));
        var sha = J.Str(q, "sha256");
        var look = Ui.Btn("Look up hash", () => Actions.LookupHash(sha), "BtnSmall");
        look.IsEnabled = !string.IsNullOrEmpty(sha);
        var acts = new List<UIElement>
        {
            Ui.Btn("Restore", () => _ = RestoreFlow(new List<JsonObject> { q }), "BtnSmall"),
            Ui.Btn("Delete permanently", () => _ = DeleteFlow(new List<JsonObject> { q }), "BtnDangerText"),
        };
        if (!Ease.Simple) { acts.Add(Actions.CopyButton("Copy SHA-256", sha, "BtnSmall")); acts.Add(look); }
        pane.Children.Add(DetailA.Btns(acts.ToArray()));
        var reasons = J.Arr(q, "reasons");
        if (reasons.Count > 0)
        {
            var list = new StackPanel();
            foreach (var t in reasons) list.Children.Add(Bullet(ReasonText(t)));
            pane.Children.Add(DetailA.Sec("Why it was quarantined", list));
        }
        var facts = DetailA.Facts(new (string, string, bool)[]
        {
            ("Quarantined", q["quarantined_at"] == null ? "" : Fmt.When(q["quarantined_at"]), false),
            ("Size", Fmt.Human(J.Num(q, "size")), false),
            ("Downloaded from", ZoneFrom(J.Str(q, "zone")), true),
            ("SHA-256", sha, true),
            ("ID", J.Str(q, "id"), true),
        }.Where(f => !Ease.Simple || f.Item1 is not ("SHA-256" or "ID")).ToArray());
        pane.Children.Add(DetailA.Sec("File", facts));
    }

    static TextBlock Quiet(string text)
    {
        var t = new TextBlock { Text = text, FontSize = 14 };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        return t;
    }

    static TextBlock Bullet(string text)
    {
        var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 1, 0, 3) };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        t.Inlines.Add(new Run("•  "));
        t.Inlines.Add(new Run(text));
        return t;
    }

    // ================================================================= restore / delete / open folder

    /// <summary>Windows asks before it opens a downloaded file, but only one that carries the download mark. A file from a
    /// USB drive, or unpacked by a program that drops the mark, has none, and nothing may be promised for it.</summary>
    static string SafeNote(List<JsonObject> items)
    {
        int marked = items.Count(m => Regex.IsMatch(J.Str(m, "zone"), @"^ZoneId\s*=\s*[34]\s*$", RegexOptions.Multiline));
        if (items.Count == 1)
            return "Only restore it if you are sure it is safe; " + (marked == 1 ? "Windows will still treat it as downloaded."
                : "Windows will not warn about it as a download, because it had no download mark.");
        return "Only restore them if you are sure they are safe; " + (marked == items.Count ? "Windows will still treat them as downloaded."
            : marked == 0 ? "Windows will not warn about them as downloads, because they had no download mark."
            : "Windows may not warn about all of them, because some had no download mark.");
    }

    Task RestoreFlow(List<JsonObject> items) => OneClick.Alone("quarantine", () => RestoreNow(items));

    async Task RestoreNow(List<JsonObject> items)
    {
        if (items == null || items.Count == 0) return;
        var risky = items.Where(m => Fmt.Rank(J.Str(m, "level")) >= 4).ToList();
        if (risky.Count > 0)
        {
            var body = new List<object?>();
            var r0 = risky[0];
            body.Add(Ui.P(risky.Count == 1
                ? "Ellis rated this file " + Fmt.Label(J.Str(r0, "level")) + (!Ease.Simple && J.Num(r0, "score") is double sc ? " (" + Fmt.Num(sc) + "/100)" : "") + "."
                : Fmt.Plural(risky.Count, "file") + " were rated High or Critical.", "High"));
            foreach (var m in risky.Take(4))
            {
                if (risky.Count > 1)
                {
                    var line = new DockPanel { Margin = new Thickness(0, 4, 0, 4) };
                    var rk = Ui.Risk(J.Str(m, "level"));
                    rk.Margin = new Thickness(0, 0, 8, 0);
                    line.Children.Add(rk);
                    line.Children.Add(Ui.T(J.Str(m, "name"), "Body", wrap: false, weight: FontWeights.SemiBold));
                    body.Add(line);
                }
                var rs = J.Arr(m, "reasons").Take(5).ToList();
                if (rs.Count > 0)
                {
                    var ul = new StackPanel { Margin = new Thickness(8, 0, 0, 8) };
                    foreach (var t in rs) ul.Children.Add(Bullet(ReasonText(t)));
                    body.Add(ul);
                }
            }
            if (risky.Count > 4) body.Add("and " + Fmt.Num(risky.Count - 4) + " more.");
            var last = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 0, 0, 8) };
            last.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            last.Inlines.Add(new Run(items.Count == 1 ? "It goes back to " : "They go back to their original folders, e.g. "));
            last.Inlines.Add(new Run(Fmt.ParentOf(J.Str(items[0], "original_path"))) { FontFamily = Ui.Mono, FontSize = 12 });
            last.Inlines.Add(new Run(". " + SafeNote(items)));
            body.Add(last);
            var ok = await Ui.Confirm(items.Count == 1 ? "Restore " + J.Str(items[0], "name") + "?" : "Restore " + Fmt.Plural(items.Count, "item") + "?",
                body, "Restore anyway", danger: true, focusCancel: true);
            if (!ok) return;
        }
        foreach (var m in items)
        {
            var r = await S.Call("quarantine_restore", m["id"]?.DeepClone());
            if (J.IsOk(r))
            {
                S.Notice("low", "Restored " + J.Str(m, "name") + (string.IsNullOrEmpty(J.Str(r, "dest")) ? "" : " to " + J.Str(r, "dest")) + ".");
                Actions.MarkRestored(J.Str(r, "dest"), J.Str(m, "sha256"));
            }
            else if (J.Str(r, "error") != "cancelled") S.Notice("high", "Could not restore " + J.Str(m, "name") + ": " + J.ErrText(r));
        }
        _grid.Clear();
        await Task.WhenAll(S.RefreshQuarantine(), S.RefreshState());
    }

    Task DeleteFlow(List<JsonObject> items) => OneClick.Alone("quarantine", () => DeleteNow(items));

    async Task DeleteNow(List<JsonObject> items)
    {
        if (items == null || items.Count == 0) return;
        bool one = items.Count == 1;
        var ok = await Ui.Confirm(
            one ? "Delete " + J.Str(items[0], "name") + " permanently?" : "Delete " + Fmt.Plural(items.Count, "item") + " permanently?",
            new object[]
            {
                Ui.P("This cannot be undone.", "High"),
                Ui.P((one ? "The file is" : "The files are") + " erased from quarantine and cannot be restored afterwards.", "Ink"),
                Ui.NameList(items.Select(m => (J.Str(m, "name"), (string?)J.Str(m, "level"), (string?)J.Str(m, "original_path")))),
            },
            "Delete permanently", danger: true, focusCancel: true);
        if (!ok) return;
        int n = 0;
        foreach (var m in items)
        {
            var r = await S.Call("quarantine_delete", m["id"]?.DeepClone());
            if (J.IsOk(r)) n++;
            else S.Notice("high", "Could not delete " + J.Str(m, "name") + ": " + J.ErrText(r));
        }
        if (n > 0) S.Notice("low", "Deleted " + Fmt.Plural(n, "item") + " permanently.");
        _grid.Clear();
        await Task.WhenAll(S.RefreshQuarantine(), S.RefreshState());
    }

    /// <summary>openFolder(): 'quarantine' here, 'hardening' on Harden Windows.</summary>
    internal static async void OpenFolder(string which)
    {
        var r = await Store.I.Call("open_folder", which);
        if (J.IsErr(r)) Store.I.Notice("medium", "Could not open the folder: " + J.ErrText(r));
    }
}
