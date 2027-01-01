// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;

namespace Ellis.Views;

/// <summary>
/// Blocked programs: what Gatekeeper has paused and is waiting for an answer about, what the user blocked (with the
/// reasons, and Unblock), and what the user allowed (with "Ask again"). The data is gate_status; every answer that
/// lowers protection is confirmed by the engine in a Windows box of its own.
/// </summary>
public sealed class BlockedView : ViewBase
{
    public override string Key => "blocked";

    readonly StackPanel _body = new() { Margin = new Thickness(24, 0, 24, 24) };

    readonly Button _refresh;

    public BlockedView()
    {
        var header = Header("Blocked programs", null, _refresh = Ui.Btn("Refresh", () => _ = S.RefreshGate()));
        var page = new DockPanel();
        var top = Wide(header);
        DockPanel.SetDock(top, Dock.Top);
        page.Children.Add(top);
        page.Children.Add(Scroller(Wide(_body)));
        Content = page;
    }

    public override void Shown() => _ = S.RefreshGate();

    public override void Render(HashSet<string> dirty)
    {
        if (!dirty.Contains("blocked")) return;
        var r = S.Gate;
        using var keep = Ui.KeepKeyboard(_body, () => _refresh);          // (drawn again with every program that Gatekeeper looks at)
        _body.Children.Clear();
        if (r == null) { _body.Children.Add(Ui.P("Not checked yet.")); return; }

        var held = J.Arr(r, "held").OfType<JsonObject>().ToList();
        var locked = J.Arr(r, "locked").OfType<JsonObject>().ToList();
        var allowed = J.Arr(r, "allowed").OfType<JsonObject>().ToList();
        var mode = J.Str(r, "mode");

        string state =
            mode == "off" ? "Gatekeeper is off: programs are not paused. You can turn it on in Settings."
            : !J.Bool(r, "realtime_on") ? "Real-time protection is off, so Gatekeeper is not running and nothing is paused."
            : !J.Bool(r, "programs_watch") ? "The watch on programs that start is off, so Gatekeeper is not running."
            : mode == "block" ? "Gatekeeper is on. A program that starts from a folder outside Windows and Program Files is paused for up to 3 seconds while it is scanned. If it is rated High or Critical, or can't be checked, it stays paused and Ellis asks you: Allow or Block. If the scan takes longer, the program goes on and is paused again only if the finished scan finds it risky."
            : "Gatekeeper is in Watch only: it pauses nothing and writes in the log file what it would have done. Choose \"Pause and ask\" in Settings to turn it on.";
        _body.Children.Add(Ui.P(Ease.Plain(state)));
        if (J.Str(r, "error") is { Length: > 0 } err) _body.Children.Add(Ui.P(Ease.Plain("Gatekeeper has a problem: ") + err, "High"));

        var caution = Ui.P("Ellis could be completely wrong about any of these programs. It judges by patterns that malware often has; it does not know the program, and safe programs sometimes look the same. If you know where a program came from and trust it, allow or unblock it.", "Ink");
        caution.Margin = new Thickness(0);
        caution.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        if (held.Count + locked.Count > 0) _body.Children.Add(new Border { Style = Ui.S("Callout"), Margin = new Thickness(0, 6, 0, 0), Child = caution });

        _body.Children.Add(Ui.HSec("Paused, waiting for your answer"));
        if (held.Count == 0) _body.Children.Add(Ui.P("Nothing is paused."));
        foreach (var p in held)
        {
            var pid = p["pid"]?.DeepClone();
            var name = J.Str(p, "name");
            _body.Children.Add(Card(p, "Paused " + Fmt.When(p["since"]),
                "Why Ellis paused it",
                Ui.Btn("Allow…", () => Act("gate_release", pid?.DeepClone(), name + (J.Str(p, "sha256") != "" ? " continues. Ellis will not pause it again."
                    : " continues. Ellis will not pause it again until real-time protection is next started.")), "BtnSmall"),
                Ui.Btn("Block", () => Act("gate_end", pid?.DeepClone(), name + " was closed and is blocked."), "BtnSmall")));
        }

        _body.Children.Add(Ui.HSec("Blocked"));
        if (locked.Count == 0) _body.Children.Add(Ui.P("No program is blocked. A program gets here only when you choose Block."));
        else _body.Children.Add(Ui.P("Windows refuses to start these files (\"Access is denied\"). They are not deleted or moved. If one was not harmful, unblock it."));
        foreach (var f in locked)
        {
            var path = J.Str(f, "path");
            var name = J.Str(f, "name") is { Length: > 0 } n ? n : Fmt.BaseOf(path);
            _body.Children.Add(Card(f, "Blocked " + Fmt.When(f["at"]),
                "Why it was blocked",
                Ui.Btn(J.Bool(f, "missing") ? "Take off the list…" : "Unblock…", () => Act("gate_unlock", JsonValue.Create(path),
                    name + " can be started again.", name + " was taken off the list. Windows still refuses to start that file."), "BtnSmall")));
        }

        _body.Children.Add(Ui.HSec("Allowed by you"));
        if (allowed.Count == 0) _body.Children.Add(Ui.P("You have not allowed any program Ellis paused."));
        else _body.Children.Add(Ui.P("Ellis does not pause these programs. \"Ask again\" takes one off this list."));
        foreach (var a in allowed)
        {
            var sha = J.Str(a, "sha256");
            var name = J.Str(a, "name");
            _body.Children.Add(Card(a, "Allowed " + Fmt.When(a["at"]),
                "Why Ellis had paused it",
                Ui.Btn("Ask again", () => Act("gate_disallow", JsonValue.Create(sha), "Ellis will ask about " + name + " again."), "BtnSmall")));
        }
    }

    /// <summary>forgotten: said instead of "done" when the engine only took a file it cannot reach off the list.</summary>
    void Act(string method, JsonNode? arg, string done, string? forgotten = null) => _ = OneClick.Alone("gate", () => ActNow(method, arg, done, forgotten));

    async Task ActNow(string method, JsonNode? arg, string done, string? forgotten)
    {
        var res = await S.Call(method, arg);
        if (J.IsOk(res)) S.Notice("info", forgotten != null && J.Bool(res, "forgotten") ? forgotten : done);
        else if (J.Str(res, "error") != "cancelled") S.Notice("medium", J.ErrText(res));
        await S.RefreshGate();
    }

    /// <summary>One program: name, rating, path, when, the reasons, and its buttons.</summary>
    static FrameworkElement Card(JsonObject m, string when, string whyHeading, params UIElement[] buttons)
    {
        var path = J.Str(m, "path");
        var sp = new StackPanel();
        var top = new DockPanel { LastChildFill = true };
        var btns = new WrapPanel { VerticalAlignment = VerticalAlignment.Top };
        foreach (var b in buttons)
        {
            if (b is FrameworkElement fe) fe.Margin = new Thickness(8, 0, 0, 0);
            System.Windows.Automation.AutomationProperties.SetHelpText(b, path != "" ? path : J.Str(m, "name"));        // (which of them)
            btns.Children.Add(b);
        }
        DockPanel.SetDock(btns, Dock.Right);
        top.Children.Add(btns);
        var head = new WrapPanel();
        var name = Ui.T(J.Str(m, "name") is { Length: > 0 } n ? n : Fmt.BaseOf(path), "Body", wrap: false, weight: FontWeights.SemiBold);
        name.Margin = new Thickness(0, 0, 10, 0);
        name.VerticalAlignment = VerticalAlignment.Center;
        name.ToolTip = name.Text;
        head.Children.Add(name);
        if (J.Str(m, "level") is { Length: > 0 } lv) head.Children.Add(Ui.Risk(lv));
        top.Children.Add(head);
        sp.Children.Add(top);

        var p = Ui.Mid(path, mono: true);
        p.ToolTip = path;
        p.Margin = new Thickness(0, 4, 0, 0);
        p.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
        sp.Children.Add(p);
        var verdict = J.Str(m, "verdict");
        var line = Ui.T((verdict != "" ? "Rated " + verdict + " · " : "") + when
            + (J.Bool(m, "missing") ? " · not found there now: it was moved, or is on a drive that is not connected" : ""), null, 12, "Ink2");
        line.Margin = new Thickness(0, 2, 0, 0);
        sp.Children.Add(line);

        var reasons = J.Arr(m, "reasons").Select(t => t?.ToString() ?? "").Where(t => t != "").ToList();
        if (reasons.Count > 0)
        {
            var h = Ui.T(whyHeading, null, 12, "Ink2", weight: FontWeights.SemiBold);
            h.Margin = new Thickness(0, 8, 0, 2);
            sp.Children.Add(h);
            foreach (var t in reasons)
            {
                var b = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14, Margin = new Thickness(0, 1, 0, 2) };
                b.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
                b.Inlines.Add(new Run("•  "));
                b.Inlines.Add(new Run(t));
                sp.Children.Add(b);
            }
        }
        return Ui.Card(sp, margin: new Thickness(0, 6, 0, 6));
    }
}
