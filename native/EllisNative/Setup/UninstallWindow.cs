// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

using System.Text;

namespace Ellis.Setup;

/// <summary>installer/wizard/uninstall.html and uninstall.js, natively: confirm, remove, done.</summary>
public sealed class UninstallWindow : WizardShell
{
    static readonly string[] Labels = { "Confirm", "Remove", "Done" };
    readonly Uninstaller _un;
    readonly Dictionary<string, FrameworkElement> _views = new();
    string _page = "confirm";
    readonly CheckBox _oData, _oQuar, _oHard;
    readonly StackPanel _tasks = new() { Margin = new Thickness(0, 14, 0, 0) };
    readonly StackPanel _summary = new() { Margin = new Thickness(0, 10, 0, 0) };
    readonly TextBlock _errText = Ui.T("", size: 13.5), _errLog = Ui.T("", size: 12.5, brush: "Ink3");
    readonly DispatcherTimer _poll = new() { Interval = TimeSpan.FromMilliseconds(150) };
    readonly JsonObject? _hard;

    public UninstallWindow(Uninstaller un, JsonObject? hard) : base("Uninstall Ellis", "Ellis Uninstall", 760, 560, "Only files Ellis put on this PC are removed. Anything else in its folder is left alone.")
    {
        _un = un;
        _hard = hard;
        var dd = Inst.DataDirPath;
        int qn = Uninstaller.QuarantineCount();
        int running = Inst.FindRunning(un.Folder).Count;

        var c = new StackPanel();
        c.Children.Add(H1("Remove Ellis"));
        c.Children.Add(Lede($"This removes the program from {un.Folder}, its shortcuts, its start-with-Windows entry and the hidden tripwire files it placed in your folders."));
        _oData = Option("Also delete my Ellis data (settings, logs, versions saved by Rewind)", $"Stored in {dd}. Keep it if you might reinstall.", false);
        _oQuar = Option("Also delete quarantined files" + (qn > 0 ? $" ({qn})" : ""), "They are scrambled so they can't run, so keeping them is harmless. Deleting them can't be undone.", false);
        _oHard = Option("Undo the Windows hardening first", "Windows will ask for permission. Restart the PC afterwards to finish.", false);
        if (Directory.Exists(dd)) c.Children.Add(_oData);
        if (qn > 0) c.Children.Add(_oQuar);
        if (hard != null)
        {
            var t = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 13 };
            bool unknown = J.Bool(hard, "unknown");
            t.Inlines.Add(new System.Windows.Documents.Bold(new System.Windows.Documents.Run(unknown ? "Windows hardening could not be checked. " : "Windows hardening stays in place. ")));
            t.Inlines.Add(unknown ? "If you used the Harden Windows page, undo it there before you remove Ellis: removing Ellis does not change those settings back."
                : "Ellis changed some Windows settings when you asked it to. Removing Ellis does not change them back. Your earlier settings stay saved in Windows, so you can also undo it later by installing Ellis again.");
            c.Children.Add(Msg("warn", t));
            if (J.Bool(hard, "script")) { _oHard.Margin = new Thickness(0, 12, 0, 0); c.Children.Add(_oHard); }
        }
        if (running > 0) c.Children.Add(Msg("note", Ui.T("Ellis is running. Uninstall will close it first.", size: 13)));
        _views["confirm"] = c;

        var r = new StackPanel();
        r.Children.Add(H1("Removing Ellis"));
        r.Children.Add(Lede("This takes a few seconds."));
        r.Children.Add(_tasks);
        _views["remove"] = r;

        var d = new StackPanel();
        d.Children.Add(H1("Ellis has been removed"));
        d.Children.Add(Lede("Thanks for trying it."));
        d.Children.Add(_summary);
        _views["done"] = d;

        var e = new StackPanel();
        e.Children.Add(H1("Uninstall couldn't finish"));
        _errText.Margin = new Thickness(0, 8, 0, 10);
        e.Children.Add(_errText);
        e.Children.Add(Ui.T("A log of what happened is in", size: 12.5, brush: "Ink2"));
        e.Children.Add(_errLog);
        _views["error"] = e;

        _poll.Tick += (_, _) => Poll();
        Loaded += async (_, _) =>
        {
            Show("confirm");
#if DEBUG
            await SnapPages(new (string, Action)[]
            {
                ("un-1-confirm", () => Show("confirm")),
                ("un-2-remove", () => { Show("remove"); RenderTasks(_tasks, new[] { new TaskItem { Label = "Close Ellis", State = "ok" }, new TaskItem { Label = "Remove start-with-Windows entry", State = "run" }, new TaskItem { Label = "Remove program files" } }); }),
                ("un-3-done", () => { _summary.Children.Clear(); _summary.Children.Add(Facts(("Program", @"Removed from C:\Users\you\AppData\Local\Programs\Ellis"), ("Your data", @"Kept in C:\Users\you\AppData\Local\Ellis"))); Show("done"); }),
            });
#endif
        };
    }

    void Show(string name)
    {
        _page = name;
        Page.Content = _views[name];
        int idx = name switch { "confirm" => 0, "remove" => 1, _ => 2 };
        SetSteps(Labels, idx, name == "done" ? 3 : idx);
        BackBtn.Visibility = Visibility.Collapsed;
        NextBtn.Content = name == "confirm" ? "Uninstall" : "Close";
        NextBtn.Style = Ui.S(name == "confirm" ? "BtnDanger" : "BtnPrimary");
        NextBtn.IsEnabled = name != "remove";
        CancelBtn.Visibility = name == "confirm" ? Visibility.Visible : Visibility.Collapsed;
        Buddy.Clip = name == "remove" ? "scan" : name == "done" ? "focus" : "still";
        NextBtn.Focus();
    }

    protected override void OnNext()
    {
        if (!NextBtn.IsEnabled) return;
        if (_page != "confirm") { Close(); return; }
        bool data = _oData.IsChecked == true && _oData.Parent != null, quar = _oQuar.IsChecked == true && _oQuar.Parent != null;
        bool hard = _oHard.IsChecked == true && _oHard.Parent != null;
        Show("remove");
        Busy = true;
        _ = Task.Run(() => _un.Run(data, quar, hard, _hard));
        _poll.Start();
    }

    protected override void OnCancel() { if (_page == "confirm") Close(); }

    void Poll()
    {
        var p = _un.Snapshot();
        RenderTasks(_tasks, p.Tasks);
        if (p.State == "done")
        {
            _poll.Stop();
            Busy = false;
            _summary.Children.Clear();
            var g = Facts(p.Summary.ToArray());
            _summary.Children.Add(g);
            Show("done");
        }
        else if (p.State == "error")
        {
            _poll.Stop();
            Busy = false;
            _errText.Text = p.Error;
            _errLog.Text = Inst.LogPath;
            Show("error");
        }
    }

    public bool Succeeded => _un.Snapshot().State is "done" or "idle";
}
