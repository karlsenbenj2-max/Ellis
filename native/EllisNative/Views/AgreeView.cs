// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;

namespace Ellis.Views;

/// <summary>"Read this before you use Ellis" (index.html #agree; app.js agreeSay/showAgree). Shown over everything until this
/// terms version is confirmed on this PC.</summary>
public sealed class AgreeView : UserControl
{
    readonly Action _done;
    readonly TextBlock _err;
    readonly CheckBox _tick;
    readonly Button _yes, _no;
    readonly TextBlock _h;

    static readonly string[] Rules =
    {
        "Your legal rights come first. Nothing here takes away a right that the law does not let anyone take away, such as your rights under the Australian Consumer Law, or your rights under the GPL licence. Every point below is subject to this one.",
        "Ellis does not catch everything, and it can be wrong. Its ratings are automated opinions. It does not replace your antivirus: keep that switched on, and keep backups of anything that matters to you.",
        "On Windows, Ellis does two things without asking you each time. It moves a file into quarantine when it is rated Critical and reported as malware; you can restore it. And its Gatekeeper pauses programs that start from outside Windows and Program Files for up to 3 seconds while it checks them. One that looks risky stays paused until you choose Allow or Block. Block closes it, so unsaved work in it is lost. Gatekeeper cannot pause every program or check each one in time. You can switch both off.",
        "Everything else is your choice. Quarantining, deleting, stopping or blocking the wrong thing, or changing Windows settings, can stop a program or part of Windows from working. Most of it can be undone. Deleting cannot.",
        "Ellis is free, made by a volunteer, and given as it is, with no promise that it works or suits you. Subject to point 1, the authors do not accept responsibility for loss or damage from using it, such as lost files, missed malware or a computer that stops working, even if a mistake in Ellis caused it. If you do not want to take that risk, do not use Ellis.",
        "Use Ellis only on a computer you own or are allowed to manage. It keeps a record on that computer of programs that start, commands that look suspicious and the extensions in your browsers. If other people use the computer, tell them. Never use it to watch anyone.",
        "Online checks are off until you turn them on. The services behind them have their own terms, and some are not for use at work.",
        "Use Ellis lawfully, and never to harm other people or their computers.",
        "The full Terms of Use say all of this in more detail.",
    };

    public AgreeView(Action done)
    {
        _done = done;
        SetResourceReference(BackgroundProperty, "Ground");
        Focusable = false;

        // top: the mark and "Before you start"
        var top = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 20) };
        top.Children.Add(new Mark { Width = 40, Height = 40, Margin = new Thickness(0, 0, 16, 0) });
        top.Children.Add(WelcomeView.StepText("Before you start"));

        var page = new StackPanel { Margin = new Thickness(0, 0, 0, 32) };
        _h = WelcomeView.H1("Read this before you use Ellis");
        page.Children.Add(_h);
        page.Children.Add(WelcomeView.Lede("What Ellis does to your computer, what can go wrong, and what its makers do not take responsibility for. Until you confirm, Ellis does nothing."));

        var rules = new Grid { MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 20) };
        rules.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(26) });
        rules.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        for (int i = 0; i < Rules.Length; i++)
        {
            rules.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var n = new TextBlock { Text = (i + 1) + ".", FontSize = 14, LineHeight = 20, Margin = new Thickness(0, 0, 0, 10) };
            n.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Grid.SetRow(n, i); rules.Children.Add(n);
            var t = new TextBlock { Text = Rules[i], FontSize = 14, LineHeight = 20, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            Grid.SetRow(t, i); Grid.SetColumn(t, 1); rules.Children.Add(t);
        }
        page.Children.Add(rules);

        var doc = Ui.Link("Read the full Terms of Use", () => _ = S.Call("open_doc", "terms"));
        doc.HorizontalAlignment = HorizontalAlignment.Left;
        page.Children.Add(doc);

        _err = new TextBlock { FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 14, 0, 0), Visibility = Visibility.Collapsed, FontSize = 14 };
        _err.SetResourceReference(TextBlock.ForegroundProperty, "Critical");
        Ui.Live(_err, urgent: true);
        page.Children.Add(_err);

        _tick = new CheckBox { Content = new TextBlock { Text = "I have read this. The computer is mine or I am allowed to manage it, and I want to use Ellis, including what point 3 says it does by itself.", FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap } };
        var tickBox = new Border { BorderThickness = new Thickness(1), Padding = new Thickness(16, 12, 16, 12), Margin = new Thickness(0, 18, 0, 0), MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Child = _tick };
        tickBox.SetResourceReference(Border.BorderBrushProperty, "Rim");
        tickBox.SetResourceReference(Border.BackgroundProperty, "Surface");
        tickBox.SetResourceReference(Border.CornerRadiusProperty, "RCard");
        tickBox.MouseLeftButtonUp += (_, e) => { if (e.OriginalSource == tickBox) _tick.IsChecked = _tick.IsChecked != true; };
        page.Children.Add(tickBox);

        // nav
        _no = Ui.Btn("Close Ellis", Decline);
        _yes = Ui.Btn("Continue", Agree, "BtnBig");
        _yes.IsEnabled = false;
        _tick.Checked += (_, _) => _yes.IsEnabled = true;
        _tick.Unchecked += (_, _) => _yes.IsEnabled = false;

        Content = WelcomeView.Frame(top, page, WelcomeView.Nav(_no, null, _yes), out _);
        Loaded += (_, _) => Dispatcher.BeginInvoke(() => _h.Focus());
    }

    static Store S => Store.I;

    void Say(string text)
    {
        _err.Text = text;
        _err.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
        Ui.Announce(_err);              // also when a second try fails with the same words
    }

    async void Agree()
    {
        if (_tick.IsChecked != true) return;
        _yes.IsEnabled = false;
        var r = await S.Call("agree_rules");
        if (J.IsErr(r))
        {
            Say("Could not save your answer: " + J.ErrText(r) + ". Please try again.");
            _yes.IsEnabled = true;
            return;
        }
        if (S.State != null) S.State["rules_agreed"] = true;
        _done();
    }

    async void Decline()
    {
        _no.IsEnabled = false;
        await S.Call("decline_rules");
        ((MainWindow)Application.Current.MainWindow).QuitAll();
    }
}
