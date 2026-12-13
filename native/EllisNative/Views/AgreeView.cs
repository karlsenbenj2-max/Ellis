// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;

namespace Ellis.Views;

/// <summary>"Do you agree to these rules?" (index.html #agree; app.js agreeSay/showAgree). Shown over everything
/// until this terms version is agreed on this PC.</summary>
public sealed class AgreeView : UserControl
{
    readonly Action _done;
    readonly TextBlock _err;
    readonly CheckBox _tick;
    readonly Button _yes, _no;
    readonly TextBlock _h;

    static readonly string[] Rules =
    {
        "Ellis is free and comes with no warranty. It is given \"as is\".",
        "You use Ellis at your own risk. To the extent the law allows, the authors are not responsible for any damage to your device, loss of data or other loss that comes from using it.",
        "You are responsible for the choices you make in Ellis, such as what you quarantine, delete, stop or change, and for keeping backups of anything that matters to you.",
        "You use Ellis only on computers you own or are allowed to manage.",
        "Ratings are automated opinions and can be wrong. Ellis does not replace your antivirus: keep it switched on.",
        "If you turn on online checks, you follow the terms of those services.",
        "You use Ellis lawfully: not to harm other people or their computers, and not where export or sanctions laws forbid it.",
        "Nothing in these rules takes away rights you have under consumer law that cannot be excluded, or under the GPL licence.",
        "The full Terms of Use (TERMS) apply. By agreeing, you confirm you have read them.",
    };

    public AgreeView(Action done)
    {
        _done = done;
        SetResourceReference(BackgroundProperty, "Paper");
        Focusable = false;

        // top: the mark and "Before you start"
        var top = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 20) };
        top.Children.Add(new Mark { Width = 52, Height = 52, Margin = new Thickness(0, 0, 16, 0) });
        top.Children.Add(WelcomeView.StepText("Before you start"));

        var page = new StackPanel { Margin = new Thickness(0, 0, 0, 32) };
        _h = WelcomeView.H1("Do you agree to these rules?");
        page.Children.Add(_h);
        page.Children.Add(WelcomeView.Lede("Please read these rules. Ellis only starts once you agree to them."));

        var rules = new Grid { MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 20) };
        rules.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(26) });
        rules.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        for (int i = 0; i < Rules.Length; i++)
        {
            rules.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var n = new TextBlock { Text = (i + 1) + ".", FontFamily = Ui.Mono, FontWeight = FontWeights.SemiBold, FontSize = 15, Margin = new Thickness(0, 0, 0, 10) };
            n.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
            Grid.SetRow(n, i); rules.Children.Add(n);
            var t = new TextBlock { Text = Rules[i], FontSize = 15, LineHeight = 22, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
            t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            Grid.SetRow(t, i); Grid.SetColumn(t, 1); rules.Children.Add(t);
        }
        page.Children.Add(rules);

        var doc = Ui.Link("Read the full Terms of Use", () => _ = S.Call("open_doc", "terms"));
        doc.HorizontalAlignment = HorizontalAlignment.Left;
        page.Children.Add(doc);

        _err = new TextBlock { FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 14, 0, 0), Visibility = Visibility.Collapsed, FontSize = 13.5 };
        _err.SetResourceReference(TextBlock.ForegroundProperty, "Rust");
        System.Windows.Automation.AutomationProperties.SetLiveSetting(_err, System.Windows.Automation.AutomationLiveSetting.Assertive);
        page.Children.Add(_err);

        _tick = new CheckBox { Content = new TextBlock { Text = "I have read and agree to these rules and the Terms of Use", FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap } };
        var tickBox = new Border { BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(14, 12, 14, 12), Margin = new Thickness(0, 18, 0, 0), MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left, Child = _tick };
        tickBox.SetResourceReference(Border.BorderBrushProperty, "Line");
        tickBox.MouseLeftButtonUp += (_, e) => { if (e.OriginalSource == tickBox) _tick.IsChecked = _tick.IsChecked != true; };
        page.Children.Add(tickBox);

        // nav
        _no = Ui.Btn("I don't agree, close Ellis", Decline);
        _yes = Ui.Btn("I agree", Agree, "BtnBig");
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
    }

    async void Agree()
    {
        if (_tick.IsChecked != true) return;
        _yes.IsEnabled = false;
        var r = await S.Call("agree_rules");
        if (J.IsErr(r))
        {
            Say("Could not save your agreement: " + J.ErrText(r) + ". Please try again.");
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
