// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;

namespace Ellis.Core;

/// <summary>Small builders for code-made UI, the native counterpart of app.js's h() helpers.</summary>
public static class Ui
{
    public static Style S(string key) => (Style)Application.Current.Resources[key];
    public static FontFamily Mono => (FontFamily)Application.Current.Resources["FMono"];

    public static TextBlock T(string text, string? style = null, double? size = null, string? brush = null, bool wrap = true, FontWeight? weight = null)
    {
        var t = new TextBlock { Text = text ?? "" };
        if (style != null) t.Style = S(style);
        if (size != null) t.FontSize = size.Value;
        if (style == null && wrap) { if (size is null or 14) t.LineHeight = 22; else if (size == 12) t.LineHeight = 18; }       // (as the styles Body and Hint)
        if (brush != null) t.SetResourceReference(TextBlock.ForegroundProperty, brush);
        else if (style == null) t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        t.TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap;
        if (!wrap) { t.TextTrimming = TextTrimming.CharacterEllipsis; t.MouseEnter += WholeText; }
        if (weight != null) t.FontWeight = weight.Value;
        return t;
    }

    /// <summary>A line that is cut off at its end shows all of it under the mouse, unless it has a tooltip of its own.</summary>
    static void WholeText(object o, System.Windows.Input.MouseEventArgs e)
    {
        var t = (TextBlock)o;
        if (t.ToolTip is not (null or WholeTip)) return;
        var full = new TextBlock { Text = t.Text, FontFamily = t.FontFamily, FontSize = t.FontSize, FontWeight = t.FontWeight, FontStyle = t.FontStyle };
        full.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
        t.ToolTip = full.DesiredSize.Width > t.ActualWidth + 1 ? new WholeTip { Content = t.Text, Style = Application.Current.TryFindResource(typeof(ToolTip)) as Style } : null;
    }
    sealed class WholeTip : ToolTip { }

    /// <summary>Marks a line that screen readers should read out when it changes. That alone is silent in WPF: the change
    /// itself is told by <see cref="Say"/> or <see cref="Announce"/>.</summary>
    public static void Live(TextBlock t, bool urgent = false) =>
        AutomationProperties.SetLiveSetting(t, urgent ? AutomationLiveSetting.Assertive : AutomationLiveSetting.Polite);

    /// <summary>Changes the text of a Live line and has it read out, if it is really another text.</summary>
    public static void Say(TextBlock t, string text)
    {
        if (t.Text == text) return;
        t.Text = text;
        Announce(t);
    }

    /// <summary>The words of a line, also of one put together from several pieces (its Text stays empty).</summary>
    public static string Words(TextBlock t) => new System.Windows.Documents.TextRange(t.ContentStart, t.ContentEnd).Text.Trim();

    /// <summary>Has a screen reader read a Live line out now. It waits for the layout, because a line that was just added
    /// or made visible has no place in the window before that. A line on a page that is not open says nothing.</summary>
    public static void Announce(FrameworkElement t)
    {
        if (t is TextBlock b && Words(b) == "" || !AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged)) return;
        t.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, () =>
        {
            if (t.IsVisible) UIElementAutomationPeer.CreatePeerForElement(t)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        });
    }

    /// <summary>The heading of a part of a page.</summary>
    public static FrameworkElement HSec(string text, Thickness? margin = null)
    {
        var t = T(text, "HSec", wrap: false);
        t.Margin = margin ?? new Thickness(0, 32, 0, 12);
        return t;
    }

    /// <summary>A sign from Windows' own icon font.</summary>
    public static TextBlock Icon(string sign, double size = 16, string brush = "Ink2")
    {
        var t = new Sign { Text = sign, FontFamily = (FontFamily)Application.Current.Resources["FIcon"], FontSize = size, FontWeight = FontWeights.Normal, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, brush);
        return t;
    }

    /// <summary>Digits of one width, so that numbers under one another line up and a counter does not wobble.</summary>
    public static TextBlock Even(TextBlock t) { Typography.SetNumeralAlignment(t, FontNumeralAlignment.Tabular); return t; }

    /// <summary>A rounded box on the page. Lists go in without padding, their rows bring their own.</summary>
    public static Border Card(UIElement child, Thickness? padding = null, Thickness? margin = null) =>
        new Ellis.Controls.GlowCard { Style = S("Panel"), Child = child, Padding = padding ?? new Thickness(20), Margin = margin ?? default };

    /// <summary>One row of a list in a Card, with a line above it unless it is the first.</summary>
    public static Border CardRow(UIElement child, bool first)
    {
        var b = new Border { Child = child, Padding = new Thickness(16, 15, 16, 15), BorderThickness = new Thickness(0, first ? 0 : 1, 0, 0) };
        b.SetResourceReference(Border.BorderBrushProperty, "Line2");
        return b;
    }

    /// <summary>The line of a card as in Windows' Settings: a sign, a name with a small text under it, and at the right what belongs to it.</summary>
    public static Grid Line(UIElement? sign, string name, TextBlock? small, UIElement? right = null)
    {
        var words = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        words.Children.Add(T(name, "Body"));
        if (small != null) words.Children.Add(small);
        return Line(sign, words, right);
    }

    public static Grid Line(UIElement? sign, FrameworkElement words, UIElement? right = null)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = sign == null ? new GridLength(0) : new GridLength(36) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        if (sign != null)
        {
            if (sign is FrameworkElement s) { s.HorizontalAlignment = HorizontalAlignment.Left; s.VerticalAlignment = VerticalAlignment.Center; }
            g.Children.Add(sign);
        }
        words.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(words, 1); g.Children.Add(words);
        if (right != null)
        {
            if (right is FrameworkElement r) { r.Margin = new Thickness(16, 0, 0, 0); r.VerticalAlignment = VerticalAlignment.Center; }
            Grid.SetColumn(right, 2); g.Children.Add(right);
        }
        return g;
    }

    /// <summary>A line of a card that leads somewhere: all of it can be pressed, and an arrow at its end says so.</summary>
    public static Button LineButton(string sign, string name, TextBlock small, TextBlock? value, Action open)
    {
        var end = new StackPanel { Orientation = Orientation.Horizontal };
        if (value != null) { value.Margin = new Thickness(0, 0, 16, 0); value.VerticalAlignment = VerticalAlignment.Center; end.Children.Add(value); }
        end.Children.Add(Icon("\uE76C", 12));
        var b = new Button { Style = S("LineBtn"), Content = Line(Icon(sign, 20, "Ink"), name, small, end) };
        AutomationProperties.SetName(b, name);
        b.Click += (_, _) => open();
        return b;
    }

    /// <summary>A card of several lines, one under the other with a thin rule between them. A line that is hidden takes its rule along.</summary>
    public static Border Lines(params FrameworkElement[] lines)
    {
        var all = new StackPanel();
        for (int i = 0; i < lines.Length; i++)
        {
            var row = new Border { Child = lines[i], BorderThickness = new Thickness(0, i == 0 ? 0 : 1, 0, 0) };
            row.SetResourceReference(Border.BorderBrushProperty, "Line2");
            row.SetBinding(UIElement.VisibilityProperty, new System.Windows.Data.Binding(nameof(UIElement.Visibility)) { Source = lines[i] });
            all.Children.Add(row);
        }
        return Card(all, new Thickness(0));
    }

    /// <summary>The small corners of this look (the console has none).</summary>
    public static Border Small(Border b, string key = "RSmall") { b.SetResourceReference(Border.CornerRadiusProperty, key); return b; }

    /// <summary>A short word on a tint of its colour ("Installed", "Not run yet today"). key: Ok, Medium, High, Critical, Info or Rust.</summary>
    public static Border Pill(string text, string key)
    {
        var t = new TextBlock { Text = text, FontSize = 12, LineHeight = double.NaN, VerticalAlignment = VerticalAlignment.Center };
        t.SetResourceReference(TextBlock.ForegroundProperty, key);
        var b = Small(new Border { Padding = new Thickness(8, 2, 8, 3), Child = t, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center });
        b.SetResourceReference(Border.BackgroundProperty, key + "Soft");
        return b;
    }

    /// <summary>One of a row of tabs.</summary>
    public static RadioButton Tab(string label, string group, bool on)
    {
        var rb = new RadioButton { Style = S("Tab"), GroupName = group, IsChecked = on, Content = new TextBlock { Text = label } };
        AutomationProperties.SetName(rb, label);
        return rb;
    }

    /// <summary>The bar between a list and its details: a thin line that is easy to grab.</summary>
    public static GridSplitter Splitter()
    {
        var line = new FrameworkElementFactory(typeof(Border));
        line.SetValue(FrameworkElement.WidthProperty, 1.0);
        line.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Left);
        line.SetResourceReference(Border.BackgroundProperty, "Line");
        var grab = new FrameworkElementFactory(typeof(Border));
        grab.SetResourceReference(Border.BackgroundProperty, "Surface");
        grab.AppendChild(line);
        return new GridSplitter
        {
            Width = 6, HorizontalAlignment = HorizontalAlignment.Stretch, VerticalAlignment = VerticalAlignment.Stretch, ResizeBehavior = GridResizeBehavior.PreviousAndNext,
            Focusable = false, Template = new ControlTemplate(typeof(GridSplitter)) { VisualTree = grab },
        };
    }

    /// <summary>The sign of a level, filled, as Windows has it in its bars for messages.</summary>
    public static TextBlock LevelSign(string? level, double size = 16)
    {
        var l = Fmt.Lvl((level ?? "").ToLowerInvariant());
        return Icon(l switch { "critical" => "\uEB90", "high" or "medium" => "\uE814", "low" => "\uEC61", _ => "\uF167" }, size, Fmt.LevelKey(l));
    }

    /// <summary>riskEl(): a coloured dot and the name of the level.</summary>
    public static FrameworkElement Risk(string? level, string? label = null)
    {
        var name = (level ?? "").ToLowerInvariant();
        var l = Fmt.Lvl(name);
        var sp = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var dot = new Ellipse { Width = 8, Height = 8, Margin = new Thickness(0, 1, 8, 0), VerticalAlignment = VerticalAlignment.Center };
        dot.SetResourceReference(Shape.FillProperty, Fmt.LevelKey(l));
        sp.Children.Add(dot);
        var t = new TextBlock
        {
            Text = label ?? Fmt.Label(name), FontSize = 14,
            VerticalAlignment = VerticalAlignment.Center,
        };
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        sp.Children.Add(t);
        return sp;
    }

    public static Button Btn(string text, Action onClick, string style = "Btn", string? tip = null)
    {
        var b = new Button { Content = text, Style = S(style) };
        if (tip != null) b.ToolTip = tip;
        b.Click += (_, _) => onClick();
        WaitsWithKeyboard(b);
        return b;
    }

    /// <summary>A button is off while its work is under way, and Windows takes the keyboard away from it then. It gets it back when it is
    /// on again, unless the user has gone elsewhere meanwhile.</summary>
    static void WaitsWithKeyboard(Button b)
    {
        bool had = false;
        b.IsEnabledChanged += (_, _) =>
        {
            if (!b.IsEnabled) { had = b.IsKeyboardFocused; return; }
            if (had && (Keyboard.FocusedElement is not Control || Keyboard.FocusedElement is Window)) b.Focus();
            had = false;
        };
    }

    /// <summary>For a part of a page that is made anew: if the keyboard was in it, it goes to the same button of the new ones (by its
    /// name and help text), and otherwise to <paramref name="or"/>. Never to another button at the same place: with "Allow" or "Delete"
    /// a second press would then be about another file.</summary>
    public static IDisposable KeepKeyboard(Panel part, Func<UIElement?>? or = null) => new Keeper(part, or);

    sealed class Keeper : IDisposable
    {
        readonly Panel _part; readonly Func<UIElement?>? _or; readonly (Type, string, string)? _was;
        public Keeper(Panel part, Func<UIElement?>? or)
        {
            _part = part; _or = or;
            if (part.IsKeyboardFocusWithin && Keyboard.FocusedElement is Control c) _was = Who(c);
        }
        static (Type, string, string) Who(Control c)
        {
            var peer = UIElementAutomationPeer.CreatePeerForElement(c);
            return (c.GetType(), peer?.GetName() ?? "", peer?.GetHelpText() ?? "");
        }
        static IEnumerable<Control> All(DependencyObject d)
        {
            foreach (var k in LogicalTreeHelper.GetChildren(d).OfType<DependencyObject>())
            {
                if (k is Control c) yield return c;
                foreach (var x in All(k)) yield return x;
            }
        }
        public void Dispose()
        {
            // (WPF notices only later that the one with the keyboard is gone)
            if (_was is not { } was || Keyboard.FocusedElement is Visual v && _part.IsAncestorOf(v)) return;
            if (All(_part).FirstOrDefault(c => c.Focusable && Who(c) == was) is { } same && same.Focus()) return;
            _or?.Invoke()?.Focus();
        }
    }

    public static Button Link(string text, Action onClick)
    {
        var b = new Button { Content = text, Style = S("BtnLink") };
        b.Click += (_, _) => onClick();
        return b;
    }

    public static WrapPanel Row(params UIElement[] kids)
    {
        var w = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var k in kids)
        {
            if (k is FrameworkElement fe && fe.Margin == default) fe.Margin = new Thickness(0, 0, 8, 6);
            w.Children.Add(k);
        }
        return w;
    }

    public static StackPanel Stack(params UIElement[] kids)
    {
        var s = new StackPanel();
        foreach (var k in kids) if (k != null) s.Children.Add(k);
        return s;
    }

    /// <summary>A text with the file name always visible: trims the start (middle ellipsis approximation) and
    /// shows the full text as a tooltip, like midEl().</summary>
    public static TextBlock Mid(string text, bool mono = false)
    {
        var t = new TextBlock { Text = text ?? "", TextTrimming = TextTrimming.CharacterEllipsis, ToolTip = text, TextWrapping = TextWrapping.NoWrap };
        if (mono) { t.FontFamily = Mono; t.FontSize = 12; }
        t.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        return t;
    }

    /// <summary>A two-column facts list (.facts / .ledger).</summary>
    public static Grid Facts(IEnumerable<(string label, object value)> rows, double labelWidth = 110)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(labelWidth) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        int r = 0;
        foreach (var (label, value) in rows)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            // style.css repair pass (2026-12-13): labels in plain text, sentence case, 12 px, second ink
            var lt = new TextBlock { Text = label, FontSize = 12, LineHeight = 21, Margin = new Thickness(0, 4, 8, 4), TextWrapping = TextWrapping.Wrap };
            lt.SetResourceReference(TextBlock.ForegroundProperty, "Ink2");
            Grid.SetRow(lt, r); g.Children.Add(lt);
            UIElement v = value switch
            {
                UIElement e => e,
                _ => new TextBlock { Text = value?.ToString() ?? "", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 4), FontSize = 14, LineHeight = 21 },
            };
            if (v is TextBlock vt && vt.ReadLocalValue(TextBlock.ForegroundProperty) == DependencyProperty.UnsetValue)
                vt.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
            if (v is FrameworkElement fe && fe.Margin == default) fe.Margin = new Thickness(0, 4, 0, 4);
            Grid.SetRow(v, r); Grid.SetColumn(v, 1); g.Children.Add(v);
            r++;
        }
        return g;
    }

    /// <summary>nameList(): the first few names (with their risk) and "and N more".</summary>
    public static FrameworkElement NameList(IEnumerable<(string name, string? level, string? path)> items, int max = 6)
    {
        var list = items.ToList();
        var sp = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        foreach (var (name, level, path) in list.Take(max))
        {
            var row = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
            if (level != null) { var r = Risk(level); r.Margin = new Thickness(0, 0, 10, 0); DockPanel.SetDock(r, Dock.Left); row.Children.Add(r); }
            var t = Mid(name); t.ToolTip = path ?? name; row.Children.Add(t);
            sp.Children.Add(row);
        }
        if (list.Count > max) sp.Children.Add(T("and " + Fmt.Num(list.Count - max) + " more", brush: "Ink3"));
        return sp;
    }

    /// <summary>The confirm sheet (dialog.sheet). Body items are strings (paragraphs) or elements.</summary>
    public static Task<bool> Confirm(string title, IEnumerable<object?>? body = null, string ok = "OK", bool danger = false, bool focusCancel = false)
    {
        var owner = Application.Current.MainWindow;
        var w = new SheetWindow(title, body ?? Array.Empty<object?>(), ok, danger, focusCancel);
        if (owner != null && owner.IsVisible) w.Owner = owner;
        else w.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        bool res = w.ShowDialog() == true;
        return Task.FromResult(res);
    }

    public static TextBlock P(string text, string brush = "Ink2")
    {
        var t = T(text, "Body");
        t.SetResourceReference(TextBlock.ForegroundProperty, brush);
        t.Margin = new Thickness(0, 0, 0, 8);
        return t;
    }

    /// <summary>A text with **bold** spans (the page used &lt;b&gt; in a few hints).</summary>
    public static TextBlock Rich(string text, string style = "Hint")
    {
        var t = new TextBlock { Style = S(style) };
        var parts = text.Split("**");
        for (int i = 0; i < parts.Length; i++)
        {
            var run = new Run(parts[i]);
            if (i % 2 == 1) run.FontWeight = FontWeights.SemiBold;
            t.Inlines.Add(run);
        }
        return t;
    }

    public static Border Sep(double top = 0, double bottom = 0)
    {
        var b = new Border { Height = 1, Margin = new Thickness(0, top, 0, bottom) };
        b.SetResourceReference(Border.BackgroundProperty, "Line2");
        return b;
    }
}

/// <summary>An icon: decoration, so a screen reader is not told about it.</summary>
sealed class Sign : TextBlock
{
    protected override System.Windows.Automation.Peers.AutomationPeer? OnCreateAutomationPeer() => null;
}

/// <summary>The modal confirm sheet: title, body, Cancel and OK.</summary>
public sealed class SheetWindow : Window
{
    public SheetWindow(string title, IEnumerable<object?> body, string ok, bool danger, bool focusCancel)
    {
        Title = title;
        SetResourceReference(FontFamilyProperty, "FText");
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.NoResize;
        AllowsTransparency = true;
        Background = Brushes.Transparent;
        ShowInTaskbar = false;
        SizeToContent = SizeToContent.Height;
        Width = 480 * TextSize.Factor;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        // never taller than the screen: on a small or strongly scaled one the text scrolls, and the buttons stay in sight
        var outer = new Grid { Margin = new Thickness(8), MaxHeight = Math.Max(120, SystemParameters.WorkArea.Height - 16) };
        var card = new Border { BorderThickness = new Thickness(1), Padding = new Thickness(24, 20, 24, 18) };
        card.SetResourceReference(Border.BackgroundProperty, "Sheet");
        card.SetResourceReference(Border.CornerRadiusProperty, "RSheet");
        card.SetResourceReference(Border.BorderBrushProperty, "Line3");
        card.Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 24, ShadowDepth = 6, Opacity = 0.45 };
        outer.Children.Add(card);
        TextSize.Set(card);
        var sp = new Grid();
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        sp.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        sp.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var h = Ui.T(title, "H2");
        h.Margin = new Thickness(0, 0, 0, 12);
        sp.Children.Add(h);
        var bodyPanel = new StackPanel();
        foreach (var x in body)
        {
            if (x == null) continue;
            if (x is UIElement e) bodyPanel.Children.Add(e);
            else bodyPanel.Children.Add(Ui.P(x.ToString() ?? "", "Ink"));
        }
        var scroll = new ScrollViewer { Content = bodyPanel, MaxHeight = 420, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        Grid.SetRow(scroll, 1);
        sp.Children.Add(scroll);
        var btns = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        var cancel = new Button { Content = "Cancel", Style = Ui.S("Btn"), Margin = new Thickness(0, 0, 8, 0), IsCancel = true };
        var okb = new Button { Content = ok, Style = Ui.S(danger ? "BtnDanger" : "BtnPrimary"), IsDefault = !focusCancel };
        cancel.Click += (_, _) => { DialogResult = false; };
        okb.Click += (_, _) => { DialogResult = true; };
        btns.Children.Add(cancel); btns.Children.Add(okb);
        Grid.SetRow(btns, 2);
        sp.Children.Add(btns);
        card.Child = sp;
        Content = outer;
        Loaded += (_, _) => { (focusCancel ? (UIElement)cancel : okb).Focus(); Feel.Pop(card); };
        MouseLeftButtonDown += (_, e) => { if (e.ButtonState == MouseButtonState.Pressed) try { DragMove(); } catch { } };
    }
}

/// <summary>Every page implements this. Render is called with the parts marked dirty since the last flush;
/// Shown when the user opens the page (go()).</summary>
public interface IView
{
    string Key { get; }
    void Render(HashSet<string> dirty);
    void Shown();
}
