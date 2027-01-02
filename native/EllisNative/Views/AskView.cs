// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

namespace Ellis.Views;

/// <summary>The panel at the right of the window in which a question about Ellis can be typed (Actions.OpenQuestions). The
/// answers are prepared ones (Core/Questions.cs), some are made from the state this window already has. What is typed stays in
/// this panel's memory: nothing is written, nothing is sent. Its buttons open a page or a setting and never change one.</summary>
public sealed class AskView : UserControl
{
    public const int MaxTyped = 1000;
    /// <summary>More than this is not kept: the oldest goes.</summary>
    const int MaxTalk = 40;

    readonly Store S = Store.I;
    readonly Action _close;
    readonly StackPanel _talk = new() { Margin = new Thickness(20, 4, 20, 20) };
    readonly ScrollViewer _scroll;
    readonly TextBox _field = new() { Tag = "Type your question", MaxLength = MaxTyped };
    readonly List<string> _asked = new();
    int _back;                          // which earlier question the arrow up has brought back
    string? _last;                      // the answer that "and how do I turn it off?" is about
    bool _fresh = true;                 // the start page is shown

    public AskView(Action close)
    {
        _close = close;
        AutomationProperties.SetName(this, "Ask about Ellis");
        KeyboardNavigation.SetTabNavigation(this, KeyboardNavigationMode.Local);

        var x = new Button { Content = Ui.Icon("\uE711", 12), Style = Ui.S("BtnBare"), ToolTip = "Close (Esc)", VerticalAlignment = VerticalAlignment.Top };
        AutomationProperties.SetName(x, "Close the questions");
        x.Click += (_, _) => _close();
        var title = Ui.T("Ask about Ellis", "H2");
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        var links = Ui.Row(Ui.Link("All topics", Topics), Ui.Link("Start page", Start));
        foreach (FrameworkElement l in links.Children) l.Margin = new Thickness(0, 4, 20, 0);
        var head = new DockPanel { Margin = new Thickness(20, 16, 12, 12) };
        DockPanel.SetDock(x, Dock.Right);
        head.Children.Add(x);
        head.Children.Add(Ui.Stack(title, links));

        var go = Ui.Btn("Ask", Typed, "BtnPrimary");
        go.Margin = new Thickness(8, 0, 0, 0);
        AutomationProperties.SetName(_field, "Your question about Ellis");
        AutomationProperties.SetHelpText(_field, "Enter asks. Arrow up brings back your last question. Esc closes.");
        var line = new DockPanel();
        DockPanel.SetDock(go, Dock.Right);
        line.Children.Add(go);
        line.Children.Add(_field);
        var honest = Ui.T("These answers were prepared beforehand and come from this PC. This is not a chatbot, and your questions are not stored or sent.", "Hint");
        honest.Margin = new Thickness(0, 8, 0, 0);
        var foot = new Border { Child = Ui.Stack(line, honest), Padding = new Thickness(20, 12, 20, 14), BorderThickness = new Thickness(0, 1, 0, 0) };
        foot.SetResourceReference(Border.BorderBrushProperty, "Line");

        _scroll = new ScrollViewer { Content = _talk, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
        var all = new DockPanel();
        DockPanel.SetDock(head, Dock.Top);
        DockPanel.SetDock(foot, Dock.Bottom);
        all.Children.Add(head);
        all.Children.Add(foot);
        all.Children.Add(_scroll);
        Content = all;                  // (the ground, the width and the Esc key belong to the window: MainWindow.ShowSide)

        _field.PreviewKeyDown += FieldKey;
        Start();
    }

    /// <summary>Called each time the panel opens. What was talked about is still there; a start page is made anew.</summary>
    public void Opened()
    {
        if (_fresh) Start();
        ToField();
    }

    void ToField()
    {
        if (_field.Focus()) return;
        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, () => { if (IsVisible) _field.Focus(); });
    }

    void FieldKey(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { e.Handled = true; Typed(); }
        else if (e.Key == Key.Up && _back < _asked.Count) { e.Handled = true; Bring(_back + 1); }
        else if (e.Key == Key.Down && _back > 0) { e.Handled = true; Bring(_back - 1); }
    }

    void Bring(int back)
    {
        _back = back;
        _field.Text = back == 0 ? "" : _asked[^back];
        _field.CaretIndex = _field.Text.Length;
    }

    void Typed()
    {
        var t = _field.Text.Trim();
        if (t != "") Ask(t);
        ToField();
    }

    // ---------------------------------------------------------------- what is shown

    /// <summary>Six questions to begin with.</summary>
    public void Start()
    {
        bool had = _talk.IsKeyboardFocusWithin;
        _talk.Children.Clear();
        _fresh = true; _last = null;
        _talk.Children.Add(Ui.T("Ask in your own words, for example:", "Body"));
        _talk.Children.Add(Choices(Questions.I.Begin(S.View, Now())));
        _scroll.ScrollToTop();
        if (had || IsVisible) ToField();
    }

    /// <summary>Every question there is, by topic.</summary>
    public void Topics()
    {
        _talk.Children.Clear();
        _fresh = true; _last = null;
        foreach (var (id, name) in Questions.I.Topics)
        {
            var of = Questions.I.All.Where(a => a.Topic == id).ToList();
            var ex = new Expander { Header = name + " (" + Fmt.Num(of.Count) + ")", Margin = new Thickness(0, 0, 0, 4) };
            AutomationProperties.SetName(ex, name + ", " + Fmt.Plural(of.Count, "question"));
            ex.Expanded += (_, _) => ex.Content ??= Choices(of);           // made when it is first looked at
            _talk.Children.Add(ex);
        }
        _scroll.ScrollToTop();
        (_talk.Children[0] as UIElement)?.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
    }

    /// <summary>Questions to press. Each asks itself.</summary>
    FrameworkElement Choices(IEnumerable<Answer> list)
    {
        var sp = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        foreach (var a in list)
        {
            var b = new Button { Style = Ui.S("LineBtn"), Padding = new Thickness(12, 8, 12, 8), Content = Ui.T(a.Question, "Body"), HorizontalContentAlignment = HorizontalAlignment.Left };
            AutomationProperties.SetName(b, a.Question);
            b.Click += (_, _) => { Turn(a.Question); Show(a, a.Question, null, new()); ToField(); };
            var box = new Border { Child = b, BorderThickness = new Thickness(1), Margin = new Thickness(0, 0, 0, 6) };
            box.SetResourceReference(Border.BorderBrushProperty, "Line");
            box.SetResourceReference(Border.CornerRadiusProperty, "RCard");
            sp.Children.Add(box);
        }
        return sp;
    }

    /// <summary>Answers a question as it was typed.</summary>
    public void Ask(string text)
    {
        if (_asked.Count == 0 || _asked[^1] != text) _asked.Add(text);
        if (_asked.Count > MaxTalk) _asked.RemoveAt(0);
        _back = 0;
        _field.Text = "";
        Turn(text);
        var before = _last;
        var r = Questions.I.Ask(text, before);
        switch (r.How)
        {
            case Certainty.Sure: Show(r.Best!, text, before, new()); break;
            case Certainty.Unsure:
                Say("I am not sure what you mean. Is it one of these?");
                _talk.Children.Add(Choices(r.Near));
                break;
            case Certainty.Polite: Say("You are welcome to ask me anything about Ellis."); break;
            default:
                Say("That is outside what I know. I only have answers about Ellis and about what to do when something on this PC seems wrong. Other words may help, or look through all topics.");
                _talk.Children.Add(Gap(Ui.Link("All topics", Topics)));
                break;
        }
    }

    /// <summary>A new question in the conversation, with a line above it.</summary>
    void Turn(string question)
    {
        if (_fresh) { _talk.Children.Clear(); _fresh = false; }
        while (_talk.Children.Count > MaxTalk * 4) _talk.Children.RemoveAt(0);
        var t = Ui.T(question, "HSec");
        t.TextWrapping = TextWrapping.Wrap;
        t.Margin = new Thickness(0, _talk.Children.Count == 0 ? 0 : 24, 0, 8);
        AutomationProperties.SetHeadingLevel(t, AutomationHeadingLevel.Level2);
        _talk.Children.Add(t);
        // its question at the top, so that a long answer is read from its beginning
        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, () =>
        {
            if (t.IsVisible) _scroll.ScrollToVerticalOffset(t.TranslatePoint(new Point(0, 0), _talk).Y);
        });
    }

    /// <summary>A line that a screen reader reads out once, when it appears.</summary>
    TextBlock Say(string text, string? read = null)
    {
        var t = Ui.T(text, "Body");
        if (read != null) AutomationProperties.SetName(t, read);
        Ui.Live(t);
        _talk.Children.Add(t);
        Ui.Announce(t);
        return t;
    }

    static FrameworkElement Gap(FrameworkElement e) { e.Margin = new Thickness(0, 10, 0, 0); e.HorizontalAlignment = HorizontalAlignment.Left; return e; }

    void Show(Answer a, string asked, string? before, List<string> shown)
    {
        _last = a.Id;
        shown.Add(a.Id);
        var said = a.State != "" ? PcAnswers.Say(a.State, Now()) : null;
        var text = said ?? a.Text;
        // the answer says which question it answers, so that a wrong guess is noticed
        if (!string.Equals(asked.Trim(), a.Question, StringComparison.OrdinalIgnoreCase))
        {
            var about = Ui.T(a.Question, "Hint");
            about.Margin = new Thickness(0, 0, 0, 6);
            _talk.Children.Add(about);
        }
        Say(text, a.Steps.Count == 0 ? null : text + " " + string.Join(" ", a.Steps.Select((s, i) => (i + 1) + ". " + s)));
        if (a.Steps.Count > 0)
        {
            var g = new Grid { Margin = new Thickness(0, 8, 0, 0) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (int i = 0; i < a.Steps.Count; i++)
            {
                g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var n = Ui.T(i + 1 + ".", "Body", brush: "Ink2"); n.Margin = new Thickness(0, 0, 10, 4);
                var s = Ui.T(a.Steps[i], "Body"); s.Margin = new Thickness(0, 0, 0, 4);
                Grid.SetRow(n, i); Grid.SetRow(s, i); Grid.SetColumn(s, 1);
                g.Children.Add(n); g.Children.Add(s);
            }
            _talk.Children.Add(g);
        }
        if (a.Buttons.Count > 0) _talk.Children.Add(Gap(Ui.Row(a.Buttons.Select(b => (UIElement)Ui.Btn(b.Label, () => Open(b.Target), "BtnSmall")).ToArray())));
        if (a.Related.Select(Questions.I.Find).OfType<Answer>().Take(3).ToList() is { Count: > 0 } also)
        {
            var sp = Ui.Stack(Ui.T("Related", "Hint"));
            foreach (var r in also)
            {
                var b = new Button { Style = Ui.S("LineBtn"), Padding = new Thickness(0, 4, 0, 4), Content = Ui.T(r.Question, "Body", brush: "Rust") };
                AutomationProperties.SetName(b, r.Question);
                b.Click += (_, _) => { Turn(r.Question); Show(r, r.Question, null, new()); ToField(); };
                sp.Children.Add(b);
            }
            sp.Margin = new Thickness(0, 12, 0, 0);
            _talk.Children.Add(sp);
        }
        _talk.Children.Add(WasIt(asked, before, shown));
    }

    /// <summary>"Was this the answer?" No brings the next best ones. It is forgotten with the conversation.</summary>
    FrameworkElement WasIt(string asked, string? before, List<string> shown)
    {
        var row = new WrapPanel { Margin = new Thickness(0, 12, 0, 0) };
        var q = Ui.T("Was this the answer?", "Hint", wrap: false); q.Margin = new Thickness(0, 0, 12, 0); q.VerticalAlignment = VerticalAlignment.Center;
        void Done(Action then) { int at = _talk.Children.IndexOf(row); if (at < 0) return; _talk.Children.RemoveAt(at); then(); ToField(); }
        var yes = Ui.Link("Yes", () => Done(() => Say("Good.")));
        var no = Ui.Link("No", () => Done(() =>
        {
            var others = Questions.I.Others(asked, before, shown);
            shown.AddRange(others.Select(x => x.Id));
            Say(others.Count > 0 ? "Sorry. Is it one of these?" : "Sorry, then I have no answer to that. Other words may help, or look through all topics.");
            _talk.Children.Add(others.Count > 0 ? Choices(others) : Gap(Ui.Link("All topics", Topics)));
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded, () => (_talk.Children.Count > 0 ? _talk.Children[^1] as FrameworkElement : null)?.BringIntoView());
        }));
        AutomationProperties.SetName(yes, "Yes, this was the answer");
        AutomationProperties.SetName(no, "No, show other answers");
        no.Margin = new Thickness(16, 0, 0, 0);
        row.Children.Add(q); row.Children.Add(yes); row.Children.Add(no);
        return row;
    }

    /// <summary>Opens what a button names. The panel covers the right of the page, where the switches are, so it closes; the
    /// conversation is still there when it is opened again.</summary>
    void Open(string target)
    {
        _close();
        if (target == "log") { RealtimeView.WantLog = true; S.Go("realtime"); }
        else if (target.StartsWith("page:")) S.Go(target[5..]);
        else if (target.StartsWith("setting:")) Actions.OpenSetting?.Invoke(target[8..]);
    }

    /// <summary>What the window knows at this moment.</summary>
    PcNow Now()
    {
        var (state, problems) = S.Protection();
        return new PcNow
        {
            State = S.State, Weekly = S.Weekly, ScanProg = S.ScanProg, CheckProg = S.CheckProg, Scanning = S.Scanning, Checking = S.Checking,
            NoContact = S.Lost || S.EngineGone, ScanLabel = S.ScanLabel, VersionName = Setup.Inst.Called(J.Str(S.State, "version")),
            Protection = S.State == null ? "" : state, Problems = problems, OpenThreats = S.OpenThreats(), GateHeld = S.GateHeld, GateLocked = S.GateLocked,
        };
    }
}
