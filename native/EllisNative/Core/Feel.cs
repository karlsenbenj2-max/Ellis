// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Ellis.Core;

/// <summary>
/// How the window moves: pages and cards come in softly, numbers count, things that go fade away. Everything here is short (a quarter of
/// a second), ends by itself and never makes anybody wait: the page is there and can be used from the first moment. With Windows'
/// animations switched off, or while the window is not shown, everything is at its place at once.
/// </summary>
public static class Feel
{
    public static bool On => !Buddy.ReducedMotion && Motion.Seen;

    /// <summary>Quick at first, then gently to a halt: what comes in (Windows' own curve for it is much the same).</summary>
    public static readonly IEasingFunction Out = Frozen(new ExponentialEase { EasingMode = EasingMode.EaseOut, Exponent = 5 });
    public static readonly IEasingFunction Both = Frozen(new SineEase { EasingMode = EasingMode.EaseInOut });
    static IEasingFunction Frozen(EasingFunctionBase e) { e.Freeze(); return e; }

    /// <summary>From one value to another after a wait. It leaves nothing behind: at the end the element's own value counts again.</summary>
    static DoubleAnimationUsingKeyFrames Run(double from, double to, int ms, int wait)
    {
        var a = new DoubleAnimationUsingKeyFrames { FillBehavior = FillBehavior.Stop };
        a.KeyFrames.Add(new DiscreteDoubleKeyFrame(from, KeyTime.FromTimeSpan(TimeSpan.Zero)));
        a.KeyFrames.Add(new DiscreteDoubleKeyFrame(from, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(wait))));
        a.KeyFrames.Add(new EasingDoubleKeyFrame(to, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(wait + ms)), Out));
        return a;
    }

    /// <summary>Comes in from a little way off (dx, dy) while it appears.</summary>
    public static void Enter(FrameworkElement el, double dx, double dy, int wait = 0, int ms = 260)
    {
        if (!On) return;
        if (el.RenderTransform is not TranslateTransform t || t.IsFrozen) el.RenderTransform = t = new TranslateTransform();
        if (dx != 0) t.BeginAnimation(TranslateTransform.XProperty, Run(dx, 0, ms, wait));
        if (dy != 0) t.BeginAnimation(TranslateTransform.YProperty, Run(dy, 0, ms, wait));
        el.BeginAnimation(UIElement.OpacityProperty, Run(0, 1, ms, wait));
    }

    /// <summary>Several things one shortly after the other.</summary>
    public static void EnterAll(IEnumerable<FrameworkElement> all, double dy = 14, int between = 45)
    {
        int n = 0;
        foreach (var el in all) if (el.Visibility == Visibility.Visible) Enter(el, 0, dy, between * n++, 320);
    }

    /// <summary>Grows to its size while it appears: a question, the sign at the end of a scan.</summary>
    public static void Pop(FrameworkElement el, double from = 0.95, int ms = 200)
    {
        if (!On) return;
        el.RenderTransformOrigin = new Point(0.5, 0.5);
        if (el.RenderTransform is not ScaleTransform s || s.IsFrozen) el.RenderTransform = s = new ScaleTransform(1, 1);
        s.BeginAnimation(ScaleTransform.ScaleXProperty, Run(from, 1, ms, 0));
        s.BeginAnimation(ScaleTransform.ScaleYProperty, Run(from, 1, ms, 0));
        el.BeginAnimation(UIElement.OpacityProperty, Run(0, 1, Math.Min(ms, 200), 0));
    }

    /// <summary>Takes it out of its panel, after it has faded.</summary>
    public static void Leave(FrameworkElement el, Panel from)
    {
        if (!On || !el.IsVisible) { from.Children.Remove(el); return; }
        el.IsHitTestVisible = false;
        var a = new DoubleAnimation(0, TimeSpan.FromMilliseconds(150));
        a.Completed += (_, _) => from.Children.Remove(el);
        el.BeginAnimation(UIElement.OpacityProperty, a);
    }

    /// <summary>Moves a value to its new place and keeps it there.</summary>
    public static void Glide(IAnimatable what, DependencyProperty property, double to, int ms = 280)
    {
        if ((double)what.GetAnimationBaseValue(property) == to) return;                       // there already, or on its way
        var from = (double)((DependencyObject)what).GetValue(property);                       // (from where it is now, also half-way)
        what.BeginAnimation(property, null);
        ((DependencyObject)what).SetValue(property, to);
        if (On && !double.IsNaN(from) && from != to) what.BeginAnimation(property, Run(from, to, ms, 0));
    }

    // ------------------------------------------------------------------ numbers that count

    static readonly DependencyProperty NumberProperty = DependencyProperty.RegisterAttached("Number", typeof(double), typeof(Feel),
        new PropertyMetadata(0.0, (d, e) => { if (d is TextBlock t) t.Text = Fmt.Num(Math.Round((double)e.NewValue)); }));

    /// <summary>Counts from the number shown to the new one.</summary>
    public static void Count(TextBlock t, double to, int ms = 500)
    {
        Glide(t, NumberProperty, to, t.IsVisible ? ms : 1);
        if (!On || !t.IsVisible) { t.BeginAnimation(NumberProperty, null); t.Text = Fmt.Num(to); }
        else if (t.Text == "" || !char.IsDigit(t.Text[0])) t.Text = Fmt.Num((double)t.GetValue(NumberProperty));
    }
}
