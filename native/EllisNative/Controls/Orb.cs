// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using WPath = System.Windows.Shapes.Path;

namespace Ellis.Controls;

/// <summary>
/// The shield on Home: one look says how things stand. Its colour and the sign in it are the state; rings go out from it only while
/// Ellis is really watching, and a light goes round it while a check runs. Protection that is off stands still.
/// </summary>
public sealed class Orb : Grid
{
    public const double Size = 148;
    const double Disc = 104;
    readonly SolidColorBrush _ink = new(Colors.Gray);
    readonly GradientStop _haloIn = new(Colors.Transparent, 0), _haloOut = new(Colors.Transparent, 1), _top = new(Colors.Transparent, 0), _foot = new(Colors.Transparent, 1);
    readonly Grid _waves = new() { IsHitTestVisible = false, Visibility = Visibility.Collapsed };
    readonly WPath _sweep, _sign;
    readonly Grid _core;
    bool _started;
    string _mode = "";

    // in a box of 24 by 24
    static readonly Dictionary<string, string> Signs = new()
    {
        ["armed"] = "M8.3 11.9 L11 14.6 L15.9 9.2",
        ["partial"] = "M12 7.9 L12 12.7 M12 15.7 L12 15.71",
        ["off"] = "M9.3 9.2 L14.7 14.6 M14.7 9.2 L9.3 14.6",
        [""] = "M8.6 12 L8.6 12.01 M12 12 L12 12.01 M15.4 12 L15.4 12.01",
    };

    public Orb()
    {
        Width = Height = Size;
        var halo = new Ellipse { Margin = new Thickness(-24), IsHitTestVisible = false, Fill = new RadialGradientBrush(new GradientStopCollection { _haloIn, _haloOut }) };
        Children.Add(halo);
        for (int i = 0; i < 2; i++) _waves.Children.Add(new Ellipse { Width = Size, Height = Size, Stroke = _ink, StrokeThickness = 1.5, Opacity = 0, RenderTransformOrigin = new Point(0.5, 0.5), RenderTransform = new ScaleTransform(0.7, 0.7) });
        Children.Add(_waves);

        _core = new Grid { Width = Disc, Height = Disc };
        _core.Children.Add(new Ellipse { Fill = new LinearGradientBrush(new GradientStopCollection { _top, _foot }, 90) });
        _core.Children.Add(new Ellipse { Stroke = _ink, StrokeThickness = 1.5, Opacity = 0.55 });
        var sign = new Canvas { Width = 24, Height = 24 };
        sign.Children.Add(Line("M12 2.6 C14.2 4.3 16.7 5.2 19.4 5.3 L19.4 11.4 C19.4 16.1 16.5 19.6 12 21.4 C7.5 19.6 4.6 16.1 4.6 11.4 L4.6 5.3 C7.3 5.2 9.8 4.3 12 2.6 Z", 1.25));
        sign.Children.Add(_sign = Line(Signs[""], 1.7));
        _core.Children.Add(new Viewbox { Child = sign, Width = 60, Height = 60 });
        Children.Add(_core);

        _sweep = new WPath
        {
            Data = Geometry.Parse("M58 0 A58 58 0 0 1 116 58"), StrokeThickness = 3, Stroke = _ink, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
            Width = 116, Height = 116, RenderTransformOrigin = new Point(0.5, 0.5), RenderTransform = new RotateTransform(), Visibility = Visibility.Collapsed, IsHitTestVisible = false,
        };
        Children.Add(_sweep);
        Theme.Changed += () => Colours(false);
    }

    WPath Line(string data, double width) => new() { Data = Geometry.Parse(data), Stroke = _ink, StrokeThickness = width, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round };

    /// <summary>mode: armed, partial or off; anything else is "not known yet". busy: a scan or a check is running.</summary>
    public void Set(string mode, bool busy)
    {
        if (!Signs.ContainsKey(mode)) mode = "";
        bool other = mode != _mode || !_started;
        if (other)
        {
            bool first = !_started;
            _started = true;
            _mode = mode;
            _sign.Data = Geometry.Parse(Signs[mode]);
            Colours(!first);
            if (!first) Feel.Pop(_core, 0.9, 380);
        }
        bool moves = !Buddy.ReducedMotion;
        Show(_waves, moves && mode == "armed" && !busy, Waves);
        Show(_sweep, moves && busy, Sweep);
    }

    static void Show(FrameworkElement el, bool on, Action begin)
    {
        if (on && el.Tag == null) { el.Tag = "begun"; begin(); }                     // (Motion stops them while they are not shown)
        el.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
    }

    void Waves()
    {
        int i = 0;
        foreach (Ellipse w in _waves.Children)
        {
            var wait = TimeSpan.FromSeconds(2.2 * i++);
            DoubleAnimation A(double from, double to) => new(from, to, TimeSpan.FromSeconds(4.4)) { RepeatBehavior = RepeatBehavior.Forever, BeginTime = wait, EasingFunction = new SineEase { EasingMode = EasingMode.EaseOut } };
            Motion.Loop(w.RenderTransform, ScaleTransform.ScaleXProperty, A(0.7, 1.06), _waves);
            Motion.Loop(w.RenderTransform, ScaleTransform.ScaleYProperty, A(0.7, 1.06), _waves);
            Motion.Loop(w, OpacityProperty, A(0.5, 0), _waves);
        }
    }

    void Sweep() => Motion.Loop(_sweep.RenderTransform, RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.6)) { RepeatBehavior = RepeatBehavior.Forever }, _sweep);

    void Colours(bool softly)
    {
        var c = Theme.Color(_mode switch { "armed" => "Ok", "partial" => "High", "off" => "Critical", _ => "Info" });
        Color Thin(byte a) => Color.FromArgb(a, c.R, c.G, c.B);
        bool dark = Theme.IsModern;
        foreach (var (what, property, to) in new (Animatable, DependencyProperty, Color)[]
        {
            (_ink, SolidColorBrush.ColorProperty, c), (_haloIn, GradientStop.ColorProperty, Thin((byte)(dark ? 0x3c : 0x1c))), (_haloOut, GradientStop.ColorProperty, Thin(0)),
            (_top, GradientStop.ColorProperty, Thin(0x38)), (_foot, GradientStop.ColorProperty, Thin(0x10)),
        })
        {
            var from = (Color)what.GetValue(property);
            what.BeginAnimation(property, null);
            what.SetValue(property, to);
            if (softly && Feel.On) what.BeginAnimation(property, new ColorAnimation(from, to, TimeSpan.FromMilliseconds(600)) { FillBehavior = FillBehavior.Stop });
        }
    }
}
