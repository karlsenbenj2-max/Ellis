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
/// The shield on Home: its colour and the sign in it are the state of the protection. An arc goes round it while a check runs.
/// </summary>
public sealed class Orb : Grid
{
    public const double Size = 64;
    readonly SolidColorBrush _ink = new(Colors.Gray);
    readonly WPath _sweep, _sign;
    readonly Viewbox _core;
    bool _started;
    string _mode = "";

    // in a box of 24 by 24
    static readonly Dictionary<string, string> Signs = new()
    {
        ["armed"] = "M8 12 L10.8 14.8 L16 9.2",
        ["partial"] = "M12 7.4 L12 12.8 M12 16 L12 16.01",
        ["off"] = "M9.2 9 L14.8 14.6 M14.8 9 L9.2 14.6",
        [""] = "M8.4 12 L8.4 12.01 M12 12 L12 12.01 M15.6 12 L15.6 12.01",
    };

    public Orb()
    {
        Width = Height = Size;
        var shield = new WPath { Data = Geometry.Parse("M12 2 C14.4 3.9 17.1 4.8 20 4.9 L20 11.3 C20 16.4 16.9 20.1 12 22 C7.1 20.1 4 16.4 4 11.3 L4 4.9 C6.9 4.8 9.6 3.9 12 2 Z"), Fill = _ink };
        _sign = new WPath { StrokeThickness = 1.7, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round, Data = Geometry.Parse(Signs[""]) };
        _sign.SetResourceReference(Shape.StrokeProperty, "Sheet");
        var box = new Canvas { Width = 24, Height = 24 };
        box.Children.Add(shield); box.Children.Add(_sign);
        Children.Add(_core = new Viewbox { Child = box, Width = 48, Height = 48 });
        _sweep = new WPath
        {
            Data = Geometry.Parse("M32 1.5 A30.5 30.5 0 0 1 62.5 32"), StrokeThickness = 3, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
            Width = Size, Height = Size, RenderTransformOrigin = new Point(0.5, 0.5), RenderTransform = new RotateTransform(), Visibility = Visibility.Collapsed, IsHitTestVisible = false,
        };
        _sweep.SetResourceReference(Shape.StrokeProperty, "Rust");
        Children.Add(_sweep);
        Theme.Changed += () => Colours(false);
    }

    /// <summary>mode: armed, partial or off; anything else is "not known yet". busy: a scan or a check is running.</summary>
    public void Set(string mode, bool busy)
    {
        if (!Signs.ContainsKey(mode)) mode = "";
        if (mode != _mode || !_started)
        {
            bool first = !_started;
            _started = true;
            _mode = mode;
            _sign.Data = Geometry.Parse(Signs[mode]);
            Colours(!first);
        }
        bool turns = busy && !Buddy.ReducedMotion;
        if (turns && _sweep.Tag == null)
        {
            _sweep.Tag = "begun";                                                    // (Motion stops it while it is not shown)
            Motion.Loop(_sweep.RenderTransform, RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.6)) { RepeatBehavior = RepeatBehavior.Forever }, _sweep);
        }
        _sweep.Visibility = turns ? Visibility.Visible : Visibility.Collapsed;
        _core.Width = _core.Height = turns ? 38 : 48;
    }

    void Colours(bool softly)
    {
        var to = Theme.Color(_mode switch { "armed" => "Ok", "partial" => "High", "off" => "Critical", _ => "Info" });
        var from = _ink.Color;
        _ink.BeginAnimation(SolidColorBrush.ColorProperty, null);
        _ink.Color = to;
        if (softly && Feel.On) _ink.BeginAnimation(SolidColorBrush.ColorProperty, new ColorAnimation(from, to, TimeSpan.FromMilliseconds(250)) { FillBehavior = FillBehavior.Stop });
    }
}
