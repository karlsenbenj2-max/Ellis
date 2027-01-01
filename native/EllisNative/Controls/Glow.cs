// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace Ellis.Controls;

/// <summary>
/// A card that catches the light where the pointer is: a soft spot on its face and a brighter one on its edge, as on real glass.
/// It is drawn only while the pointer moves over it, and only in the Glass look.
/// </summary>
public class GlowCard : Border
{
    const double Reach = 230;
    readonly RadialGradientBrush _face = Spot(), _edge = Spot();
    readonly Pen _rim;
    bool _lit;

    static RadialGradientBrush Spot() => new()
    {
        MappingMode = BrushMappingMode.Absolute, RadiusX = Reach, RadiusY = Reach, Opacity = 0,
        GradientStops = { new GradientStop(Colors.White, 0), new GradientStop(Color.FromArgb(0, 255, 255, 255), 1) },
    };

    public GlowCard() => _rim = new Pen(_edge, 1.2);

    /// <summary>How bright the spot is at most: text on it must stay readable (Readable in MoreWindow.cs looks at this).</summary>
    public const double Brightest = 0.05;
    const double Edge = 0.55;

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        if (Theme.Current != "glass" || Theme.Contrast || ActualWidth < 4 || ActualHeight < 4) return;
        double r = Math.Max(0, CornerRadius.TopLeft - 0.5);
        dc.DrawRoundedRectangle(_face, _rim, new Rect(0.5, 0.5, ActualWidth - 1, ActualHeight - 1), r, r);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (!Feel.On) { Light(false); return; }
        var p = e.GetPosition(this);
        foreach (var b in new[] { _face, _edge }) b.Center = b.GradientOrigin = p;
        Light(true);
    }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        Light(false);
    }

    void Light(bool on)
    {
        if (on == _lit) return;
        _lit = on;
        var t = TimeSpan.FromMilliseconds(on ? 160 : 320);
        _face.BeginAnimation(Brush.OpacityProperty, new DoubleAnimation(on ? Brightest : 0, t));
        _edge.BeginAnimation(Brush.OpacityProperty, new DoubleAnimation(on ? Edge : 0, t));
    }
}

/// <summary>A ring that is filled clockwise from the top; a new share is reached in a smooth sweep.</summary>
public sealed class Ring : FrameworkElement
{
    public static readonly DependencyProperty ShareProperty = DependencyProperty.Register(nameof(Share), typeof(double), typeof(Ring), new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty FillProperty = DependencyProperty.Register(nameof(Fill), typeof(Brush), typeof(Ring), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty TrackProperty = DependencyProperty.Register(nameof(Track), typeof(Brush), typeof(Ring), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public double Share { get => (double)GetValue(ShareProperty); set => SetValue(ShareProperty, value); }
    public Brush? Fill { get => (Brush?)GetValue(FillProperty); set => SetValue(FillProperty, value); }
    public Brush? Track { get => (Brush?)GetValue(TrackProperty); set => SetValue(TrackProperty, value); }
    public double Thickness = 7;

    public void To(double share)
    {
        share = double.IsFinite(share) ? Math.Clamp(share, 0, 1) : 0;
        Feel.Glide(this, ShareProperty, share, 700);
    }

    protected override void OnRender(DrawingContext dc)
    {
        double size = Math.Min(ActualWidth, ActualHeight), r = (size - Thickness) / 2;
        if (r <= 0) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        if (Track != null) dc.DrawEllipse(null, new Pen(Track, Thickness), c, r, r);
        double share = Share;
        if (Fill == null || share < 0.008) return;                          // (less would be a dot that says nothing)
        var pen = new Pen(Fill, Thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        if (share >= 0.9999) { dc.DrawEllipse(null, pen, c, r, r); return; }
        double a = 2 * Math.PI * share;
        var g = new StreamGeometry();
        using (var x = g.Open())
        {
            x.BeginFigure(new Point(c.X, c.Y - r), false, false);
            x.ArcTo(new Point(c.X + r * Math.Sin(a), c.Y - r * Math.Cos(a)), new Size(r, r), 0, share > 0.5, SweepDirection.Clockwise, true, false);
        }
        g.Freeze();
        dc.DrawGeometry(null, pen, g);
    }
}
