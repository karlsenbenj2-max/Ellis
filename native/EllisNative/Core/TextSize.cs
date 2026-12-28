// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Media;

namespace Ellis.Core;

/// <summary>Text size (Settings, Appearance): normal, large or extra large. The whole window grows with the text, like the zoom of
/// a browser, so nothing is cut off. On a small screen it stops where the pages would no longer fit.</summary>
public static class TextSize
{
    public static readonly (string key, string name, double factor)[] All =
        { ("normal", "Normal", 1), ("large", "Large", 1.15), ("xlarge", "Extra large", 1.3) };

    /// <summary>What a page needs, in units of the normal size.</summary>
    public const double PageWidth = 980, PageHeight = 560;

    public static double Factor { get; private set; } = 1;
    public static event Action? Changed;

    public static void Apply(string? key)
    {
        var wa = SystemParameters.WorkArea;
        var f = Fit(All.FirstOrDefault(x => x.key == key).factor, wa.Width, wa.Height);
        if (f == Factor) return;
        Factor = f;
        var scale = new ScaleTransform(f, f);
        scale.Freeze();
        Application.Current.Resources["TextScale"] = scale;      // tooltips are outside the window (Styles.xaml)
        Changed?.Invoke();
    }

    /// <summary>The factor that this screen has room for.</summary>
    public static double Fit(double wanted, double width, double height) =>
        Math.Max(1, Math.Min(wanted, Math.Floor(Math.Min(width / PageWidth, height / PageHeight) * 100) / 100));

    /// <summary>Shows an element at the chosen size.</summary>
    public static void Set(FrameworkElement e) => e.LayoutTransform = Factor == 1 ? Transform.Identity : new ScaleTransform(Factor, Factor);
}
