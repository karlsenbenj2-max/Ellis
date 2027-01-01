// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;

namespace Ellis.Views;

/// <summary>Shared base for the pages: the store, a heading row (.vh) and helpers.</summary>
public abstract class ViewBase : UserControl, IView
{
    protected Store S => Store.I;
    public abstract string Key { get; }
    public abstract void Render(HashSet<string> dirty);
    public virtual void Shown() { }
    protected bool Visible => S.View == Key;

    /// <summary>The page heading with optional buttons on the right (index.html .vh).</summary>
    protected static FrameworkElement Header(string title, string? sub, params UIElement[] right)
    {
        var dp = new DockPanel { Margin = new Thickness(24, 20, 24, 16), LastChildFill = true };
        var rp = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top };
        foreach (var r in right) { if (r is FrameworkElement fe) { fe.Margin = new Thickness(8, 2, 0, 2); fe.VerticalAlignment = VerticalAlignment.Center; } rp.Children.Add(r); }
        DockPanel.SetDock(rp, Dock.Right);
        dp.Children.Add(rp);
        var left = new StackPanel();
        left.Children.Add(Ui.T(title, "H1"));
        if (!string.IsNullOrEmpty(sub)) { var s = Ui.T(sub, "Lede"); s.Margin = new Thickness(0, 4, 0, 0); left.Children.Add(s); }
        dp.Children.Add(left);
        return dp;
    }

    /// <summary>As wide as the window lets it be, up to 1000 (and its margins of 24), at the left. The cards of all pages end at the same
    /// place then, whatever stands in them: with HorizontalAlignment.Left they would be as wide as their longest line.</summary>
    protected static Grid Wide(FrameworkElement content)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MaxWidth = 1048 });
        g.Children.Add(content);
        return g;
    }

    /// <summary>A page that scrolls as a whole (Overview, Harden, Settings, Tools...).</summary>
    protected static ScrollViewer Scroller(UIElement content)
    {
        return new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Focusable = false };
    }
}
