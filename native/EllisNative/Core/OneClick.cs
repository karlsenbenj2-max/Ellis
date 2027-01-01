// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;

namespace Ellis.Core;

/// <summary>
/// A double-click, and a key that is held down, count as one press of a button. Otherwise the second click starts the same thing once more,
/// or hits whatever has come under the mouse meanwhile: another file's button, or "Delete" in the question that has just opened.
/// For all buttons of the app and of Setup (not for switches and ticks: there the second click is easily seen and taken back).
/// </summary>
public static class OneClick
{
    /// <summary>Shorter than a person needs to press twice on purpose; most double-clicks take 0.1 to 0.2 seconds.</summary>
    public const int Within = 300;

    /// <summary>Set on a button that is meant to be pressed twice ("Skip setup").</summary>
    public static readonly DependencyProperty TwiceProperty = DependencyProperty.RegisterAttached("Twice", typeof(bool), typeof(OneClick), new PropertyMetadata(false));
    public static T Twice<T>(T b) where T : UIElement { b.SetValue(TwiceProperty, true); return b; }

    static bool _on;
    static int _last;
    static bool _any;

    public static void Watch()
    {
        if (_on) return;
        _on = true;
        EventManager.RegisterClassHandler(typeof(Button), UIElement.PreviewMouseLeftButtonDownEvent, new MouseButtonEventHandler((o, e) =>
        {
            if (Again(e.Timestamp) && !(bool)((Button)o).GetValue(TwiceProperty)) e.Handled = true;
        }));
        EventManager.RegisterClassHandler(typeof(Button), UIElement.PreviewKeyDownEvent, new KeyEventHandler((_, e) =>
        {
            if (e.IsRepeat && (e.Key is Key.Enter or Key.Space)) e.Handled = true;
        }));
    }

    /// <summary>Is this press the second half of a double-click? (One that is left out does not count as the first of the next.)</summary>
    public static bool Again(int at)
    {
        if (_any && unchecked((uint)(at - _last)) < Within) return true;
        _last = at; _any = true;
        return false;
    }

    static readonly HashSet<string> _running = new();

    /// <summary>Runs something unless the same is still under way: pressed again while the engine is busy or Windows asks, it is not done twice.</summary>
    public static async Task Alone(string what, Func<Task> run)
    {
        if (!_running.Add(what)) return;
        try { await run(); } finally { _running.Remove(what); }
    }
}
