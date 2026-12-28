// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
namespace Ellis.Core;

/// <summary>The simple and the full view. The simple one leaves out what needs some knowledge: points, fingerprints, keys, the names of
/// Ellis's own parts and two pages of the menu. It never hides a risk, and it changes nothing about how Ellis protects.
/// A new Ellis starts with the simple view; one that was there before keeps the full one.</summary>
public static class Ease
{
    public static bool Simple { get; private set; }
    public static event Action? Changed;

    /// <summary>Follows the saved setting.</summary>
    public static void Look()
    {
        bool now = Pending.Saved("ui_view")?.ToString() == "simple";
        if (now == Simple) return;
        Simple = now;
        Changed?.Invoke();
        Store.I.Mark("side", "navn", "overview", "scan", "check", "realtime", "rtlog", "quarantine", "blocked", "harden", "settings", "other");
    }

    /// <summary>The switch at the foot of the menu: it takes effect at once.</summary>
    public static async Task Set(bool simple)
    {
        if (!await Pending.Save("ui_view", simple ? "simple" : "full")) return;
        Pending.Items.Remove("ui_view");
        Look();
        Pending.RaiseChanged();
    }
}
