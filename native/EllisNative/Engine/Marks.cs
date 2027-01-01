// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Riza Karlsen
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Ellis.Engine;

/// <summary>
/// Invisible characters that turn the text after them around: with one of them a file called "invoice", mark, "fdp.exe" is shown as
/// "invoiceexe.pdf". The engine warns about such names, but the window would still show the lie. So they are written out as [U+202E]
/// in everything that comes from the engine (protect.py, visible, does the same for what Windows shows), and put back in what goes to it.
/// </summary>
public static class Marks
{
    static readonly Regex Turns = new("[\u202B\u202D\u202E\u2067]");
    static readonly Regex InLine = new(@"[\u202B\u202D\u202E\u2067]|\\u20(?:2[bBdDeE]|67)");
    static readonly Dictionary<string, string> _was = new();

    public static string Shown(string s)
    {
        if (!Turns.IsMatch(s)) return s;
        var shown = Turns.Replace(s, m => $"[U+{(int)m.Value[0]:X4}]");
        lock (_was) { if (_was.Count > 5000) _was.Clear(); _was[shown] = s; }
        return shown;
    }

    /// <summary>The engine's answer as the window may show it. line: as it came, to see quickly that there is nothing to do.</summary>
    public static void Out(JsonNode? n, string line) { if (InLine.IsMatch(line)) Each(n, Shown); }

    /// <summary>What goes to the engine, with the names as they really are.</summary>
    public static void Back(JsonNode? n)
    {
        lock (_was) if (_was.Count == 0) return;
        Each(n, s => { lock (_was) return _was.TryGetValue(s, out var w) ? w : s; });
    }

    static void Each(JsonNode? n, Func<string, string> change)
    {
        if (n is JsonObject o)
            foreach (var k in o.Select(x => x.Key).ToList())
            {
                if (Text(o[k], out var s)) { if (change(s) is var t && t != s) o[k] = t; }
                else Each(o[k], change);
            }
        else if (n is JsonArray a)
            for (int i = 0; i < a.Count; i++)
            {
                if (Text(a[i], out var s)) { if (change(s) is var t && t != s) a[i] = t; }
                else Each(a[i], change);
            }
    }

    static bool Text(JsonNode? n, out string s) { s = ""; return n is JsonValue v && v.TryGetValue(out s!); }
}
