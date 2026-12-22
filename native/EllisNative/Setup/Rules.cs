// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Reflection;
using System.Security.Cryptography;

using System.Text;

namespace Ellis.Setup;

/// <summary>
/// The rules and the Terms of Use Setup shows, and the agreement record it shares with the app (agreement.py:
/// %LOCALAPPDATA%\Ellis\agreement.txt). build-engine.ps1 writes setup-rules.json from agreement.py and TERMS.md, so
/// there is one source for the wording; the digest is checked here so a stale copy can't be recorded as agreed.
/// </summary>
public static class Rules
{
    public static string TermsVersion { get; private set; } = "";
    public static string Title { get; private set; } = "Read this before you use Ellis";
    /// <summary>The sentence next to the tick box (agreement.CONFIRM).</summary>
    public static string Confirm { get; private set; } = "";
    public static List<string> List { get; } = new();
    public static string Digest { get; private set; } = "";
    public static string TermsText { get; private set; } = "";
    public static bool Loaded { get; private set; }

    static Rules()
    {
        try
        {
            using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("setup-rules.json");
            if (s == null) return;
            var j = JsonNode.Parse(s)!.AsObject();
            TermsVersion = j["terms_version"]!.GetValue<string>();
            Title = j["title"]?.GetValue<string>() ?? Title;
            Confirm = j["confirm"]!.GetValue<string>();
            foreach (var r in j["rules"]!.AsArray()) List.Add(r!.GetValue<string>());
            Digest = j["digest"]!.GetValue<string>();
            TermsText = j["terms"]?.GetValue<string>() ?? "";
            // same text() and digest() as agreement.py
            var mine = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Text()))).ToLowerInvariant();
            Loaded = mine == Digest && List.Count > 0 && TermsText.Trim().Length > 0;
        }
        catch { Loaded = false; }
    }

    public static string Text() => string.Join("\n", List.Select((r, i) => $"{i + 1}. {r}"));

    static string Now()
    {
        var n = DateTimeOffset.Now;
        var o = n.Offset;
        var z = (o < TimeSpan.Zero ? "-" : "+") + Math.Abs(o.Hours).ToString("00") + Math.Abs(o.Minutes).ToString("00");
        return n.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " " + z;
    }

    static string RecordPath(string dataDir) => System.IO.Path.Combine(dataDir, "agreement.txt");

    /// <summary>True when this terms version was agreed to on this computer (agreement.accepted).</summary>
    public static bool Accepted(string dataDir)
    {
        try { return Loaded && File.ReadLines(RecordPath(dataDir)).Any(l => l.Contains($"|terms version {TermsVersion}|")); }
        catch { return false; }
    }

    /// <summary>Adds a line (agreement.record); earlier lines are kept as a history.</summary>
    public static string Record(string dataDir, string product)
    {
        Directory.CreateDirectory(dataDir);
        var line = $"{Now()}|{product}|terms version {TermsVersion}|rules sha256 {Digest}|terms sha256 {TermsSha()}";
        File.AppendAllText(RecordPath(dataDir), line + "\n", new UTF8Encoding(false));
        return line;
    }

    /// <summary>What Setup logs when the terms are accepted: date, version, the terms' own version line and the SHA-256
    /// of the exact text shown (setup.py terms_stamp).</summary>
    public static string TermsStamp()
    {
        var m = Regex.Match(TermsText, @"^Terms version (.+)$", RegexOptions.Multiline);
        return $"{Now()}, Ellis {Inst.Version}, terms version {(m.Success ? m.Groups[1].Value.Trim() : "unknown")}, terms SHA-256 {TermsSha()}";
    }

    /// <summary>SHA-256 of the full terms as shown (agreement.terms_digest).</summary>
    static string TermsSha() => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(TermsText))).ToLowerInvariant();
}
