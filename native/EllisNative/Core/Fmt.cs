// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Globalization;
using System.Text.RegularExpressions;
using System.Windows.Media;

namespace Ellis.Core;

/// <summary>Null-safe readers for engine JSON (the page treated missing values as empty).</summary>
public static class J
{
    public static string Str(JsonNode? o, string key, string dflt = "")
    {
        var n = o is JsonObject obj ? obj[key] : null;
        if (n == null) return dflt;
        if (n is JsonValue v)
        {
            // A file name can hold half of a surrogate pair (NTFS allows it); reading such a string throws.
            try { if (v.TryGetValue(out string? s)) return s ?? dflt; }
            catch (InvalidOperationException) { return "(unreadable text)"; }
            return v.ToJsonString().Trim('"');
        }
        return n.ToJsonString();
    }

    public static long Long(JsonNode? o, string key, long dflt = 0)
    {
        var n = o is JsonObject obj ? obj[key] : null;
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out long l)) return l;
            if (v.TryGetValue(out int i)) return i;        // a value made in code keeps its own type: an int is not a long
            if (v.TryGetValue(out double d)) return (long)d;
            try { if (v.TryGetValue(out string? s) && long.TryParse(s, out var p)) return p; } catch (InvalidOperationException) { }
        }
        return dflt;
    }

    public static double? Num(JsonNode? o, string key)
    {
        var n = o is JsonObject obj ? obj[key] : null;
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out double d)) return d;
            if (v.TryGetValue(out long l)) return l;
            if (v.TryGetValue(out int i)) return i;        // a value made in code keeps its own type: an int is not a long
        }
        return null;
    }

    public static bool Bool(JsonNode? o, string key, bool dflt = false)
    {
        var n = o is JsonObject obj ? obj[key] : null;
        if (n is JsonValue v)
        {
            if (v.TryGetValue(out bool b)) return b;
            if (v.TryGetValue(out long l)) return l != 0;
            if (v.TryGetValue(out int i)) return i != 0;
            try { if (v.TryGetValue(out string? s)) return !string.IsNullOrEmpty(s); } catch (InvalidOperationException) { return true; }
        }
        return n != null && n is not JsonValue ? true : dflt;
    }

    public static JsonObject? Obj(JsonNode? o, string key) => (o as JsonObject)?[key] as JsonObject;
    public static JsonArray Arr(JsonNode? o, string key) => (o as JsonObject)?[key] as JsonArray ?? new JsonArray();

    /// <summary>Port of isOk(): anything but {"ok": false}.</summary>
    public static bool IsOk(JsonNode? r) => r != null && !(r is JsonObject o && o["ok"] is JsonValue v && v.TryGetValue(out bool b) && !b);
    public static bool IsErr(JsonNode? r) => !IsOk(r);
    public static string ErrText(JsonNode? r) => r is JsonObject o && !string.IsNullOrEmpty(Str(o, "error")) ? Str(o, "error") : "Something went wrong.";
}

/// <summary>Formatting and level helpers ported from app.js (num, human, fmtWhen, plural, countLine, rank...).</summary>
public static class Fmt
{
    public static readonly Dictionary<string, int> LevelRank = new() { ["critical"] = 5, ["high"] = 4, ["medium"] = 3, ["low"] = 2, ["ok"] = 1, ["info"] = 0 };
    public static readonly Dictionary<string, string> LevelLabel = new() { ["critical"] = "Critical", ["high"] = "High", ["medium"] = "Medium", ["low"] = "Low", ["ok"] = "OK", ["info"] = "Info" };
    public static int Rank(string? l) => l != null && LevelRank.TryGetValue(l, out var r) ? r : -1;
    public static string Lvl(string? l) => l != null && LevelRank.ContainsKey(l) ? l : "info";
    /// <summary>"unknown" is what a quarantined item has whose details cannot be read: not the same as harmless.</summary>
    public static string Label(string? l) => l == "unknown" ? "Unknown" : LevelLabel[Lvl(l)];

    public static readonly Dictionary<string, string> Kind = new()
    {
        ["pe"] = "Windows program", ["ole"] = "Office document (old format)", ["zip"] = "ZIP archive", ["rar"] = "RAR archive", ["7z"] = "7-Zip archive",
        ["gz"] = "Gzip archive", ["bz2"] = "Bzip2 archive", ["xz"] = "XZ archive", ["tar"] = "TAR archive", ["cab"] = "Cabinet archive",
        ["lnk"] = "Shortcut", ["script"] = "Script", ["pdf"] = "PDF document", ["web"] = "Web page", ["iso"] = "Disk image", ["disk"] = "Disk image",
        ["chm"] = "Compiled help file", ["onenote"] = "OneNote file", ["class"] = "Java class", ["asar"] = "Electron app code",
        ["urlfile"] = "Internet shortcut", ["rtf"] = "RTF document", ["eml"] = "E-mail", ["mso"] = "Packed Office macros", ["access"] = "Access database", ["wim"] = "Windows image", ["xar"] = "XAR archive", ["rawdisk"] = "Disk image",
        ["zst"] = "Zstandard archive", ["lzma"] = "LZMA archive", ["cpio"] = "CPIO archive", ["lha"] = "LHA archive",
        ["other"] = "Other file", ["empty"] = "Empty file", ["cloud"] = "Cloud placeholder (not downloaded)",
    };
    public static string KindLabel(string? k) => k != null && Kind.TryGetValue(k, out var v) ? v : (string.IsNullOrEmpty(k) ? "Unknown" : k);

    static readonly CultureInfo GB = CultureInfo.GetCultureInfo("en-GB");
    public static string Num(long n) => n.ToString("N0", GB);
    public static string Num(double n) => Math.Abs(n % 1) < 1e-9 ? ((long)n).ToString("N0", GB) : n.ToString("#,##0.###", GB);
    public static string Plural(long n, string one, string? many = null) => Num(n) + " " + (n == 1 ? one : (many ?? one + "s"));

    /// <summary>How many files a scan got to. "files" is everything it had listed: a scan that was stopped or failed did
    /// not get through all of that. (Results from before "scanned" existed only have "files".)</summary>
    public static long ScanReached(JsonNode? d) =>
        J.Bool(d, "stopped") || J.Bool(d, "failed") ? J.Long(d, "scanned", J.Long(d, "files")) : J.Long(d, "files");

    /// <summary>What a scan that found nothing risky may say.</summary>
    public static string ScanNothing(JsonNode? d) =>
        !J.Bool(d, "stopped") && !J.Bool(d, "failed") && (J.Long(d, "files") > 0 || J.Long(d, "errors") == 0) ? "Nothing risky found" : ScanReached(d) > 0 ? "Nothing risky in what was checked" : "Nothing was checked";

    /// <summary>The line on the Scan page once a scan has ended.</summary>
    public static string ScanDoneText(string label, JsonNode? d)
    {
        bool stopped = J.Bool(d, "stopped"), cut = stopped || J.Bool(d, "failed");
        long n = ScanReached(d), listed = J.Long(d, "files"), unread = J.Long(d, "errors"), closed = J.Long(d, "folders_unread");
        var secs = J.Num(d, "seconds");
        var took = secs != null ? " in " + (secs < 90 ? Math.Round(secs.Value) + " s" : Math.Round(secs.Value / 60) + " min") : "";
        var parts = CountLine((d as JsonObject)?["counts"]);
        return (label.Length > 0 ? label : "Scan")
            + (!cut ? " finished" + took + ": " + Plural(n, "file") + " checked. "
                : (stopped ? " stopped " : " did not finish (scanner error) ")
                    + (n == 0 ? "before any file was checked." : "after " + (n < listed ? Num(n) + " of the " + Num(listed) + " files it had listed. " : Plural(n, "file") + ". ")))
            + (parts.Count > 0 ? (cut && n == 0 ? " " : "") + string.Join(", ", parts) + "." : cut && n == 0 ? "" : ScanNothing(d) + ".")
            + (unread > 0 ? " " + Plural(unread, "file") + " could not be scanned." : "")
            + (closed > 0 ? " " + Plural(closed, "folder") + " could not be opened." : "");
    }

    /// <summary>The same about the last scan, for the Home page: what follows its date.</summary>
    public static string LastScanText(JsonNode? d)
    {
        long unread = J.Long(d, "errors"), closed = J.Long(d, "folders_unread");
        var parts = CountLine((d as JsonObject)?["counts"]);
        return Plural(ScanReached(d), "file") + (J.Bool(d, "stopped") ? " (stopped early)" : "") + (J.Bool(d, "failed") ? " (did not finish: scanner error)" : "")
            + " · " + (parts.Count > 0 ? string.Join(", ", parts) : ScanNothing(d).ToLowerInvariant())
            + (unread > 0 ? " · " + Plural(unread, "file") + " could not be scanned" : "")
            + (closed > 0 ? " · " + Plural(closed, "folder") + " could not be opened" : "");
    }

    /// <summary>human(): bytes, KB, MB, GB, TB.</summary>
    public static string Human(double? b0)
    {
        if (b0 == null || double.IsNaN(b0.Value)) return "";
        double b = b0.Value; string[] u = { "bytes", "KB", "MB", "GB", "TB" }; int i = 0;
        while (b >= 1024 && i < u.Length - 1) { b /= 1024; i++; }
        return (i == 0 ? Num(b) : b.ToString(b < 10 ? "0.0" : "0", CultureInfo.InvariantCulture)) + " " + u[i];
    }

    static readonly string[] Mon = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    public static DateTime? ToDate(JsonNode? v)
    {
        if (v is not JsonValue jv) return null;
        if (jv.TryGetValue(out double d)) return DateTimeOffset.FromUnixTimeMilliseconds((long)(d < 1e12 ? d * 1000 : d)).LocalDateTime;
        if (jv.TryGetValue(out long l)) return DateTimeOffset.FromUnixTimeMilliseconds(l < 1_000_000_000_000 ? l * 1000 : l).LocalDateTime;
        if (jv.TryGetValue(out string? s) && !string.IsNullOrEmpty(s))
        {
            s = s.Replace(' ', 'T');
            if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dto)) return dto.LocalDateTime;
        }
        return null;
    }
    public static DateTime? ToDate(string? s) => string.IsNullOrEmpty(s) ? null : ToDate(JsonValue.Create(s));
    static string Raw(JsonNode? v) => v is JsonValue jv && jv.TryGetValue(out string? s) ? s ?? "" : v?.ToJsonString() ?? "";

    static string Pad(int n) => n.ToString("00");

    /// <summary>fmtWhen: "today at 15:04", "yesterday at 15:04", "5 Dec 2026, 15:04".</summary>
    public static string When(JsonNode? v)
    {
        var d0 = ToDate(v);
        if (d0 == null) return Raw(v);
        var d = d0.Value; var now = DateTime.Now;
        var hm = Pad(d.Hour) + ":" + Pad(d.Minute);
        if (d.Date == now.Date) return "today at " + hm;
        if (d.Date == now.Date.AddDays(-1)) return "yesterday at " + hm;
        return d.Day + " " + Mon[d.Month - 1] + " " + d.Year + ", " + hm;
    }
    public static string When(string? s) => When(s == null ? null : JsonValue.Create(s));

    /// <summary>fmtShort: "5 Dec 2026  15:04".</summary>
    public static string Short(JsonNode? v)
    {
        var d0 = ToDate(v);
        if (d0 == null) return Raw(v);
        var d = d0.Value;
        return d.Day + " " + Mon[d.Month - 1] + " " + d.Year + "  " + Pad(d.Hour) + ":" + Pad(d.Minute);
    }

    /// <summary>fmtTime: "15:04:05" today, else "5 Dec 15:04".</summary>
    public static string TimeOf(JsonNode? v)
    {
        var raw = Raw(v);
        if (Regex.IsMatch(raw, @"^\d{1,2}:\d{2}(:\d{2})?$")) return raw;
        var d0 = ToDate(v);
        if (d0 == null) return raw;
        var d = d0.Value;
        var t = Pad(d.Hour) + ":" + Pad(d.Minute) + ":" + Pad(d.Second);
        return d.Date == DateTime.Now.Date ? t : d.Day + " " + Mon[d.Month - 1] + " " + t[..5];
    }

    public static string DayMonth(DateTime d) => d.Day + " " + Mon[d.Month - 1];
    public static string MonthName(int m) => Mon[m - 1];

    public static string ParentOf(string? p)
    {
        var s = p ?? ""; int i = Math.Max(s.LastIndexOf('\\'), s.LastIndexOf('/'));
        return i > 0 ? s[..i] : s;
    }
    public static string BaseOf(string? p)
    {
        var s = p ?? ""; int i = Math.Max(s.LastIndexOf('\\'), s.LastIndexOf('/'));
        return i >= 0 ? s[(i + 1)..] : s;
    }
    // The file types Ellis checks whose ending is longer than 6 characters or has a hyphen (engine.py, INTERESTING_EXT).
    // They are listed one by one: a looser pattern would take a folder such as "C:\Tools\my.application-data" for a file.
    const string LongTypes = "msixbundle|appxbundle|appinstaller|search-ms|library-ms|searchconnector-ms|settingcontent-ms|application|appref-ms|diagcab|website|themepack|deskthemepack";
    public static bool IsFilePath(string? p) => p != null && Regex.IsMatch(p.Trim(), @"^[a-z]:\\.+\.([a-z0-9]{1,6}|" + LongTypes + ")$", RegexOptions.IgnoreCase);

    public static List<string> CountLine(JsonNode? counts, IEnumerable<string>? order = null)
    {
        var parts = new List<string>();
        foreach (var k in order ?? new[] { "critical", "high", "medium" })
        {
            long n = J.Long(counts, k);
            if (n > 0) parts.Add(Num(n) + " " + k);
        }
        return parts;
    }

    // ---- level colours (follow the theme)
    public static Brush LevelBrush(string? level) => Theme.Brush(LevelKey(level));

    /// <summary>The name of a level's colour in the look that is on.</summary>
    public static string LevelKey(string? level) => Lvl(level) switch
    {
        "critical" => "Critical", "high" => "High", "medium" => "Medium", "low" => "Low", "ok" => "Ok", _ => "Info",
    };
}
