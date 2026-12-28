// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Text.Json.Nodes;

namespace Ellis.Core;

/// <summary>What to do about a result, in one or two sentences for somebody who does not want to read the reasons. It never says
/// that a file is safe or harmful: Ellis can be wrong either way.</summary>
public static class Advice
{
    public static string ForFile(JsonObject it)
    {
        if (J.Bool(it, "quarantined")) return "Nothing more to do. It is in quarantine and cannot run; you can put it back from there.";
        if (J.Bool(it, "allowed")) return "Nothing to do. You allowed this file.";
        if (J.Bool(it, "known_malware")) return "Quarantine it. A threat list or a scanner reports this file as malware.";
        if (J.Bool(it, "bomb")) return "Do not unpack it. Quarantine it if you were not expecting it.";
        return J.Str(it, "level") switch
        {
            "critical" or "high" => "Do not open it. Quarantine it, unless you know exactly where it came from. You can put it back later.",
            "medium" => "Be careful with it. If you do not know this file, quarantine it. If you know it and trust where it came from, choose Allow.",
            _ when J.Str(it, "error") != "" || J.Bool(it, "incomplete") => "Ellis could not check all of it. Open it only if you trust where it came from.",
            _ => "Nothing to do. Ellis found no strong signs of danger.",
        };
    }

    /// <summary>For a finding of the system check that has no advice of its own.</summary>
    public static string ForFinding(JsonObject it)
    {
        if (J.Bool(it, "quarantined")) return "Nothing more to do. The file is in quarantine and cannot run.";
        if (Fmt.Rank(J.Str(it, "level")) < 3) return "Nothing to do. This is for your information.";
        return Fmt.IsFilePath(J.Str(it, "path"))
            ? "If you do not recognise it, quarantine the file. If you know it, you can leave it."
            : "Look at the details below. If you did not set this up yourself, ask somebody you trust with computers.";
    }
}
