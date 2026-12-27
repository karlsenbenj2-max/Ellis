// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Reflection;

namespace Ellis.Engine;

/// <summary>What is inside engine.zip (see native/engine/pack_info.py). Every start needs only this; the zip itself is in
/// Ellis.Pack.dll, which is loaded when the engine has to be unpacked and not before.</summary>
public sealed class EngineInfo
{
    /// <summary>SHA-256 of engine.zip, in lower case.</summary>
    public string Hash { get; }
    /// <summary>Every file with its size.</summary>
    public IReadOnlyDictionary<string, long> Files { get; }
    /// <summary>{"engine.py": "sha256", ...}: the engine's own text files as they are inside this program. The list comes
    /// from here because the unpacked folder can be edited.</summary>
    public string OwnText { get; }

    public EngineInfo(string json)
    {
        var o = (JsonObject)JsonNode.Parse(json)!;
        Hash = (string)o["sha256"]!;
        Files = ((JsonObject)o["files"]!).ToDictionary(x => x.Key, x => (long)x.Value!);
        OwnText = o["own"]!.ToJsonString();
    }

    public static EngineInfo Load()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("engine-info.json")
            ?? throw new InvalidOperationException("engine-info.json is missing from Ellis.exe");
        using var r = new StreamReader(s);
        return new EngineInfo(r.ReadToEnd());
    }

    public static Stream Zip() => Assembly.Load("Ellis.Pack").GetManifestResourceStream("engine.zip")
        ?? throw new InvalidOperationException("engine.zip is missing from Ellis.exe");
}
