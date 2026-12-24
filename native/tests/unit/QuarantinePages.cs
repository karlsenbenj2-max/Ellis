// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
// What the pages show about a file that went into quarantine or came back from it (called by Program.cs).
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using System.Windows.Controls;
using Ellis.Core;
using Ellis.Views;

static class QuarantinePages
{
    const BindingFlags Any = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
    static Store S => Store.I;
    static JsonObject Obj(string s) => (JsonObject)JsonNode.Parse(s);
    static string Json(string path) => JsonValue.Create(path).ToJsonString();
    static object Call(Type t, object o, string name, params object[] a)
    {
        var m = t.GetMethod(name, Any);
        return m == null ? "no " + name : m.Invoke(o, a);
    }

    public static void Run(Action<string, bool, object> check, Action<int> pump)
    {
        Restored(check, pump);
        Finding(check, pump);
        ByItself(check, pump);
        Events(check);
        Notes(check);
    }

    static void Mark(string id) => typeof(Actions).GetMethod("ApplyQuarantineResults", Any)
        .Invoke(null, new object[] { JsonNode.Parse("[{\"id\":\"" + id + "\",\"ok\":true}]"), false });

    /// <summary>A restored file is back on the disk: its row must be open again, and only when it is really there.</summary>
    static void Restored(Action<string, bool, object> check, Action<int> pump)
    {
        S.HandleEvent(Obj("""{"type":"scan_start","label":"Scan","total":3}"""));
        const string path = @"C:\x\bin\..\back.exe";
        S.HandleEvent(Obj($$"""{"type":"scan_result","item":{"id":"q1","path":{{Json(path)}},"name":"back.exe","level":"high","sha256":"aa","verdict":"Suspicious"} }"""));
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"q2","path":"C:\\x\\auto.exe","name":"auto.exe","level":"critical","quarantined":true,"verdict":"Known - QUARANTINED"} }"""));
        S.HandleEvent(Obj("""{"type":"scan_result","item":{"id":"q3","path":"C:\\x\\taken.exe","name":"taken.exe","level":"high","quarantined":true,"verdict":"Suspicious"} }"""));
        Mark("q1");
        pump(200);
        check("a quarantined result is no open threat", S.OpenThreats() == 0, S.OpenThreats());
        var view = new QuarantineView();
        void Restore(string dest, string sha)
        {
            // the stand-in engine answers with the item's id as the place the file went to
            _ = (Task)Call(typeof(QuarantineView), view, "RestoreFlow", new List<JsonObject> { Obj($$"""{"id":{{Json(dest)}},"name":"x","level":"medium","sha256":"{{sha}}"}""") });
            pump(400);
        }
        Restore(@"C:\X\back.exe", "bb");
        check("another file at that place opens nothing", S.OpenThreats() == 0, S.OpenThreats());
        Restore(@"C:\x\taken (restored).exe", "");
        check("a file that came back under another name opens nothing", S.OpenThreats() == 0, S.OpenThreats());
        Restore(@"C:\X\back.exe", "AA");
        check("a restored file is an open threat again", S.OpenThreats() == 1 && !J.Bool(S.Results["q1"], "quarantined"), S.OpenThreats());
        Restore(@"C:\x\auto.exe", "");
        check("... also one Ellis had moved by itself", !J.Bool(S.Results["q2"], "quarantined") && J.Str(S.Results["q2"], "verdict") == "Known", S.Results["q2"].ToJsonString());
    }

    /// <summary>System check: a file quarantined from that page is dealt with there as well.</summary>
    static void Finding(Action<string, bool, object> check, Action<int> pump)
    {
        var page = new CheckView();
        S.HandleEvent(Obj("""{"type":"findings","label":"x","items":[{"id":"f90","level":"high","title":"A","path":"C:\\x\\start.exe"},{"id":"f91","level":"high","title":"B"}]}"""));
        Mark("f90");
        pump(200);
        check("a finding whose file is in quarantine is no longer counted", S.SeriousFindings() == 1, S.SeriousFindings());
        var fs = new List<JsonObject> { S.Findings["f90"] };
        Call(typeof(CheckView), page, "CheckDetail", fs);
        var b = Buttons((StackPanel)typeof(CheckView).GetField("_detail", Any).GetValue(page)).FirstOrDefault(x => (x.Content as string ?? "").StartsWith("Quarantine"));
        check("... and its button cannot be pressed again", b != null && !b.IsEnabled, b?.Content);
    }

    static IEnumerable<Button> Buttons(object o)
    {
        if (o is Button b) yield return b;
        if (o is Panel p) foreach (var c in p.Children) foreach (var x in Buttons(c)) yield return x;
        if (o is Border d) foreach (var x in Buttons(d.Child)) yield return x;
    }

    /// <summary>Ellis quarantined something by itself while the Quarantine page was open.</summary>
    static void ByItself(Action<string, bool, object> check, Action<int> pump)
    {
        _ = S.RefreshState();
        pump(500);
        _ = S.Call("hold", 1);
        _ = S.RefreshState();
        pump(800);
        check("a new count fetches the list", S.QItems.Count == 1, S.QItems.Count);
        _ = S.Call("hold", 2);
        S.HandleEvent(Obj("""{"type":"rt_event","item":{"id":"e90","level":"critical","title":"New download: x - QUARANTINED automatically","quarantined":true,"path":"C:\\x\\e.exe"}}"""));
        pump(800);
        check("an automatic quarantine fetches the list", S.QItems.Count == 2, S.QItems.Count);
        _ = S.Call("hold", 0);
        _ = S.RefreshState();
        pump(800);
        check("... and the list is empty again", S.QItems.Count == 0, S.QItems.Count);
    }

    /// <summary>Entries of the saved history have no item in the engine; and what counts as a file.</summary>
    static void Events(Action<string, bool, object> check)
    {
        var sel = new List<JsonObject>
        {
            Obj("""{"id":"e1","path":"C:\\x\\a.exe","level":"high"}"""), Obj("""{"path":"C:\\x\\b.exe","level":"high","past":true}"""),
            Obj("""{"id":"e3","path":"C:\\x\\noending","level":"high","result_id":"r3"}"""), Obj("""{"id":"e4","path":"HKCU\\Run","level":"high"}"""),
        };
        var r = Call(typeof(RealtimeView), null, "CanQuarantine", sel);
        var got = r is ValueTuple<List<JsonObject>, int> t ? string.Join(",", t.Item1.Select(e => J.Str(e, "id"))) + " " + t.Item2 : r.ToString();
        check("only events the engine knows are sent to quarantine", got == "e1,e3 1", got);
        check("a longer file type is a file", Fmt.IsFilePath(@"C:\Users\x\Downloads\a.appinstaller") && Fmt.IsFilePath(@"c:\x\b.Search-MS"), null);
        check("a folder with a long ending is not", !Fmt.IsFilePath(@"C:\Tools\my.application-data") && !Fmt.IsFilePath(@"C:\Tools\org.eclipse.platform"), null);
    }

    /// <summary>The restore question promises Windows' warning only for files that have the download mark.</summary>
    static void Notes(Action<string, bool, object> check)
    {
        var web = Obj("""{"zone":"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/"}"""); var usb = Obj("""{"zone":""}""");
        string Note(params JsonObject[] m) => (string)Call(typeof(QuarantineView), null, "SafeNote", m.ToList());
        check("a downloaded file keeps its warning", Note(web).EndsWith("Windows will still treat it as downloaded."), Note(web));
        check("a file without the mark gets no such promise", Note(usb).Contains("will not warn"), Note(usb));
        check("nor does a mixed selection", Note(web, usb).Contains("may not warn about all"), Note(web, usb));
    }
}
