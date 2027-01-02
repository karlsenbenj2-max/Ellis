// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Text;

namespace Ellis.Core;

/// <summary>One prepared answer (Resources/answers.json). State names what PcAnswers can say about this PC; Text is what is
/// said when that is not known.</summary>
public sealed class Answer
{
    public string Id = "", Topic = "", Question = "", Words = "", Text = "", State = "";
    public List<string> Also = new(), Steps = new(), Related = new();
    /// <summary>What a button opens: "page:scan", "setting:Look" (the name of the row) or "log" (the event log).</summary>
    public List<(string Label, string Target)> Buttons = new();
}

/// <summary>Sure: Best answers the question. Unsure: Near has the closest ones, and none is claimed to be right.
/// Outside: nothing here fits. Polite: no question at all, such as "thanks".</summary>
public enum Certainty { Sure, Unsure, Outside, Polite }

public sealed class Reply
{
    public Certainty How;
    public Answer? Best;
    public List<Answer> Near = new();
    public double Score;
}

/// <summary>Finds the prepared answer that fits a question. Everything happens in this process: no network, nothing is
/// kept or written. No WPF in here, so that it can be tested alone.
///
/// A question is cut into words, words with the same meaning become one (Same), endings go (Stem) and mistakes are
/// put right against the words the answers use. Each answer is then compared with it: how much of the question one of
/// its wordings covers and the other way round, and how much of the question occurs anywhere in the answer. A rare word
/// counts for more than one that many answers have. A word that no answer knows counts against all of them, so a
/// question about something else stays below the line.</summary>
public sealed class Questions
{
    public readonly List<(string Id, string Name)> Topics = new();
    public readonly List<Answer> All = new();
    readonly Dictionary<string, Answer> _byId = new();
    readonly List<Answer> _outside = new();             // questions about other things: no answer, and no Id. They keep a near miss from winning
    readonly List<Entry> _entries = new();
    readonly Dictionary<string, double> _weight = new();
    readonly HashSet<string> _spelled = new();          // words as they are written in the answers: what a mistake is put right to
    readonly Dictionary<int, List<string>> _byLength = new();
    double _strange = 5;                                // what a word weighs that no answer has

    const double SureAt = 0.5, AheadAt = 0.32, Ahead = 0.08, UnsureAt = 0.25;

    sealed class Entry
    {
        public Answer A = null!;
        public int From, Count;                         // its wordings, by their number
        public HashSet<string> Alone = new();           // words that are a question by themselves: "quarantine?"
    }

    // Where a word occurs, so that a question is compared only with what has something in common with it.
    readonly Dictionary<string, List<(int Wording, float Weight)>> _inWordings = new();
    readonly Dictionary<string, List<(int Entry, float Part)>> _inEntries = new();
    readonly Dictionary<string, HashSet<int>> _pairs = new();       // two words in a row ("do i", "is my"): they tell "is it on?" from "how do I turn it on?"
    readonly List<double> _sums = new();                            // what the words of a wording weigh together

    static Questions? _one;
    public static Questions I => _one ??= Load();

    static Questions Load()
    {
        using var s = typeof(Questions).Assembly.GetManifestResourceStream("answers.json") ?? throw new FileNotFoundException("answers.json is not in this program");
        using var r = new StreamReader(s, Encoding.UTF8);
        return new Questions(r.ReadToEnd());
    }

    public Questions(string json)
    {
        var root = JsonNode.Parse(json) as JsonObject ?? throw new InvalidDataException("answers.json is not an object");
        static List<string> Texts(JsonNode? o, string key) => J.Arr(o, key).Select(x => x?.ToString() ?? "").Where(x => x != "").ToList();
        foreach (var t in J.Arr(root, "topics")) Topics.Add((J.Str(t, "id"), J.Str(t, "name")));
        foreach (var o in J.Arr(root, "answers"))
        {
            var a = new Answer
            {
                Id = J.Str(o, "id"), Topic = J.Str(o, "topic"), Question = J.Str(o, "question"), Words = J.Str(o, "words"), Text = J.Str(o, "answer"),
                State = J.Str(o, "state"), Also = Texts(o, "also"), Steps = Texts(o, "steps"), Related = Texts(o, "related"),
                Buttons = J.Arr(o, "buttons").Select(b => (J.Str(b, "label"), J.Str(b, "target"))).ToList(),
            };
            All.Add(a);
            _byId[a.Id] = a;
        }
        foreach (var o in J.Arr(root, "outside"))
            if (Texts(o, "ways") is { Count: > 0 } w) _outside.Add(new Answer { Question = w[0], Also = w.Skip(1).ToList() });
        Learn();
    }

    public Answer? Find(string? id) => id != null && _byId.TryGetValue(id, out var a) ? a : null;

    // ---------------------------------------------------------------- words

    /// <summary>Said in several words, meant as one. Replaced in this order.</summary>
    static readonly (string From, string To)[] Phrases =
    {
        ("e mail", "email"), ("real time", "realtime"), ("pop up", "popup"), ("pop ups", "popups"), ("wi fi", "wifi"), ("start up", "startup"), ("add on", "addon"),
        ("add ons", "addons"), ("get rid of", "remove"), ("got rid of", "remove"), ("do not want", "disable"), ("dont want", "disable"), ("system tray", "tray"),
        ("smart screen", "smartscreen"), ("virus total", "virustotal"), ("anti virus", "antivirus"), ("auth key", "authkey"), ("look up", "lookup"),
        ("look ups", "lookup"), ("up to date", "newest"), ("full screen", "fullscreen"), ("by itself", "itself"), ("by themselves", "itself"), ("on its own", "itself"),
        ("double check", "doublecheck"), ("task manager", "taskmanager"), ("pen drive", "usb"), ("memory stick", "usb"), ("remote access", "remoteaccess"),
        ("open source", "opensource"), ("source code", "opensource"), ("right click", "rightclick"), ("screen reader", "screenreader"), ("play store", "playstore"),
        ("false positive", "falsealarm"), ("false alarm", "falsealarm"), ("wrong detection", "falsealarm"), ("shut up", "quiet"), ("shut down", "quit"),
        ("credit card", "card"), ("how much", "howmuch"), ("how many", "howmany"), ("how long", "howlong"), ("how often", "howoften"), ("how far", "howfar"),
        ("start page", "homepage"), ("search engine", "searchengine"), ("machine learning", "machinelearning"), ("right now", "now"), ("at the moment", "now"),
        ("windows defender", "defender"), ("microsoft defender", "defender"), ("new version", "update"), ("newer version", "update"), ("latest version", "newest"),
        ("restore point", "restorepoint"), ("system restore", "restorepoint"), ("system check", "systemcheck"), ("weekly check", "weeklycheck"),
        ("threat list", "threatlist"), ("threat lists", "threatlist"), ("text size", "textsize"), ("font size", "textsize"), ("fully close", "quit"),
        ("close completely", "quit"), ("hard drive", "disk"), ("hard disk", "disk"), ("no longer", "not"), ("walk me through", "explain"), ("carry on", "continue"), ("carries on", "continue"), ("go on", "continue"), ("locked up", "quarantine"), ("lock up", "quarantine"), ("blown up", "crash"), ("held back", "pause"), ("greyed out", "grey"), ("log on", "login"), ("attack surface", "hardening"), ("recycle bin", "recyclebin"), ("core isolation", "memoryintegrity"), ("memory integrity", "memoryintegrity"), ("boot time", "offline"), ("user account", "account"), ("as well", "too"), ("another time", "again"), ("log in", "login"), ("sign in", "login"), ("switched on", "enable"), ("turned on", "enable"), ("switched off", "off"), ("turned off", "off"), ("put off", "disable"), ("take off", "disable"), ("shut off", "disable"), ("print out", "print"), ("any more", ""), ("at all", ""), ("a lot of", "many"),
    };

    /// <summary>Words that mean the same here. The first stands for all.</summary>
    static readonly string[] Groups =
    {
        "virus malware trojan worm viruses", "remove delete erase wipe clear empty ditch dump throw", "uninstall deinstall", "disable deactivate stop disabled",
        "enable activate activated enabled", "email mail mails emails", "pc computer laptop machine notebook desktop computers", "program app application software exe executable apps",
        "picture photo image jpg pictures pics", "popup notification popups notifications", "safe secure harmless", "slow sluggish lag laggy slower",
        "scam fraud scammer fraudster scammed", "call phone rang telephone called caller phoned phones", "usb pendrive thumbdrive", "folder directory folders", "frozen freeze hang stuck hangs hanging froze freezes",
        "extension addon plugin addons", "wifi wlan wireless", "colour color", "theme look design appearance", "big large bigger larger", "restore recover undelete",
        "quit exit terminate", "encrypted encrypt encrypts", "ransomware ransom", "ad advertising advertisement ads adblocker", "password passwords passcode", "old earlier previous older",
        "allow trust whitelist trusted", "skip exclude ignore exception exceptions except exclusions", "newest latest", "pause hold holding paused pausing held", "infected hacked compromised hacker hackers criminal criminals", "admin administrator administrators",
        "screenshot screengrab", "cost price costs pay paid", "language languages german spanish french english", "hash fingerprint sha256 checksum sha hashes", "site website webpage homepage",
        "letter letters font writing", "reminder remind nag nagging reminding", "strange weird odd suspicious dodgy sketchy fishy shady sus", "maker author developer", "wrong mistake mistaken incorrect",
        "camera webcam", "bank money", "windows win", "update upgrade updates", "location located stored", "detect recognise recognize", "save store", "quiet silent", "child kid son daughter kids children", "start boot reboot launch",
        "print printer", "trick fake counterfeit", "grandson grandchild", "include contain contains included inside", "compare difference versus vs differ", "complain complaint", "glitch bug", "ask question questions", "secretly secret", "total entire whole complete completely entirely", "quick short fast", "afternoon hour", "instead replace replacement", "necessary required", "exclusion skip", "phish phishing", "sign signature signed unsigned", "corner popup", "box window dialog", "install installing installed installation installer setup", "sound noise loud noisy", "rate rating rated ratings", "automatic automatically auto automated", "nvda narrator screenreader", "help support assist assistance", "contact reach", "protect guard defend shield guarding protecting", "explain describe explanation", "sure guarantee certain guaranteed",
        "gone vanish vanished disappear disappeared missing lost", "quarantine quarantined quarantining jail jailed isolated isolate prison", "undo revoke withdraw reverse revert", "flagged detected marked flag", "silent mute silence", "warning alert warn warned warns",
        "blank white", "microphone mic", "setting configuration option configure preference preferences options config", "real genuine legit legitimate original authentic", "broken break broke breaks damaged",
        "blind eyes eyesight", "drive drives", "log record protocol logs", "delay wait waits waiting delayed", "worry worried scared afraid", "battery power", "buy purchase bought order", "company business office firm employer",
        "begin started", "checkup healthy health", "money dollars euros dollar euro cash", "invoice bill", "game games gaming gamer", "document documents", "connected connect connection connections", "version build release", "hour hours minute minutes",
        "driver drivers", "music song songs", "movie film films movies video videos netflix youtube", "often frequently regularly", "asks asking", "annoying annoy annoys nerves crazy", "chatgpt gpt gemini copilot siri",
        "norton mcafee avast avg avira kaspersky bitdefender eset sophos panda", "instagram facebook tiktok snapchat twitter discord whatsapp telegram", "amazon paypal ebay", "chrome firefox edge opera brave safari", "cloud online", "scan scanning scanned scans",
    };

    /// <summary>Small words that say little about what is meant.</summary>
    const string Small = "a an the is are am was were be been do does did i me my mine you your u it its this that these those them they he she him his her we us our to of in on at for with from by "
        + "and or but so if then than as not no yes please pls can could would should will shall may might must have has had there here s t m re ve ll d im ive dont doesnt didnt cant wont isnt arent ill id couldnt shouldnt wouldnt hasnt havent hadnt wasnt werent aint cannot thats theres hes shes theyre youre youve itll theyve gonna gotta lemme gimme kinda half quite rather please somehow anyway probably basically literally honestly suddenly apparently currently usually sometimes often around inside next each both few several plenty enough sort kind idk btw lol omg hmm yeah yep nope bro dude mate sir dear hallo greetings "
        + "just also too very really some any all now ok okay well hey hi hello one thing things something stuff smth anything everything what whats how why when where who whom which hows wheres r ur "
        + "about into out up down over after before again still even only ever always never more most much many lot bit while because since until without within between during "
        + "get got gets getting go goes going went come came make makes made take takes took put puts let lets want wants wanted wanna need needs like likes say says said tell tells told "
        + "know knows think thinks see sees look looks find found give gave use uses used using turn switch keep keeps kept happen happens happened mean means meant try tried ask asks "
        + "someone somebody anyone person people guy man woman friend brother sister mother father mom dad wife husband time times day days today yesterday week ago last next first "
        + "good bad nice new same other another such own way sure maybe lately actually exactly already yet soon ellis work works working doing done there's";

    /// <summary>Of the small words, those that still tell one question from another.</summary>
    static readonly Dictionary<string, double> SmallWeight = new()
    {
        ["how"] = .8, ["what"] = .7, ["whats"] = .7, ["why"] = 1.3, ["when"] = 1.3, ["where"] = 1.5, ["who"] = 1.5, ["which"] = 1, ["new"] = 1.1, ["last"] = 1.4, ["now"] = 1.1,
        ["bad"] = .9, ["good"] = .9, ["work"] = .9, ["works"] = .9, ["working"] = .9, ["all"] = .7, ["next"] = 1, ["happens"] = .8, ["first"] = .9, ["other"] = .8, ["another"] = .9, ["found"] = 1,
        ["find"] = .8, ["my"] = .35, ["not"] = .4, ["ellis"] = .5, ["again"] = .7, ["need"] = .7, ["without"] = 1, ["own"] = .9, ["done"] = .8, ["people"] = .5, ["ago"] = .5, ["day"] = .4, ["week"] = .9,
        ["watch"] = 1.5, ["keep"] = .5, ["look"] = .9, ["use"] = .6, ["mean"] = .7, ["means"] = .7,
    };

    static readonly HashSet<string> SmallWords = new(Small.Split(' '));
    static readonly Dictionary<string, string> Same = MakeSame();
    static readonly HashSet<string> Pronouns = new("it this that them these those there one".Split(' '));

    static Dictionary<string, string> MakeSame()
    {
        var d = new Dictionary<string, string>();
        foreach (var g in Groups)
        {
            var w = g.Split(' ');
            foreach (var x in w) { d[x] = w[0]; d.TryAdd(Stem(x), w[0]); }
        }
        return d;
    }

    /// <summary>Takes simple endings off: scans, scanned, scanning and scan are one word.</summary>
    public static string Stem(string w)
    {
        static string Single(string s) => s.Length > 3 && s[^1] == s[^2] && "bdgklmnprt".Contains(s[^1]) ? s[..^1] : s;
        if (w.Length < 4 || w.Any(char.IsDigit)) return w;
        if (w.EndsWith("ies") && w.Length > 4) w = w[..^3] + "y";
        else if (w.EndsWith("sses")) w = w[..^2];
        else if (w[^1] == 's' && !w.EndsWith("ss") && !w.EndsWith("us") && !w.EndsWith("is")) w = w[..^1];
        if (w.EndsWith("ing") && w.Length > 5) w = Single(w[..^3]);
        else if (w.EndsWith("ied") && w.Length > 4) w = w[..^3] + "y";
        else if (w.EndsWith("ed") && w.Length > 4) w = Single(w[..^2]);
        else if (w.EndsWith("ly") && w.Length > 5) w = w[..^2];
        if (w.Length > 4 && w[^1] == 'e') w = w[..^1];
        return w;
    }

    /// <summary>The bare words of a text: small letters, no signs.</summary>
    static string[] Plain(string text)
    {
        text = Regex.Replace(text, @"\b(https?://|www\.)\S+|\b[\w-]+(\.[\w-]+)*\.(com|net|org|info|biz|ru|cn|io|shop|xyz|top|online|site)\b(/\S*)?", " link ", RegexOptions.IgnoreCase);
        text = Regex.Replace(text, @"\b[a-z]:\\?(?=\s|$)", " drive ", RegexOptions.IgnoreCase);
        text = Regex.Replace(text, @"\b[\w()-]+\.(exe|msi|zip|rar|7z|pdf|docx?|xlsx?|jpe?g|png|js|vbs|bat|jar|dll|iso|lnk)\b", m => m.Value.StartsWith("ellis", StringComparison.OrdinalIgnoreCase) || m.Value.StartsWith("svchost") ? m.Value : " file " + m.Groups[1].Value, RegexOptions.IgnoreCase);
        var b = new StringBuilder(" ");
        foreach (var c0 in text.Normalize(NormalizationForm.FormD).ToLowerInvariant())
        {
            if (c0 is '\'' or '’' or '`' || CharUnicodeInfo.GetUnicodeCategory(c0) == UnicodeCategory.NonSpacingMark) continue;
            b.Append(char.IsLetterOrDigit(c0) ? c0 : ' ');
        }
        return b.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries);
    }

    /// <summary>The words of a text, with the phrases above put together.</summary>
    public static List<string> Cut(string text) => Fold(Plain(text));

    static List<string> Fold(IEnumerable<string> words)
    {
        var s = " " + string.Join(" ", words) + " ";
        foreach (var (from, to) in Phrases)
            if (s.Contains(" " + from + " ")) s = s.Replace(" " + from + " ", to == "" ? " " : " " + to + " ");
        var w = s.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        // "turn it off", "turn of gatekeeper", "switch the protection on": the small word after the verb is the meaning
        for (int i = 0; i < w.Count; i++)
        {
            if (w[i] is not ("turn" or "switch" or "shut" or "turning" or "switching" or "turned" or "switched")) continue;
            for (int k = i + 1; k < w.Count && k <= i + 6; k++)
            {
                if (w[k] == "off" || w[k] == "of") { w[k] = "disable"; w[i] = ""; break; }
                if (w[k] == "on") { w[k] = "enable"; w[i] = ""; break; }
            }
        }
        w.RemoveAll(x => x == "");
        return w;
    }

    static string Canon(string w) => Same.TryGetValue(w, out var a) ? a : Stem(w) is var s && Same.TryGetValue(s, out var b) ? b : s;

    void Learn()
    {
        static T At<T>(Dictionary<string, T> d, string k) where T : new() { if (!d.TryGetValue(k, out var v)) d[k] = v = new T(); return v; }
        var seen = new Dictionary<string, int>();
        var wordings = new List<Dictionary<string, bool>>();            // word: is it a small one?
        var parts = new List<Dictionary<string, double>>();             // how much a word belongs to an entry
        foreach (var a in All.Concat(_outside))
        {
            var e = new Entry { A = a, From = wordings.Count };
            var times = new Dictionary<string, int>();
            foreach (var q in a.Also.Prepend(a.Question))
            {
                var words = Cut(q);
                foreach (var w in Plain(q).Concat(words)) Spelled(w);
                var d = new Dictionary<string, bool>();
                foreach (var w in words) d[Canon(w)] = SmallWords.Contains(w);
                foreach (var (k, small) in d) if (!small) times[k] = times.GetValueOrDefault(k) + 1;
                foreach (var k in PairsOf(words)) At(_pairs, k).Add(_entries.Count);
                if (words is [var only]) e.Alone.Add(Canon(only));
                wordings.Add(d);
            }
            e.Count = wordings.Count - e.From;
            var part = times.ToDictionary(x => x.Key, x => Math.Min(1, OnceIn + MoreIn * (x.Value - 1)));
            foreach (var w in Cut(a.Words)) part[Canon(w)] = Math.Max(part.GetValueOrDefault(Canon(w)), KeyWord);
            foreach (var w in Plain(a.Words).Concat(Cut(a.Words))) Spelled(w);
            foreach (var k in part.Keys) seen[k] = seen.GetValueOrDefault(k) + 1;
            foreach (var w in Cut(a.Text + " " + string.Join(" ", a.Steps)))
            {
                Spelled(w);
                if (!SmallWords.Contains(w)) part[Canon(w)] = Math.Max(part.GetValueOrDefault(Canon(w)), InText);
            }
            parts.Add(part);
            _entries.Add(e);
        }
        foreach (var (k, n) in seen) _weight[k] = Math.Log((_entries.Count + 1.0) / (n + .5));
        _strange = Strange * Math.Log((_entries.Count + 1.0) / 1.5);
        for (int i = 0; i < parts.Count; i++) foreach (var (k, v) in parts[i]) At(_inEntries, k).Add((i, (float)v));
        for (int i = 0; i < wordings.Count; i++)
        {
            double sum = 0;
            foreach (var (k, small) in wordings[i]) { double v = Weigh(k, small); sum += v; At(_inWordings, k).Add((i, (float)v)); }
            _sums.Add(Math.Max(.1, sum));
        }
        foreach (var w in _spelled) { if (!_byLength.TryGetValue(w.Length, out var l)) _byLength[w.Length] = l = new(); l.Add(w); }
    }

    void Spelled(string w) { if (w.Length > 2) _spelled.Add(w); }

    double Weigh(string canon, bool small) =>
        small ? 1.26 * SmallWeight.GetValueOrDefault(canon, .12) : _weight.TryGetValue(canon, out var v) ? Math.Max(.6, v) : canon.All(char.IsDigit) ? .3 : _strange;

    /// <summary>The word of the answers that somebody meant to write, or null.</summary>
    string? Meant(string w)
    {
        if (w.Length < 4 || w.Any(char.IsDigit)) return null;
        string? best = null; double bestD = 99;
        int far = w.Length >= 8 ? 2 : 1;
        for (int n = w.Length - far; n <= w.Length + far; n++)
        {
            if (!_byLength.TryGetValue(n, out var list)) continue;
            foreach (var x in list)
            {
                if (x.Length < 4 || SmallWords.Contains(x) && x.Length < 5) continue;
                double d = Steps(w, x, far);
                if (d > far || w.Length <= 5 && x.Length == w.Length && !w.Order().SequenceEqual(x.Order())) continue;     // "love" is not "live"
                if (x.Length == w.Length && w.Order().SequenceEqual(x.Order())) d -= .5;     // swapped letters are the commonest mistake
                if (x[0] != w[0]) d += w.Length < 6 ? 2 : .6;
                if (d < bestD && d <= far + .6) { bestD = d; best = x; }
            }
        }
        return best;
    }

    /// <summary>How many letters are missing, added, other or swapped between two words.</summary>
    static int Steps(string a, string b, int limit)
    {
        Span<int> p2 = stackalloc int[b.Length + 1], p1 = stackalloc int[b.Length + 1], p0 = stackalloc int[b.Length + 1];
        for (int j = 0; j <= b.Length; j++) p1[j] = j;
        for (int i = 1; i <= a.Length; i++)
        {
            p0[0] = i; int low = i;
            for (int j = 1; j <= b.Length; j++)
            {
                int v = Math.Min(Math.Min(p0[j - 1], p1[j]) + 1, p1[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) v = Math.Min(v, p2[j - 2] + 1);
                p0[j] = v; if (v < low) low = v;
            }
            if (low > limit) return 99;
            var t = p2; p2 = p1; p1 = p0; p0 = t;
        }
        return p1[b.Length];
    }

    // ---------------------------------------------------------------- matching

    sealed class Asked { public Dictionary<string, double> Words = new(); public List<string> Pairs = new(); public double Sum; public int Real; }

    bool Knows(string w) => SmallWords.Contains(w) || _spelled.Contains(w) || _weight.ContainsKey(Canon(w));

    /// <summary>The words of a question, with its mistakes put right. Before the phrases are looked for: "flase positive".</summary>
    List<string> Spell(string text)
    {
        var l = new List<string>();
        foreach (var w in Plain(text))
        {
            if (Knows(w)) { l.Add(w); continue; }
            int cut = Enumerable.Range(3, Math.Max(0, w.Length - 5)).FirstOrDefault(i => _spelled.Contains(w[..i]) && _spelled.Contains(w[i..]));
            if (cut > 0) { l.Add(w[..cut]); l.Add(w[cut..]); }              // "fullscan"
            else l.Add(Meant(w) ?? w);
        }
        return Fold(l);
    }

    Asked Read(List<string> words)
    {
        var q = new Asked();
        foreach (var w in words)
        {
            bool small = SmallWords.Contains(w);
            var c = Canon(w);
            double v = Weigh(c, small);
            if (!small) q.Real++;
            if (!q.Words.TryGetValue(c, out var old) || old < v) q.Words[c] = v;
        }
        q.Pairs = PairsOf(words).ToList();
        q.Sum = Math.Max(.1, q.Words.Values.Sum());
        return q;
    }

    static IEnumerable<string> PairsOf(List<string> w)
    {
        for (int i = 0; i <= w.Count; i++) yield return (i == 0 ? "^" : Canon(w[i - 1])) + " " + (i == w.Count ? "$" : Canon(w[i]));
    }

    // How much each part counts. Found by trying many values on questions that are not in tests/asked_questions.txt [apart].
    const double KeyWord = .85, InText = .62, OnceIn = .28, MoreIn = .2, Strange = 1.46;
    const double ByWording = .19, ByWords = .4, ByPairs = .28, Shorter = .53, NextBest = .54;

    /// <summary>How well each entry fits, from 0 to 1.</summary>
    double[] Fit(Asked q)
    {
        int n = _entries.Count;
        var words = new double[n];
        var real = new bool[n];                         // something besides small words fits
        var inQ = new float[_sums.Count]; var inW = new float[_sums.Count];
        foreach (var (k, v) in q.Words)
        {
            bool small = SmallWords.Contains(k);
            if (_inEntries.TryGetValue(k, out var es)) foreach (var (i, part) in es) { words[i] += v * part; if (!small) real[i] = true; }
            if (_inWordings.TryGetValue(k, out var ws)) foreach (var (i, w) in ws) { inQ[i] += (float)v; inW[i] += w; }
        }
        var pairs = new int[n];
        foreach (var k in q.Pairs) if (_pairs.TryGetValue(k, out var ps)) foreach (var i in ps) pairs[i]++;
        var fit = new double[n];
        for (int e = 0; e < n; e++)
        {
            double best = 0, second = 0, third = 0;
            for (int i = _entries[e].From; i < _entries[e].From + _entries[e].Count; i++)
            {
                if (inQ[i] <= 0) continue;
                double a = inQ[i] / q.Sum, b = inW[i] / _sums[i], f = (1 + Shorter) * a * b / (Shorter * b + a);
                if (f > best) { third = second; second = best; best = f; } else if (f > second) { third = second; second = f; } else if (f > third) third = f;
            }
            double all = (ByWording * (best + NextBest * (second + third)) / (1 + 2 * NextBest) + ByWords * Math.Min(1, words[e] / q.Sum)
                + ByPairs * (q.Pairs.Count > 0 ? (double)pairs[e] / q.Pairs.Count : 0)) / (ByWording + ByWords + ByPairs);
            fit[e] = best > .9 ? Math.Max(all, Math.Min(1, best)) : real[e] ? all : all * .5;      // (nearly) word for word
        }
        return fit;
    }

    /// <summary>A long story is also read sentence by sentence: one of them is usually the question.</summary>
    static IEnumerable<string> Parts(string text)
    {
        yield return text;
        if (text.Count(c => c == ' ') < 7) yield break;
        foreach (var s in Regex.Split(text, @"[.!?;:\n,]+|\b(?:and|but|because|so)\b", RegexOptions.IgnoreCase))
            if (s.Count(c => c == ' ') >= 3) yield return s;
    }

    static readonly Dictionary<string, string> Courtesies = new()
    {
        ["thanks"] = "", ["thank you"] = "", ["thank you very much"] = "", ["thanks a lot"] = "", ["thx"] = "", ["hello"] = "", ["hi"] = "", ["hey"] = "", ["good morning"] = "",
        ["good evening"] = "", ["bye"] = "", ["ok"] = "", ["okay"] = "", ["ok thanks"] = "", ["great"] = "", ["cool"] = "",
    };

    /// <summary>Answers a question. last: the id of the answer that was shown before, for questions such as "and how do I turn it off?"</summary>
    public Reply Ask(string? text, string? last = null)
    {
        text = (text ?? "").Trim();
        if (text.Length > 2000) text = text[..2000];
        if (Courtesies.ContainsKey(Regex.Replace(text.ToLowerInvariant(), @"[^a-z ]", "").Trim())) return new Reply { How = Certainty.Polite };
        var ranked = Rank(text, last);
        var r = new Reply { Near = ranked.Where(x => x.A.Id != "" && x.Score >= UnsureAt * .8).Take(3).Select(x => x.A).ToList() };
        bool other = ranked.Count > 0 && ranked[0].A.Id == "";
        if (other) ranked = ranked.SkipWhile(x => x.A.Id == "").ToList() is var l && l.Count > 0 && l[0].Score > ranked[0].Score - .12 ? l : new();
        if (ranked.Count == 0 || ranked[0].Score < UnsureAt) { r.How = Certainty.Outside; r.Near.Clear(); return r; }
        r.Score = ranked[0].Score;
        r.How = (r.Score >= SureAt || r.Score >= AheadAt && r.Score - (ranked.Count > 1 ? ranked[1].Score : 0) >= Ahead) && !other && !Bare(text, ranked, last) ? Certainty.Sure : Certainty.Unsure;
        if (r.How == Certainty.Sure) { r.Best = ranked[0].A; r.Near.RemoveAt(0); }
        return r;
    }

    /// <summary>What can be done with many things: alone, such a word doesn't say what is meant.</summary>
    static readonly HashSet<string> Verbs = new("off disable enable remove restore allow pause save open change start quit install check show".Split(' '));

    /// <summary>"delete", "turn it off", "password": too little to be sure of one answer, unless it is exactly how one is asked for.</summary>
    bool Bare(string text, List<(Answer A, double Score)> ranked, string? last)
    {
        var words = Spell(text);
        var q = Read(words);
        if (Before(words, q, last) != null) return false;
        if (words.Count == 1) return !_entries.Any(e => e.A == ranked[0].A && e.Alone.Contains(Canon(words[0])));
        return q.Real > 0 && words.All(w => SmallWords.Contains(w) ? w != "ellis" && SmallWeight.GetValueOrDefault(w) < 1 : Verbs.Contains(Canon(w)));
    }

    /// <summary>Other answers that could have been meant, when the one that was shown was not it.</summary>
    public List<Answer> Others(string text, string? last, ICollection<string> shown)
    {
        var l = Rank(text, last).Where(x => x.Score >= UnsureAt * .6 && x.A.Id != "" && !shown.Contains(x.A.Id)).Select(x => x.A).ToList();
        foreach (var id in shown) foreach (var r in Find(id)?.Related ?? new()) if (Find(r) is { } a && !shown.Contains(r) && !l.Contains(a)) l.Add(a);
        return l.Take(3).ToList();
    }

    List<(Answer A, double Score)> Rank(string text, string? last)
    {
        var best = new double[_entries.Count];
        bool whole = true;
        foreach (var part in Parts(text))
        {
            var words = Spell(part);
            var q = Read(words);
            if (q.Words.Count == 0) { whole = false; continue; }
            var before = whole ? Before(words, q, last) : null;
            Asked? with = null;
            if (before != null)         // "how do I turn it off?" becomes "... off ... real-time protection"
            {
                with = new Asked { Words = new(q.Words), Real = q.Real, Pairs = q.Pairs };
                foreach (var (k, v) in Read(Cut(before.Question)).Words) if (v > 1.5 || !SmallWords.Contains(k)) with.Words.TryAdd(k, v * .6);
                with.Sum = with.Words.Values.Sum();
            }
            var fit = Fit(q);
            var together = with == null ? null : Fit(with);
            for (int i = 0; i < _entries.Count; i++)
            {
                double s = fit[i];
                if (!whole) s = q.Real >= 2 ? s * .9 : 0;
                if (together != null && s > .1)
                {
                    var a = _entries[i].A;
                    s = Math.Max(s - .25, together[i] + (before!.Related.Contains(a.Id) ? .25 : a.Id == before.Id ? .1 : a.Topic == before.Topic ? .12 : -.1));
                }
                if (s > best[i]) best[i] = s;
            }
            whole = false;
        }
        return _entries.Select((e, i) => (e.A, best[i])).Where(x => x.Item2 > 0).OrderByDescending(x => x.Item2).ToList();
    }

    /// <summary>What was talked about before, when this question only makes sense together with it.</summary>
    Answer? Before(List<string> words, Asked q, string? last)
    {
        if (Find(last) is not { } a || q.Real > 3 || words.Count > 12 || words.Any(w => !Knows(w))) return null;
        bool refers = words.Any(Pronouns.Contains) || words[0] is "and" or "but" or "then" or "so" or "why" || q.Real <= 1 && words.Count <= 4 && words[0] is "how" or "where" or "when";
        return refers ? a : null;
    }

    // ---------------------------------------------------------------- the start page

    static readonly Dictionary<string, string[]> ForPage = new()
    {
        ["overview"] = new[] { "check-my-pc", "security-score", "replace-defender", "what-is-ellis", "turn-on-protection" },
        ["scan"] = new[] { "scan-kinds", "what-to-do", "scan-long", "levels", "false-alarm", "scan-one-file" },
        ["check"] = new[] { "system-check", "check-finding", "security-score", "harden-what", "unknown-process" },
        ["realtime"] = new[] { "realtime-what", "watch-options", "notifications", "gatekeeper-what", "layers", "event-log" },
        ["quarantine"] = new[] { "quarantine-what", "restore", "delete-quarantine", "auto-quarantine", "false-alarm" },
        ["blocked"] = new[] { "gate-question", "unblock", "gatekeeper-what", "gate-allow", "gate-off" },
        ["harden"] = new[] { "harden-what", "harden-undo", "controlled-folders", "harden-trouble", "restore-point" },
        ["settings"] = new[] { "apply-changes", "looks", "start-with-windows", "weekly-what", "abuse-key", "move-pc" },
        ["other"] = new[] { "check-link", "extensions", "offline-scan", "software-updates", "restore-point" },
    };
    static readonly string[] ForAll = { "opened-strange-file", "what-leaves", "state-last-scan", "how-good", "first-steps", "what-is-ellis" };

    /// <summary>Six questions to begin with: what this PC needs now, what the page is about, and one for an emergency.</summary>
    public List<Answer> Begin(string page, PcNow pc)
    {
        var ids = new List<string>();
        var st = pc.State;
        if (pc.Scanning) ids.Add("state-scan");
        if (pc.OpenThreats > 0) ids.Add("what-to-do");
        if (pc.GateHeld > 0) ids.Add("gate-question");
        if (pc.Protection == "partial") ids.Add("protection-partly");
        if (pc.Protection == "off" && st != null) ids.Add("turn-on-protection");
        if (J.Bool(J.Obj(J.Obj(st, "update"), "info"), "newer")) ids.Add("state-update");
        if (st != null && J.Obj(st, "last_scan") == null && !pc.Scanning) ids.Add("first-steps");
        if (J.Bool(pc.Weekly, "due")) ids.Add("weekly-what");
        ids = ids.Take(2).ToList();
        var own = ForPage.GetValueOrDefault(page, Array.Empty<string>()).Where(x => !ids.Contains(x)).Take(5 - ids.Count);
        return ids.Concat(own).Concat(ForAll).Distinct().Select(Find).OfType<Answer>().Take(6).ToList();
    }
}

/// <summary>What the window knows about this PC at one moment. Whatever is not known stays null or empty.</summary>
public sealed class PcNow
{
    /// <summary>The state from the engine (get_state in app.py).</summary>
    public JsonObject? State, Weekly, ScanProg, CheckProg;
    public bool Scanning, Checking;
    /// <summary>The window has no contact with the engine, so what it knew may be old.</summary>
    public bool NoContact;
    public string ScanLabel = "", VersionName = "";
    /// <summary>protected, partial, checking, off, or "" when not known (Store.Protection).</summary>
    public string Protection = "";
    public List<string> Problems = new();
    public int OpenThreats, GateHeld, GateLocked;
}

/// <summary>Answers that are made from the state of this PC. Each returns null when the field it needs is missing; the
/// prepared text is shown then. Nothing here reads a key, an address or a file, and no path is ever named.</summary>
public static class PcAnswers
{
    public static readonly string[] Known = { "protection", "last-scan", "scan", "quarantine", "version", "update", "weekly", "score", "lists", "defender", "blocked" };

    public static string? Say(string state, PcNow pc)
    {
        if (pc.NoContact) return state == "version" ? Version(pc) : "I can't tell right now: this window gets no answer from Ellis's engine. Quit Ellis from its icon near the clock and open it again.";
        return state switch
        {
            "protection" => Protection(pc), "last-scan" => LastScan(pc), "scan" => Scan(pc), "quarantine" => Quarantine(pc), "version" => Version(pc), "update" => Update(pc),
            "weekly" => Weekly(pc), "score" => Score(pc), "lists" => Lists(pc), "defender" => Defender(pc), "blocked" => Blocked(pc), _ => null,
        };
    }

    static bool Has(JsonNode? o, string key) => (o as JsonObject)?[key] != null;

    static string? Protection(PcNow pc) => pc.Protection switch
    {
        "protected" => "Real-time protection is on and its parts are working. Ellis is a second opinion, though: no program notices everything.",
        "off" => "Real-time protection is off. Ellis checks files only when you start a scan. You can turn it on on the Real-time protection page.",
        "checking" => "Ellis is just looking whether every part of the protection works. Ask again in a moment.",
        "partial" => "You are partly protected. " + (pc.Problems.Count > 0 ? string.Join(" ", pc.Problems.Take(3)) : "A part of the protection is not working.") + " The Real-time protection page shows more.",
        _ => null,
    };

    static string? LastScan(PcNow pc)
    {
        if (pc.State == null) return null;
        var running = pc.Scanning ? " Another scan is running right now." : "";
        if (J.Obj(pc.State, "last_scan") is not { } d || !Has(d, "when")) return "Ellis has not recorded a finished scan on this PC yet." + running;
        long n = Fmt.ScanReached(d), unread = J.Long(d, "errors"), closed = J.Long(d, "folders_unread");
        bool cut = J.Bool(d, "stopped") || J.Bool(d, "failed");
        var found = Fmt.CountLine(d["counts"]);
        return "The last scan was " + Fmt.When(d["when"]) + "."
            + (Has(d, "files") || Has(d, "scanned") ? " It checked " + Fmt.Plural(n, "file") + (cut ? " and did not get through everything." : ".") : cut ? " It did not get through everything." : "")
            + (!Has(d, "counts") ? "" : found.Count > 0 ? " It found " + string.Join(", ", found) + "." : " " + Fmt.ScanNothing(d) + ".")
            + (unread > 0 ? " " + Fmt.Plural(unread, "file") + " could not be fully checked." : "") + (closed > 0 ? " " + Fmt.Plural(closed, "folder") + " could not be opened." : "") + running;
    }

    static string? Scan(PcNow pc)
    {
        if (pc.Scanning)
        {
            long done = J.Long(pc.ScanProg, "done"), total = J.Long(pc.ScanProg, "total"), all = Math.Max(done, J.Long(pc.ScanProg, "scanned"));
            bool held = J.Bool(pc.State, "scan_paused");
            return (held ? "A scan is paused." : "A scan is running.")
                + (total > 0 && done <= total ? " It is at " + Fmt.Num(done) + " of " + Fmt.Plural(total, "file") + " in this part" + (all > done ? ", " + Fmt.Num(all) + " altogether" : "") + "." : " Ellis is still making the list of files.")
                + " How long it still takes depends on the files, so I can't say.";
        }
        if (pc.Checking)
        {
            long step = J.Long(pc.CheckProg, "step"), steps = J.Long(pc.CheckProg, "steps");
            return "No scan of files is running, but the system check is" + (step > 0 && steps >= step ? ": step " + step + " of " + steps + "." : ".");
        }
        return pc.State == null ? null : "No scan is running right now.";
    }

    static string? Quarantine(PcNow pc)
    {
        if (!Has(pc.State, "quarantine_count")) return null;
        long n = J.Long(pc.State, "quarantine_count");
        return n <= 0 ? "Nothing is in quarantine." : (n == 1 ? "1 file is" : Fmt.Num(n) + " files are") + " in quarantine. " + (n == 1 ? "It" : "They") + " cannot run there. You can restore or delete " + (n == 1 ? "it" : "them") + " on the Quarantine page.";
    }

    static string? Version(PcNow pc)
    {
        if (pc.State?["version"] is not JsonValue n || n.ToString() is not { Length: > 0 } v) return null;
        return "This is Ellis " + (pc.VersionName != "" && pc.VersionName != v ? pc.VersionName + " (version " + v + ")" : v) + ".";
    }

    static string? Update(PcNow pc)
    {
        if (J.Obj(pc.State, "update") is not { } u) return null;
        if (J.Bool(u, "busy")) return "Ellis is looking for a newer version right now.";
        var info = J.Obj(u, "info");
        var when = J.Str(u, "checked") != "" ? " Ellis looked " + Fmt.When(u["checked"]) + "." : "";
        var wrong = J.Str(u, "error") != "" ? " The last attempt to look did not work." : "";
        if (info == null || !J.Bool(info, "ok")) return "I don't know yet: " + (when == "" ? "Ellis has not looked for a newer version." : "the last look gave no answer." + when) + wrong + " Press \"Check for updates\" in Settings, Updates.";
        if (J.Bool(info, "newer")) return (J.Str(info, "latest") != "" ? "A newer version is ready: Ellis " + J.Str(info, "latest") + "." : "A newer version is ready.") + when + " You install it in Settings, Updates.";
        return "You had the newest version when Ellis last looked." + when + wrong;
    }

    static string? Weekly(PcNow pc)
    {
        if (pc.Weekly is not { } w) return null;
        if (J.Bool(w, "running")) return "The weekly check is running right now.";
        var last = J.Obj(w, "last") is { } l && Has(l, "when") ? " The last one was " + Fmt.When(l["when"]) + "." : "";
        if (J.Bool(w, "locked")) return "This week's check is done." + last + (Fmt.ToDate(w["next_open"]) is { } d ? " The next one opens on " + d.ToString("dddd", CultureInfo.GetCultureInfo("en-GB")) + ", " + Fmt.DayMonth(d) + "." : " The next one opens on Monday.");
        if (!Has(w, "due")) return null;
        return (J.Bool(w, "due") ? "It is due now." : "You can do it now if you like; it is not overdue.") + (last == "" ? " Ellis has no record of an earlier one." : last) + " You start it in Settings, Checks.";
    }

    static string? Score(PcNow pc)
    {
        if (pc.State == null) return null;
        var c = J.Obj(pc.State, "last_check");
        if ((J.Num(pc.State, "score") ?? J.Num(c, "score")) is not { } s) return "There is no score yet. Run the system check once, and Home will show it.";
        int n = J.Arr(c, "lowers").Count;
        return "Your security score is " + Fmt.Num(Math.Round(s)) + " of 100" + (s >= 80 ? ", which is good." : s >= 60 ? ", which is fair." : ", which is low.")
            + (c != null && Has(c, "when") ? " It comes from the system check of " + Fmt.When(c["when"]) + "." : "")
            + (n > 0 ? " " + Fmt.Plural(n, "thing lowers", "things lower") + " it: press \"What lowers it?\" on Home." : "") + " It counts Windows' settings, not files.";
    }

    static readonly Dictionary<string, string> ListNames = new(StringComparer.OrdinalIgnoreCase)
    { ["malwarebazaar"] = "MalwareBazaar", ["urlhaus"] = "URLhaus", ["threatfox"] = "ThreatFox", ["bazaar"] = "MalwareBazaar" };

    static string? Lists(PcNow pc)
    {
        if (J.Obj(pc.State, "intel") is not { } i) return null;
        long n = J.Long(i, "hashes") + J.Long(i, "urls") + J.Long(i, "domains") + J.Long(i, "c2");
        bool key = J.Bool(J.Obj(pc.State, "settings"), "has_mb_key");
        var bad = (J.Obj(i, "feeds") ?? new()).Where(f => J.Str(f.Value, "error") != "").Select(f => ListNames.GetValueOrDefault(f.Key, "")).Where(x => x != "").Distinct().ToList();
        if (n <= 0) return key ? "A key is saved, but no list has been loaded yet. Press the button beside \"Threat lists\" to fetch them." : "The downloaded lists are off, because no abuse.ch key is saved. Ellis works without them, with its own short list and its rules.";
        return "The lists of abuse.ch are on: " + Fmt.Plural(n, "entry", "entries") + "." + (J.Str(i, "updated") != "" ? " They were last updated " + Fmt.When(i["updated"]) + "." : "")
            + (bad.Count > 0 ? " At the last try there was a problem with " + string.Join(" and ", bad) + "." : "") + (key ? "" : " No key is saved now, so they will not be updated any more.");
    }

    static string? Defender(PcNow pc)
    {
        var name = J.Str(pc.State, "av_name");
        return J.Str(pc.State, "defender_mode") switch
        {
            "active" => "Windows reports that Microsoft Defender is on. Keep it on: Ellis works beside it.",
            "passive" => "Windows reports " + (name != "" ? name : "another antivirus") + " as the active antivirus, and Microsoft Defender stands back for it. Keep one of them on.",
            "off" => "Microsoft Defender is off, and Windows names no other antivirus that is on. Open Windows Security from the Start menu and turn on virus protection. Ellis does not replace it.",
            "unknown" => "Ellis could not find out. Windows Security, in the Start menu, shows which antivirus is on.",
            _ => null,
        };
    }

    static string? Blocked(PcNow pc)
    {
        if (pc.State == null) return null;
        if (pc.GateHeld <= 0 && pc.GateLocked <= 0) return "No program is paused or blocked right now.";
        var l = new List<string>();
        if (pc.GateHeld > 0) l.Add(Fmt.Plural(pc.GateHeld, "program is paused and waits", "programs are paused and wait") + " for your decision");
        if (pc.GateLocked > 0) l.Add(Fmt.Plural(pc.GateLocked, "program is blocked", "programs are blocked"));
        return string.Join(", and ", l) + ". The Blocked programs page shows more.";
    }
}
