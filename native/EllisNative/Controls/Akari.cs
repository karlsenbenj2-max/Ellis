// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Riza Karlsen
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace Ellis.Controls;

/// <summary>
/// Plays one of Akari's animations (focus, scan, burst, review: looping PNG frames at 20 frames a second, made
/// from the same art as ui/akari/*.webp) or her still frame. Setting <see cref="Clip"/> restarts from frame 0,
/// like setting a new src on the page's img.
/// </summary>
public sealed class Akari : Image
{
    static readonly Dictionary<string, int> Counts = new() { ["focus"] = 80, ["scan"] = 88, ["burst"] = 64, ["review"] = 96 };
    static readonly Dictionary<string, BitmapSource[]> Cache = new();
    static BitmapSource? _still;

    readonly DispatcherTimer _timer = new(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(50) };
    BitmapSource[]? _frames;
    int _i;

    public Akari()
    {
        Stretch = Stretch.Uniform;
        RenderOptions.SetBitmapScalingMode(this, BitmapScalingMode.HighQuality);
        _timer.Tick += (_, _) => Step();
        Loaded += (_, _) => { Motion.Changed -= Move; Motion.Changed += Move; Move(); };
        Unloaded += (_, _) => { Motion.Changed -= Move; _timer.Stop(); };
        IsVisibleChanged += (_, _) => Move();
        Source = Still;
    }

    public static readonly DependencyProperty AnimationClipProperty = DependencyProperty.Register("AnimationClip", typeof(string), typeof(Akari),
        new PropertyMetadata("still", (d, e) => ((Akari)d).Play((string)e.NewValue)));

    /// <summary>still | focus | scan | burst | review</summary>
    public new string Clip { get => (string)GetValue(AnimationClipProperty); set => SetValue(AnimationClipProperty, value); }

    public static BitmapSource Still => _still ??= Load("pack://application:,,,/Resources/akari/still.png");

    static BitmapSource Load(string uri)
    {
        var b = new BitmapImage();
        b.BeginInit();
        b.UriSource = new Uri(uri);
        b.CacheOption = BitmapCacheOption.OnLoad;
        b.EndInit();
        b.Freeze();
        return b;
    }

    static readonly Dictionary<string, Task<BitmapSource[]>> Loading = new();

    /// <summary>
    /// A clip's frames, decoded on a worker thread the first time it is needed and kept after that. Clips that never
    /// play (an alarm, say) cost no memory; the earlier build decoded all four at start-up (about 48 MB).
    /// </summary>
    public static Task<BitmapSource[]> FramesAsync(string clip)
    {
        if (Cache.TryGetValue(clip, out var f)) return Task.FromResult(f);
        if (Loading.TryGetValue(clip, out var t)) return t;
        int n = Counts[clip];
        t = Task.Run(() =>
        {
            var a = new BitmapSource[n];
            for (int i = 0; i < n; i++) a[i] = Load($"pack://application:,,,/Resources/akari/{clip}/{i:000}.png");     // frozen, so usable on the UI thread
            return a;
        });
        Loading[clip] = t;
        t.ContinueWith(r => { if (r.Status == TaskStatus.RanToCompletion) Cache[clip] = r.Result; Loading.Remove(clip); },
            TaskScheduler.FromCurrentSynchronizationContext());
        return t;
    }

    /// <summary>Starts decoding the resting clip early, so Akari is moving by the time the window shows.</summary>
    public static void Preload() => _ = FramesAsync("focus");

    void Play(string clip)
    {
        _timer.Stop();
        if (string.IsNullOrEmpty(clip) || clip == "still" || !Counts.ContainsKey(clip))
        {
            _want = "still";
            _frames = null;
            Source = Still;
            return;
        }
        _want = clip;
        var task = FramesAsync(clip);
        if (task.IsCompletedSuccessfully) { Start(task.Result); return; }
        // keep showing the current frame until the new clip is decoded (no empty flash)
        task.ContinueWith(r => { if (r.Status == TaskStatus.RanToCompletion && _want == clip) Start(r.Result); },
            TaskScheduler.FromCurrentSynchronizationContext());
    }

    string _want = "still";

    void Start(BitmapSource[] frames)
    {
        _frames = frames;
        _i = 0;
        Source = _frames[0];
        Move();
    }

    void Move() { if (IsVisible && Motion.Seen && _frames != null) _timer.Start(); else _timer.Stop(); }

    void Step()
    {
        if (_frames == null) return;
        _i = (_i + 1) % _frames.Length;
        Source = _frames[_i];
    }
}
