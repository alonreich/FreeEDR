using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Edr.Core;
using Edr.Tray.Services;

namespace Edr.Tray.Views;

public static class Dialogs
{
    public static Window? Owner { get; set; }

    private static Window NewDialog(string title, double width = 480) => new()
    {
        Title = title,
        Width = width,
        SizeToContent = SizeToContent.Height,
        MaxHeight = MaxDialogHeight(),
        CanResize = false,
        ShowInTaskbar = Owner is not { IsVisible: true },
        WindowStartupLocation = Owner is { IsVisible: true } ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
        Icon = ShieldIcon.Create(ShieldState.Protected),
        Topmost = Owner is not { IsVisible: true },
    };

    private static double MaxDialogHeight()
    {
        try
        {
            var w = Owner;
            var sc = w is { IsVisible: true } ? w.Screens.ScreenFromWindow(w) : w?.Screens.Primary;
            return sc is null ? double.PositiveInfinity : sc.WorkingArea.Height / sc.Scaling * 0.9;
        }
        catch (Exception e) when (e is InvalidOperationException or NullReferenceException) { return double.PositiveInfinity; }
    }

    private static Control Message(string message) => new ScrollViewer
    {
        Content = Ui.T(message, "sub"),
        MaxHeight = Math.Max(160, (double.IsInfinity(MaxDialogHeight()) ? 900 : MaxDialogHeight()) - 220),
        HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
    };

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static Window? _open;

    private static async Task<T> Show<T>(Window w, Func<T> fallback)
    {
        if (_open is { } busy) busy.Activate();
        await Gate.WaitAsync();
        try
        {
            while (Edr.Core.Native.Win32.IsSessionLocked()) await Task.Delay(1500);
            var owner = Owner is { IsVisible: true } o ? o : null;
            w.Topmost = owner is null;
            w.ShowInTaskbar = owner is null;
            w.WindowStartupLocation = owner is not null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen;
            var tcs = new TaskCompletionSource<T>();
            w.Closed += (_, _) => tcs.TrySetResult(w.Tag is T t ? t : fallback());
            _open = w;
            if (owner is not null) w.ShowDialog(owner).Observe();
            else { w.Show(); w.Activate(); }
            return await tcs.Task;
        }
        finally
        {
            _open = null;
            Gate.Release();
        }
    }

    public static Task<bool> Confirm(string title, string message, string yes = "Continue", string no = "Cancel", bool danger = false, string? note = null)
    {
        var w = NewDialog(title);
        var body = Ui.Stack(14,
            Ui.Row(12, Ui.Icon(danger ? "" : "", 26, danger ? Palette.Danger : Palette.Accent), Ui.T(title, "h2")),
            Message(message));
        if (note is not null) body.Children.Add(new Border { Classes = { "banner" }, Background = Palette.Tint(Palette.Accent, 0x22), BorderBrush = Palette.Tint(Palette.Accent, 0x66), Child = Ui.T(note, "muted") });
        var yesBtn = Ui.Btn(yes, danger ? "danger" : "primary", () => { w.Tag = true; w.Close(); });
        var noBtn = Ui.Btn(no, "", () => { w.Tag = false; w.Close(); });
        noBtn.IsCancel = true;
        if (danger) { noBtn.IsDefault = true; w.Opened += (_, _) => noBtn.Focus(); }
        else yesBtn.IsDefault = true;
        body.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0), Children = { noBtn, yesBtn } });
        w.Content = new Border { Padding = new Thickness(26, 22), Child = body };
        return Show(w, () => false);
    }

    public static Task<bool> Info(string title, string message, bool error = false)
    {
        var w = NewDialog(title);
        var ok = Ui.Btn("OK", "primary", () => { w.Tag = true; w.Close(); });
        ok.IsDefault = true; ok.IsCancel = true;
        w.Content = new Border
        {
            Padding = new Thickness(26, 22),
            Child = Ui.Stack(14, Ui.Row(12, Ui.Icon(error ? "" : "", 26, error ? Palette.Danger : Palette.Accent), Ui.T(title, "h2")), Message(message),
                new StackPanel { HorizontalAlignment = HorizontalAlignment.Right, Children = { ok } }),
        };
        return Show(w, () => true);
    }

    public static Task<string?> Prompt(string title, string message, string initial = "")
    {
        var w = NewDialog(title);
        var box = new TextBox { Text = initial };
        var ok = Ui.Btn("OK", "primary", () => { w.Tag = box.Text ?? ""; w.Close(); });
        var cancel = Ui.Btn("Cancel", "", () => { w.Tag = null; w.Close(); });
        ok.IsDefault = true; cancel.IsCancel = true;
        w.Content = new Border
        {
            Padding = new Thickness(26, 22),
            Child = Ui.Stack(14, Ui.T(title, "h2"), Message(message), box,
                new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, HorizontalAlignment = HorizontalAlignment.Right, Children = { cancel, ok } }),
        };
        w.Opened += (_, _) => box.Focus();
        return Show<string?>(w, () => null);
    }

    public static Task<int> Choose(string title, string message, string[] choices, bool danger = false, int dangerIndex = -1)
    {
        var w = NewDialog(title, 520);
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
        var last = choices.Length - 1;
        for (var i = last; i >= 0; i--)
        {
            var index = i;
            var cls = danger ? (i == dangerIndex ? "danger" : i == 0 && i != last ? "primary" : "") : i == 0 ? "primary" : "";
            var b = Ui.Btn(choices[i], cls, () => { w.Tag = index; w.Close(); });
            if (danger ? i == last : i == 0) b.IsDefault = true;
            if (i == last) b.IsCancel = true;
            if (danger && i == last) w.Opened += (_, _) => b.Focus();
            row.Children.Add(b);
        }
        w.Content = new Border { Padding = new Thickness(26, 22), Child = Ui.Stack(14, Ui.Row(12, Ui.Icon("", 26, danger ? Palette.Danger : Palette.Warn), Ui.T(title, "h2")), Message(message), row) };
        return Show(w, () => -1);
    }

    public static string Names(IEnumerable<string> names)
    {
        var u = names.Where(n => n.Length > 0).Distinct().ToList();
        var txt = string.Join("\n", u.Take(8).Select(n => "  •  " + n));
        if (u.Count > 8) txt += $"\n  … and {u.Count - 8} more";
        return txt;
    }
}

public sealed class WelcomeWindow : Window
{
    public Dictionary<string, bool> ProfileChoice { get; } = new();
    public string NotifyLevel => "important";
    public bool Finished { get; private set; }
    public bool Skipped { get; private set; }

    public static IReadOnlyList<AllowProfile> AutoTrusted(Func<AllowProfile, bool> installed) => Profiles.All.Where(p => p.Default && installed(p)).ToList();

    public WelcomeWindow(Func<string, bool> profileOn, string level)
    {
        Title = "Welcome to FreeEDR";
        Width = 640; Height = 440; MinWidth = 480; MinHeight = 360; CanResize = true;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Icon = ShieldIcon.Create(ShieldState.Protected);
        var trusted = AutoTrusted(Profiles.IsInstalled);
        foreach (var p in trusted) ProfileChoice[p.Id] = true;
        var ok = Ui.Btn("Got it", "primary big", () => { Finished = true; Close(); });
        ok.IsDefault = true;
        ok.HorizontalAlignment = HorizontalAlignment.Right;
        Closing += (_, e) => { if (!Finished && !e.IsProgrammatic && e.CloseReason == WindowCloseReason.WindowClosing) Skipped = true; };
        var trustText = trusted.Count == 0
            ? "No app needs to be trusted on this PC."
            : $"FreeEDR trusts only its own tested apps that it found here ({string.Join(", ", trusted.Select(p => p.Name))}), and only when they carry their maker's real signature. Change it any time under Trusted.";
        var body = Ui.Stack(18,
            Ui.Header(new Image { Source = ShieldIcon.Bitmap(ShieldState.Protected, 128), Width = 72, Height = 72 },
                Ui.T("You're protected", "h1"), Ui.T("FreeEDR watches this PC and tells you when something needs you. You don't need to do anything else.", "sub")),
            Ui.Card(Ui.Stack(6,
                Ui.T("When something needs you", "h3"),
                Ui.T("A pop-up appears. Click it, read the one plain sentence, and choose one of up to three buttons. Not sure? Press \"Help me decide\".", "sub").Also(t => t.TextWrapping = TextWrapping.Wrap))),
            Ui.T(trustText, "muted").Also(t => t.TextWrapping = TextWrapping.Wrap));
        var root = new DockPanel { Margin = new Thickness(32, 28) };
        DockPanel.SetDock(ok, Dock.Bottom);
        root.Children.Add(ok);
        root.Children.Add(new ScrollViewer { Content = body, HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled });
        Content = root;
    }
}

internal static class ControlExtensions
{
    public static T Also<T>(this T c, Action<T> a) { a(c); return c; }
}
