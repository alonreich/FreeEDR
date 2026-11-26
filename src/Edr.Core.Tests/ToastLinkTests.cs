using Xunit;

namespace Edr.Core.Tests;

public class ToastLinkTests
{
    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "project_structure.txt"))) return d.FullName;
        throw new FileNotFoundException("project_structure.txt");
    }

    [Fact]
    public void A_clicked_notification_opens_the_exact_event()
    {
        var token = ToastLink.NewToken();
        Assert.Equal("open|0a1b2c3d4e5f", ToastLink.Parse(ToastLink.Make("open|0a1b2c3d4e5f", token), token));
        Assert.Equal("open|0a1b2c3d4e5f", ToastLink.Parse(ToastLink.Make("open|0a1b2c3d4e5f", token) + "/", token));
        Assert.Equal("open|0a1b2c3d4e5f", ToastLink.Parse("\"" + ToastLink.Make("open|0a1b2c3d4e5f", token) + "\"", token));
        Assert.Equal("review|abc", ToastLink.Parse(ToastLink.Make("review|abc", token), token));
        Assert.Equal("quiet|Code", ToastLink.Parse(ToastLink.Make("quiet|Code", token), token));
    }

    [Fact]
    public void A_link_from_anywhere_else_can_only_navigate()
    {
        var token = ToastLink.NewToken();
        var other = ToastLink.NewToken();
        Assert.Equal("open|abc", ToastLink.Parse(ToastLink.Make("review|abc", other), token));
        Assert.Equal("open|abc", ToastLink.Parse(ToastLink.Make("me|abc", other), token));
        Assert.Equal("page|home", ToastLink.Parse(ToastLink.Make("quiet|Code", other), token));
        Assert.Equal("page|activity", ToastLink.Parse(ToastLink.Make("page|activity", other), token));
        Assert.Null(ToastLink.Parse("https://evil.example/open|abc", token));
        Assert.Null(ToastLink.Parse(ToastLink.Make("open|a\nb", token), token));
        Assert.Null(ToastLink.Parse(ToastLink.Make("open|<x>", token), token));
        Assert.Null(ToastLink.Parse(ToastLink.Make(new string('a', 400), token), token));
        Assert.Null(ToastLink.Parse("freeedr-tray:nothing", token));
    }

    [Fact]
    public void Notifications_launch_through_the_registered_link_not_the_running_process()
    {
        var n = File.ReadAllText(Path.Combine(RepoRoot(), @"src\Edr.Tray\Services\Notifier.cs"));
        Assert.Contains("activationType=\\\"protocol\\\"", n);
        Assert.DoesNotContain("activationType=\\\"foreground\\\"", n);
        Assert.DoesNotContain("toast.Activated", n);
        Assert.Contains("--activate", n);
        Assert.Contains("ToastInbox.Add", File.ReadAllText(Path.Combine(RepoRoot(), @"src\Edr.Tray\Program.cs")));
    }
}
