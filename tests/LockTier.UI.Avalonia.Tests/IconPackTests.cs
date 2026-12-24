// SPDX-License-Identifier: GPL-3.0-or-later
using System.Xml.Linq;
using Avalonia.Media;
using LockTier.UI.Avalonia.Controls;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class IconPackTests
{
    private static Dictionary<string, string> LoadIconDictionary()
    {
        var path = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "src", "LockTier.UI.Avalonia", "Themes", "LockTierIcons.axaml"));
        Assert.True(File.Exists(path), $"LockTierIcons.axaml not found at {path}");

        var doc = XDocument.Load(path);
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var el in doc.Descendants().Where(e => e.Name.LocalName == "StreamGeometry"))
        {
            var key = el.Attribute(x + "Key")?.Value;
            Assert.False(string.IsNullOrWhiteSpace(key));
            Assert.False(string.IsNullOrWhiteSpace(el.Value));
            result[key!] = el.Value.Trim();
        }

        return result;
    }

    [Fact]
    public void Every_icon_in_pack_parses_cleanly_with_valid_24x24_bounds()
    {
        var icons = LoadIconDictionary();
        Assert.True(icons.Count >= 30, $"Expected >= 30 icons, found {icons.Count}");

        TestAppBuilder.RunOnUiThread(() =>
        {
            foreach (var (key, data) in icons)
            {
                var geom = StreamGeometry.Parse(data);
                var bounds = geom.Bounds;
                Assert.True(bounds.Width > 8.0 && bounds.Height > 8.0, $"{key} bounds too small: {bounds}");
                Assert.True(bounds.Left >= 0.0 && bounds.Top >= 0.0 && bounds.Right <= 24.5 && bounds.Bottom <= 24.5,
                    $"{key} bounds out of 24x24 viewBox: {bounds}");
            }
        });
    }

    [Fact]
    public void Every_sidebar_page_resolves_to_a_unique_existing_icon()
    {
        var icons = LoadIconDictionary();
        var titles = new[]
        {
            "Home",
            "Agent Dashboard",
            "Guard Dashboard",
            "Neural Dashboard",
            "Device Dashboard",
            "Privacy Dashboard",
            "Network Dashboard",
            "Agent Protection",
            "Agent Activity",
            "Agent Health",
            "AI Analyst",
            "Network Control",
            "Privacy Shield",
            "Device Shield",
            "Integrations",
            "Settings",
            "Community Guide",
            "About LockTier",
            "License & Fleet",
            "Policies & Compliance",
            "Deployment Kit",
            "Enterprise Guide",
        };

        var usedKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var title in titles)
        {
            var key = PageIconConverter.ResolveKey(title, null);
            Assert.True(icons.ContainsKey(key), $"Page '{title}' mapped to missing icon resource '{key}'.");
            Assert.True(usedKeys.Add(key), $"Duplicate sidebar icon '{key}' reused for page '{title}'.");
        }
    }
}
