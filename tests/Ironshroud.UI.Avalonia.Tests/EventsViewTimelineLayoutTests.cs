// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class EventsViewTimelineLayoutTests
{
    private static string FindRepoRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            if (Directory.Exists(Path.Combine(current.FullName, "src", "Ironshroud.UI.Avalonia")))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository root from test output path.");
    }

    [Fact]
    public void Overview_monitoring_tabs_and_event_timeline_provide_ample_vertical_space()
    {
        var repoRoot = FindRepoRoot();
        var overviewDoc = XDocument.Load(
            Path.Combine(repoRoot, "src", "Ironshroud.UI.Avalonia", "Views", "OverviewView.axaml"));
        var eventsDoc = XDocument.Load(
            Path.Combine(repoRoot, "src", "Ironshroud.UI.Avalonia", "Views", "EventsView.axaml"));

        var monitoringTabs = overviewDoc
            .Descendants()
            .FirstOrDefault(e => e.Name.LocalName == "TabControl" &&
                                 string.Equals((string?)e.Attribute("Classes"), "monitoring-tabs", StringComparison.Ordinal));
        Assert.NotNull(monitoringTabs);
        Assert.True(double.TryParse((string?)monitoringTabs!.Attribute("Height"), out var tabHeight));
        Assert.True(tabHeight >= 680, $"Expected monitoring-tabs Height >= 680, got {tabHeight}.");

        var timelineGrid = eventsDoc
            .Descendants()
            .Where(e => e.Name.LocalName == "Grid" && e.Attribute("MinHeight") is not null)
            .FirstOrDefault();
        Assert.NotNull(timelineGrid);
        Assert.True(double.TryParse((string?)timelineGrid!.Attribute("MinHeight"), out var minHeight));
        Assert.True(minHeight >= 300, $"Expected EventsView timeline MinHeight >= 300, got {minHeight}.");
    }
}
