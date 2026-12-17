// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class UiScrollAndLayoutRegressionTests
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

    private static XDocument LoadView(string repoRoot, string viewFileName)
    {
        return XDocument.Load(Path.Combine(repoRoot, "src", "Ironshroud.UI.Avalonia", "Views", viewFileName));
    }

    private static string? ElementName(XElement element)
    {
        return element.Attributes()
            .FirstOrDefault(a => string.Equals(a.Name.LocalName, "Name", StringComparison.Ordinal))
            ?.Value;
    }

    private static XElement RequireNamed(XDocument doc, string elementLocalName, string name)
    {
        var element = doc.Descendants().FirstOrDefault(e =>
            string.Equals(e.Name.LocalName, elementLocalName, StringComparison.Ordinal) &&
            string.Equals(ElementName(e), name, StringComparison.Ordinal));

        Assert.NotNull(element);
        return element!;
    }

    private static XElement RequireListBox(XDocument doc, string itemsSource)
    {
        var element = doc.Descendants().FirstOrDefault(e =>
            string.Equals(e.Name.LocalName, "ListBox", StringComparison.Ordinal) &&
            string.Equals((string?)e.Attribute("ItemsSource"), itemsSource, StringComparison.Ordinal));

        Assert.NotNull(element);
        return element!;
    }

    private static bool HasAttributeWithValue(XElement element, string localName, string value)
    {
        return element.Attributes().Any(a =>
            string.Equals(a.Name.LocalName, localName, StringComparison.Ordinal) &&
            string.Equals(a.Value, value, StringComparison.OrdinalIgnoreCase));
    }

    private static void AssertBringIntoViewDisabled(XElement element, string context)
    {
        Assert.True(
            HasAttributeWithValue(element, "BringIntoViewOnFocusChange", "False") ||
            HasAttributeWithValue(element, "ScrollViewer.BringIntoViewOnFocusChange", "False"),
            $"{context} should set BringIntoViewOnFocusChange=\"False\".");
    }

    private static void AssertAutoScrollDisabled(XElement element, string context)
    {
        Assert.True(
            HasAttributeWithValue(element, "AutoScrollToSelectedItem", "False"),
            $"{context} should set AutoScrollToSelectedItem=\"False\".");
    }

    [Fact]
    public void PageScroll_is_named_and_does_not_bring_focus_into_view_on_agent_surfaces()
    {
        var repoRoot = FindRepoRoot();
        var views = new[]
        {
            "AgentStatsView.axaml",
            "AgentDashboardView.axaml",
            "AgentsView.axaml",
            "AgentHealthView.axaml",
        };

        foreach (var view in views)
        {
            var doc = LoadView(repoRoot, view);
            var pageScroll = RequireNamed(doc, "ScrollViewer", "PageScroll");
            AssertBringIntoViewDisabled(pageScroll, $"{view} PageScroll");
        }
    }

    [Fact]
    public void AiAnalyst_results_grid_has_visible_height_and_still_exposes_result_scroll()
    {
        var repoRoot = FindRepoRoot();
        var doc = LoadView(repoRoot, "AiAnalystView.axaml");

        var pageScroll = RequireNamed(doc, "ScrollViewer", "PageScroll");
        AssertBringIntoViewDisabled(pageScroll, "AiAnalystView PageScroll");

        var resultsGrid = RequireNamed(doc, "Grid", "ResultsGrid");
        var minHeightText = (string?)resultsGrid.Attribute("MinHeight");
        Assert.False(string.IsNullOrWhiteSpace(minHeightText), "AiAnalystView ResultsGrid should define MinHeight.");
        Assert.True(
            double.TryParse(minHeightText, NumberStyles.Float, CultureInfo.InvariantCulture, out var minHeight),
            "AiAnalystView ResultsGrid MinHeight should be numeric.");
        Assert.True(minHeight >= 460, $"AiAnalystView ResultsGrid MinHeight should be >= 460, got {minHeight}.");
        Assert.False(string.IsNullOrWhiteSpace((string?)resultsGrid.Attribute("Height")), "AiAnalystView ResultsGrid should define Height.");

        _ = RequireNamed(doc, "ScrollViewer", "ResultScroll");
    }

    [Fact]
    public void AgentStatsView_lists_do_not_auto_scroll_or_bring_rows_into_view()
    {
        var repoRoot = FindRepoRoot();
        var doc = LoadView(repoRoot, "AgentStatsView.axaml");

        var activity = RequireNamed(doc, "ListBox", "ActivityList");
        Assert.Equal("{Binding Activity}", (string?)activity.Attribute("ItemsSource"));
        AssertAutoScrollDisabled(activity, "AgentStatsView ActivityList");
        AssertBringIntoViewDisabled(activity, "AgentStatsView ActivityList");

        var hookEvidence = RequireListBox(doc, "{Binding HookEvidence}");
        AssertAutoScrollDisabled(hookEvidence, "AgentStatsView HookEvidence");
        AssertBringIntoViewDisabled(hookEvidence, "AgentStatsView HookEvidence");

        var findings = RequireListBox(doc, "{Binding Findings}");
        AssertAutoScrollDisabled(findings, "AgentStatsView Findings");
        AssertBringIntoViewDisabled(findings, "AgentStatsView Findings");
    }

    [Fact]
    public void AgentDashboardView_activity_list_is_named_tall_and_does_not_auto_scroll()
    {
        var repoRoot = FindRepoRoot();
        var doc = LoadView(repoRoot, "AgentDashboardView.axaml");

        var activity = RequireNamed(doc, "ListBox", "AgentActivityList");
        Assert.Equal("{Binding AgentActivity.Activity}", (string?)activity.Attribute("ItemsSource"));
        AssertAutoScrollDisabled(activity, "AgentDashboardView AgentActivityList");
        AssertBringIntoViewDisabled(activity, "AgentDashboardView AgentActivityList");
        Assert.Equal("260", (string?)activity.Attribute("Height"));

        var findings = RequireListBox(doc, "{Binding AgentActivity.Findings}");
        AssertAutoScrollDisabled(findings, "AgentDashboardView AgentActivity.Findings");
        AssertBringIntoViewDisabled(findings, "AgentDashboardView AgentActivity.Findings");
    }

    [Fact]
    public void AgentsView_verified_graph_threats_do_not_auto_scroll()
    {
        var repoRoot = FindRepoRoot();
        var doc = LoadView(repoRoot, "AgentsView.axaml");

        var threats = RequireListBox(doc, "{Binding VerifiedGraphThreats}");
        AssertAutoScrollDisabled(threats, "AgentsView VerifiedGraphThreats");
        AssertBringIntoViewDisabled(threats, "AgentsView VerifiedGraphThreats");
    }

    [Fact]
    public void View_code_behind_resets_page_scroll_and_ai_analyst_tracks_results_grid()
    {
        var repoRoot = FindRepoRoot();
        var viewsPath = Path.Combine(repoRoot, "src", "Ironshroud.UI.Avalonia", "Views");

        var scrollResetViews = new[]
        {
            "AgentStatsView.axaml.cs",
            "AgentsView.axaml.cs",
            "AgentHealthView.axaml.cs",
            "AgentDashboardView.axaml.cs",
        };

        foreach (var fileName in scrollResetViews)
        {
            var code = File.ReadAllText(Path.Combine(viewsPath, fileName));
            Assert.Contains("PageScroll.Offset = default", code);
            Assert.Contains("DispatcherPriority.Loaded", code);
        }

        var aiAnalystCode = File.ReadAllText(Path.Combine(viewsPath, "AiAnalystView.axaml.cs"));
        Assert.Contains("ResultsGrid", aiAnalystCode);
        Assert.Contains("PageScroll", aiAnalystCode);
    }
}
