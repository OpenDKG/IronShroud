// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Maps a <see cref="PageViewModel"/> to its crisp cross-platform vector <see cref="Geometry"/>
/// from <c>Themes/LockTierIcons.axaml</c>.
/// </summary>
public sealed class PageIconConverter : IValueConverter
{
    public static PageIconConverter Instance { get; } = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var key = value switch
        {
            PageViewModel page => ResolveKey(page.Title, page.Glyph),
            string title => ResolveKey(title, null),
            _ => "LockTier.Icon.Overview",
        };

        if (Application.Current is { } app &&
            app.TryFindResource(key, app.ActualThemeVariant, out var resource) &&
            resource is Geometry geometry)
        {
            return geometry;
        }

        return null;
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static string ResolveKey(string? title, string? glyph)
    {
        return title switch
        {
            "Home" or "Mini" => "LockTier.Icon.Home",
            "Agent Dashboard" => "LockTier.Icon.AgentDashboard",
            "Agent Protection" => "LockTier.Icon.Agents",
            "Agent Health" => "LockTier.Icon.AgentHealth",
            "Agent Activity" => "LockTier.Icon.AgentStats",
            "AI Analyst" => "LockTier.Icon.AiAnalyst",
            "Network Dashboard" => "LockTier.Icon.Overview",
            "Network Control" => "LockTier.Icon.Firewall",
            "Live Connections" => "LockTier.Icon.Connections",
            "Applications" => "LockTier.Icon.Apps",
            "Network Events" => "LockTier.Icon.Events",
            "Privacy Dashboard" or "Privacy Shield" => "LockTier.Icon.Privacy",
            "Device Dashboard" => "LockTier.Icon.ShieldCheck",
            "Device Shield" => "LockTier.Icon.ShieldCheck",
            "Integrations" => "LockTier.Icon.Integrations",
            "Settings" => "LockTier.Icon.Settings",
            "Enterprise" or "License & Admin" or "License & Fleet" => "LockTier.Icon.Enterprise",
            "Policies & Compliance" => "LockTier.Icon.ShieldCheck",
            "Deployment Guide" or "Deployment Kit" => "LockTier.Icon.Deploy",
            "Enterprise Guide" => "LockTier.Icon.Guide",
            "Help & Support" or "How to Use" or "Community Guide" => "LockTier.Icon.Guide",
            "About LockTier" => "LockTier.Icon.InfoCircle",
            "ThreatShield Dashboard" => "LockTier.Icon.ShieldCheck",
            _ => glyph switch
            {
                "H" or "M" => "LockTier.Icon.Home",
                "F" => "LockTier.Icon.Firewall",
                "C" => "LockTier.Icon.Connections",
                "A" => "LockTier.Icon.Apps",
                "E" => "LockTier.Icon.Events",
                "P" => "LockTier.Icon.Privacy",
                "G" => "LockTier.Icon.Settings",
                "I" => "LockTier.Icon.AiAnalyst",
                _ => "LockTier.Icon.Overview",
            },
        };
    }
}
