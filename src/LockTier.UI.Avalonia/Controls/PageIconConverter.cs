// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Maps a <see cref="PageViewModel"/> to its crisp cross-platform theme-aware vector
/// <see cref="Geometry"/> from <c>Themes/LockTierIcons.axaml</c>.
/// Every navigation page has a distinct icon matching its exact purpose.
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

    public static string ResolveKey(string? title, string? glyph)
    {
        return title switch
        {
            "Home" or "Mini" => "LockTier.Icon.Home",
            "Agent Dashboard" => "LockTier.Icon.AgentDashboard",
            "Guard Dashboard" or "ThreatShield Dashboard" => "LockTier.Icon.GuardDashboard",
            "Neural Dashboard" => "LockTier.Icon.NeuralDashboard",
            "Device Dashboard" => "LockTier.Icon.DeviceDashboard",
            "Privacy Dashboard" => "LockTier.Icon.PrivacyDashboard",
            "Network Dashboard" => "LockTier.Icon.Overview",
            "Agent Protection" => "LockTier.Icon.Agents",
            "Agent Activity" => "LockTier.Icon.AgentStats",
            "Agent Health" => "LockTier.Icon.AgentHealth",
            "AI Analyst" => "LockTier.Icon.AiAnalyst",
            "Network Control" => "LockTier.Icon.Firewall",
            "Live Connections" => "LockTier.Icon.Connections",
            "Applications" => "LockTier.Icon.Apps",
            "Network Events" => "LockTier.Icon.Events",
            "Privacy Shield" => "LockTier.Icon.Privacy",
            "Device Shield" => "LockTier.Icon.DeviceShield",
            "Integrations" => "LockTier.Icon.Integrations",
            "Settings" => "LockTier.Icon.Settings",
            "Help & Support" or "How to Use" or "Community Guide" => "LockTier.Icon.Guide",
            "About LockTier" => "LockTier.Icon.InfoCircle",
            "Enterprise" or "License & Admin" or "License & Fleet" => "LockTier.Icon.Enterprise",
            "Policies & Compliance" => "LockTier.Icon.Compliance",
            "Deployment Guide" or "Deployment Kit" => "LockTier.Icon.Deploy",
            "Enterprise Guide" => "LockTier.Icon.EnterpriseGuide",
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
                "T" => "LockTier.Icon.GuardDashboard",
                _ => "LockTier.Icon.Overview",
            },
        };
    }
}
