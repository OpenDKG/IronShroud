// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// Maps a <see cref="PageViewModel"/> to its crisp cross-platform vector <see cref="Geometry"/>
/// from <c>Themes/IronshroudIcons.axaml</c>.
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
            _ => "Ironshroud.Icon.Overview",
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
            "Home" or "Mini" => "Ironshroud.Icon.Home",
            "Agent Dashboard" => "Ironshroud.Icon.AgentDashboard",
            "Agent Protection" => "Ironshroud.Icon.Agents",
            "Agent Health" => "Ironshroud.Icon.AgentHealth",
            "Agent Activity" => "Ironshroud.Icon.AgentStats",
            "AI Analyst" => "Ironshroud.Icon.AiAnalyst",
            "Network Dashboard" => "Ironshroud.Icon.Overview",
            "Network Control" => "Ironshroud.Icon.Firewall",
            "Live Connections" => "Ironshroud.Icon.Connections",
            "Applications" => "Ironshroud.Icon.Apps",
            "Network Events" => "Ironshroud.Icon.Events",
            "Privacy Dashboard" or "Privacy Shield" => "Ironshroud.Icon.Privacy",
            "Integrations" => "Ironshroud.Icon.Integrations",
            "Settings" => "Ironshroud.Icon.Settings",
            "Enterprise" or "License & Admin" => "Ironshroud.Icon.Enterprise",
            "Deployment Guide" => "Ironshroud.Icon.Deploy",
            "Help & Support" or "How to Use" => "Ironshroud.Icon.Guide",
            "About IronShroud" => "Ironshroud.Icon.InfoCircle",
            "ThreatShield Dashboard" => "Ironshroud.Icon.ShieldCheck",
            _ => glyph switch
            {
                "H" or "M" => "Ironshroud.Icon.Home",
                "F" => "Ironshroud.Icon.Firewall",
                "C" => "Ironshroud.Icon.Connections",
                "A" => "Ironshroud.Icon.Apps",
                "E" => "Ironshroud.Icon.Events",
                "P" => "Ironshroud.Icon.Privacy",
                "G" => "Ironshroud.Icon.Settings",
                "I" => "Ironshroud.Icon.AiAnalyst",
                _ => "Ironshroud.Icon.Overview",
            },
        };
    }
}
