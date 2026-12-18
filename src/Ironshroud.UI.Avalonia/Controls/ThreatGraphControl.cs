// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Ironshroud.Contracts.Blackbox;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// Architectural local verified-threat telemetry distribution for Agent Protection.
/// Replaces decorative spiderwebs with a clean proportional breakdown, severity share,
/// and top verified indicator sample harmonized with the active IronShroud theme.
/// </summary>
public sealed class ThreatGraphControl : Control
{
    private static readonly Dictionary<string, (string Label, Color Color)> Categories =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["escalation"] = ("Privilege escalation", Color.FromRgb(0xC8, 0x41, 0x4B)),
            ["injection"] = ("Prompt injection", Color.FromRgb(0xD4, 0x62, 0x6A)),
            ["secret"] = ("Secret exposure", Color.FromRgb(0xC9, 0xA2, 0x5B)),
            ["dependency"] = ("Supply chain", Color.FromRgb(0xB8, 0x94, 0x56)),
            ["fileaccess"] = ("Sensitive file access", Color.FromRgb(0x9C, 0x98, 0x90)),
            ["skill"] = ("Suspicious skill", Color.FromRgb(0x88, 0x92, 0xA0)),
            ["ioc"] = ("Network IOC", Color.FromRgb(0x2D, 0x9B, 0x70)),
            ["other"] = ("Other guard rule", Color.FromRgb(0x6F, 0x6C, 0x66)),
        };

    private static readonly FontFamily LuxurySerifFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Cormorant Garamond");
    private static readonly FontFamily LuxurySansFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily DefaultSansFont = new("Segoe UI");

    private static bool IsSovereignTheme =>
        Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignPlatinum
        || Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignLight;

    public static readonly StyledProperty<IReadOnlyList<BlackboxGraphThreat>?> ThreatsProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IReadOnlyList<BlackboxGraphThreat>?>(nameof(Threats));

    public static readonly StyledProperty<IReadOnlyDictionary<string, int>?> CategoryTotalsProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IReadOnlyDictionary<string, int>?>(nameof(CategoryTotals));

    public static readonly StyledProperty<int> TotalProperty =
        AvaloniaProperty.Register<ThreatGraphControl, int>(nameof(Total));

    public static readonly StyledProperty<string> StateTextProperty =
        AvaloniaProperty.Register<ThreatGraphControl, string>(nameof(StateText), "Verified telemetry");

    public static readonly StyledProperty<IBrush> TextBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush>(
            nameof(TextBrush),
            new SolidColorBrush(Color.Parse("#ECEAE4")));

    public static readonly StyledProperty<IBrush> MutedBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush>(
            nameof(MutedBrush),
            new SolidColorBrush(Color.Parse("#8A8780")));

    public static readonly StyledProperty<IBrush> SurfaceBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush>(
            nameof(SurfaceBrush),
            new SolidColorBrush(Color.Parse("#111115")));

    public static readonly StyledProperty<IBrush> BorderBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush>(
            nameof(BorderBrush),
            new SolidColorBrush(Color.Parse("#26ECEAE4")));

    public static readonly StyledProperty<IBrush?> AccentBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush?>(nameof(AccentBrush));

    public static readonly StyledProperty<IBrush?> HubFillBrushProperty =
        AvaloniaProperty.Register<ThreatGraphControl, IBrush?>(nameof(HubFillBrush));

    static ThreatGraphControl()
    {
        AffectsRender<ThreatGraphControl>(
            ThreatsProperty,
            CategoryTotalsProperty,
            TotalProperty,
            StateTextProperty,
            TextBrushProperty,
            MutedBrushProperty,
            SurfaceBrushProperty,
            BorderBrushProperty,
            AccentBrushProperty,
            HubFillBrushProperty);
    }

    public IReadOnlyList<BlackboxGraphThreat>? Threats
    {
        get => GetValue(ThreatsProperty);
        set => SetValue(ThreatsProperty, value);
    }

    public IReadOnlyDictionary<string, int>? CategoryTotals
    {
        get => GetValue(CategoryTotalsProperty);
        set => SetValue(CategoryTotalsProperty, value);
    }

    public int Total
    {
        get => GetValue(TotalProperty);
        set => SetValue(TotalProperty, value);
    }

    public string StateText
    {
        get => GetValue(StateTextProperty);
        set => SetValue(StateTextProperty, value);
    }

    public IBrush TextBrush
    {
        get => GetValue(TextBrushProperty);
        set => SetValue(TextBrushProperty, value);
    }

    public IBrush MutedBrush
    {
        get => GetValue(MutedBrushProperty);
        set => SetValue(MutedBrushProperty, value);
    }

    public IBrush SurfaceBrush
    {
        get => GetValue(SurfaceBrushProperty);
        set => SetValue(SurfaceBrushProperty, value);
    }

    public IBrush BorderBrush
    {
        get => GetValue(BorderBrushProperty);
        set => SetValue(BorderBrushProperty, value);
    }

    public IBrush? AccentBrush
    {
        get => GetValue(AccentBrushProperty);
        set => SetValue(AccentBrushProperty, value);
    }

    public IBrush? HubFillBrush
    {
        get => GetValue(HubFillBrushProperty);
        set => SetValue(HubFillBrushProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        var w = Bounds.Width;
        var h = Bounds.Height;
        if (w < 200 || h < 140)
        {
            return;
        }

        var surface = ResolveThemeBrush(SurfaceBrushProperty, "Ironshroud.Surface", SurfaceBrush);
        var border = ResolveThemeBrush(BorderBrushProperty, "Ironshroud.Border", BorderBrush);
        var textBrush = ResolveThemeBrush(TextBrushProperty, "Ironshroud.TextPrimary", TextBrush);
        var mutedBrush = ResolveThemeBrush(MutedBrushProperty, "Ironshroud.TextMuted", MutedBrush);
        var emerald = ResolveBrush("Ironshroud.Success", "#2D9B70");

        context.DrawRectangle(surface, new Pen(border, 1), new Rect(0.5, 0.5, w - 1, h - 1), 3, 3);

        var padX = 20.0;
        var padTop = 16.0;
        var innerW = w - padX * 2;
        var serifFace = new Typeface(IsSovereignTheme ? LuxurySerifFont : DefaultSansFont, FontStyle.Normal, FontWeight.Medium);
        var sansFace = new Typeface(IsSovereignTheme ? LuxurySansFont : DefaultSansFont, FontStyle.Normal, FontWeight.Normal);
        var sansMedium = new Typeface(IsSovereignTheme ? LuxurySansFont : DefaultSansFont, FontStyle.Normal, FontWeight.Medium);

        var threats = Threats ?? [];
        var slices = BuildSlices(threats);
        var total = Total > 0 ? Total : slices.Sum(s => s.Count);

        // Header
        var kicker = new FormattedText("AGENT PROTECTION — VERIFIED THREAT DISTRIBUTION", CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansMedium, 9.5, mutedBrush);
        context.DrawText(kicker, new Point(padX, padTop));

        var headline = new FormattedText(
            total > 0 ? $"{FormatCount(total)} verified signatures" : "Zero active threats",
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            serifFace,
            21,
            textBrush);
        context.DrawText(headline, new Point(padX, padTop + 14));

        var stateText = string.IsNullOrWhiteSpace(StateText) ? "LOCAL GUARD ACTIVE" : StateText.Trim().ToUpperInvariant();
        var stateFt = new FormattedText(stateText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansMedium, 9.5, textBrush);
        var stateX = Math.Max(padX + 180, w - padX - stateFt.Width - 14);
        context.DrawEllipse(emerald, null, new Point(stateX + 4, padTop + 6), 3.5, 3.5);
        context.DrawText(stateFt, new Point(stateX + 13, padTop));

        var dividerY = padTop + 50;
        context.DrawLine(new Pen(border, 1), new Point(padX, dividerY), new Point(w - padX, dividerY));

        if (slices.Count == 0 || total == 0)
        {
            var emptyTitle = new FormattedText(
                "All watched AI agents are operating within policy.",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                sansMedium,
                12.5,
                textBrush);
            var emptySub = new FormattedText(
                "Prompt injection, privilege escalation, secret exfiltration, and supply-chain findings appear here automatically.",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                sansFace,
                11,
                mutedBrush)
            {
                MaxTextWidth = innerW,
            };
            context.DrawText(emptyTitle, new Point(padX, dividerY + 22));
            context.DrawText(emptySub, new Point(padX, dividerY + 42));
            return;
        }

        // Segmented composition bar
        var trackBrush = new SolidColorBrush(Color.FromArgb(26, 0xEC, 0xEA, 0xE4));
        var stripY = dividerY + 12;
        context.DrawRectangle(trackBrush, null, new Rect(padX, stripY, innerW, 4), 1, 1);

        var sliceSum = Math.Max(1, slices.Sum(s => s.Count));
        var cursor = padX;
        foreach (var slice in slices)
        {
            var color = Categories.TryGetValue(slice.Key, out var spec) ? spec.Color : Color.FromRgb(0x6F, 0x6C, 0x66);
            var segW = Math.Max(3.0, innerW * slice.Count / sliceSum);
            if (cursor + segW > padX + innerW)
            {
                segW = Math.Max(0, padX + innerW - cursor);
            }
            context.DrawRectangle(new SolidColorBrush(color), null, new Rect(cursor, stripY, segW, 4), 1, 1);
            cursor += segW + 2;
        }

        // Proportional category rows
        var rowY = stripY + 16;
        var rowHeight = 28.0;
        var maxRows = Math.Max(1, (int)((h - rowY - 12) / rowHeight));
        var visible = slices.Take(maxRows).ToArray();
        var maxCount = Math.Max(1, visible.Max(s => s.Count));
        var labelColW = 148.0;
        var valueColW = 86.0;
        var barAreaW = Math.Max(60.0, innerW - labelColW - valueColW - 14);

        for (var i = 0; i < visible.Length; i++)
        {
            var slice = visible[i];
            var (label, color) = Categories.TryGetValue(slice.Key, out var spec)
                ? spec
                : ("Other", Color.FromRgb(0x6F, 0x6C, 0x66));
            var y = rowY + i * rowHeight;
            var pct = slice.Count * 100.0 / sliceSum;

            context.DrawEllipse(new SolidColorBrush(color), null, new Point(padX + 4, y + 8), 3.0, 3.0);
            var lblFt = new FormattedText(label, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansFace, 11.5, textBrush);
            context.DrawText(lblFt, new Point(padX + 15, y + 1));

            var barX = padX + labelColW;
            var barY = y + 7;
            context.DrawRectangle(trackBrush, null, new Rect(barX, barY, barAreaW, 3), 1, 1);
            var fillW = Math.Max(4.0, barAreaW * slice.Count / maxCount);
            context.DrawRectangle(new SolidColorBrush(color), null, new Rect(barX, barY, fillW, 3), 1, 1);

            var valFt = new FormattedText(
                $"{FormatCount(slice.Count)}  ({pct:0}%)",
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                sansMedium,
                11,
                textBrush);
            context.DrawText(valFt, new Point(w - padX - valFt.Width, y + 1));
        }
    }

    private List<CategorySlice> BuildSlices(IReadOnlyList<BlackboxGraphThreat> threats)
    {
        var byCategory = new Dictionary<string, List<BlackboxGraphThreat>>(StringComparer.OrdinalIgnoreCase);
        foreach (var threat in threats)
        {
            var key = NormalizeCategory(threat.Category);
            if (!byCategory.TryGetValue(key, out var list))
            {
                list = [];
                byCategory[key] = list;
            }
            list.Add(threat);
        }

        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (CategoryTotals is not null)
        {
            foreach (var (rawKey, rawCount) in CategoryTotals)
            {
                if (rawCount <= 0)
                {
                    continue;
                }
                var key = NormalizeCategory(rawKey);
                counts[key] = counts.TryGetValue(key, out var existing) ? existing + rawCount : rawCount;
            }
        }

        foreach (var (key, list) in byCategory)
        {
            if (!counts.ContainsKey(key))
            {
                counts[key] = list.Count;
            }
        }

        return counts
            .Where(kv => kv.Value > 0)
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => new CategorySlice(
                kv.Key,
                kv.Value,
                byCategory.TryGetValue(kv.Key, out var list) ? list : []))
            .ToList();
    }

    private IBrush ResolveThemeBrush(StyledProperty<IBrush> property, string key, IBrush fallback) =>
        IsSet(property) ? GetValue(property) : ResolveBrush(key, fallback);

    private static IBrush ResolveBrush(string key, string fallbackHex) =>
        ResolveBrush(key, new SolidColorBrush(Color.Parse(fallbackHex)));

    private static IBrush ResolveBrush(string key, IBrush fallback) =>
        Application.Current?.TryFindResource(key, Application.Current.ActualThemeVariant, out var value) == true &&
        value is IBrush brush
            ? brush
            : fallback;

    private static string NormalizeCategory(string? category)
    {
        var key = (category ?? string.Empty).Trim().ToLowerInvariant();
        return Categories.ContainsKey(key) ? key : "other";
    }

    private static string FormatCount(int value) => value switch
    {
        >= 1_000_000 => (value / 1_000_000d).ToString("0.0", CultureInfo.InvariantCulture) + "M",
        >= 1_000 => (value / 1_000d).ToString("0.#", CultureInfo.InvariantCulture) + "k",
        _ => value.ToString(CultureInfo.InvariantCulture),
    };

    private sealed record CategorySlice(string Key, int Count, IReadOnlyList<BlackboxGraphThreat> Threats);
}
