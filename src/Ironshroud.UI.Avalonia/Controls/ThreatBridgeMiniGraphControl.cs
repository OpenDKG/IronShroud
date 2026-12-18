// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// Architectural ThreatBridge intelligence breakdown for ThreatShield.
/// Displays the verified indicator total, live sync state, a segmented composition strip,
/// and proportional category telemetry rows harmonized with the active IronShroud theme.
/// </summary>
public sealed class ThreatBridgeMiniGraphControl : Control
{
    private static readonly (string Key, string Label, Color Color)[] CategorySpec =
    [
        ("security:malware", "Malware", Color.FromRgb(0xC8, 0x41, 0x4B)),
        ("security:ransomware", "Ransomware", Color.FromRgb(0xA6, 0x36, 0x40)),
        ("security:phishing", "Phishing", Color.FromRgb(0xC9, 0xA2, 0x5B)),
        ("security:spyware", "Spyware", Color.FromRgb(0x9C, 0x98, 0x90)),
        ("security:ai_supply_chain", "AI Supply Chain", Color.FromRgb(0x2D, 0x9B, 0x70)),
    ];

    private static readonly FontFamily LuxurySerifFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Cormorant Garamond");
    private static readonly FontFamily LuxurySansFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily DefaultSansFont = new("Segoe UI");

    private static bool IsSovereignTheme =>
        Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignPlatinum
        || Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignLight;

    public static readonly StyledProperty<IReadOnlyDictionary<string, int>?> CategoryTotalsProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IReadOnlyDictionary<string, int>?>(nameof(CategoryTotals));

    public static readonly StyledProperty<int> TotalIndicatorsProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, int>(nameof(TotalIndicators));

    public static readonly StyledProperty<string> StateTextProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, string>(nameof(StateText), "VERIFIED SYNC");

    public static readonly StyledProperty<IBrush> TextBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(TextBrush), new SolidColorBrush(Color.Parse("#ECEAE4")));

    public static readonly StyledProperty<IBrush> MutedBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(MutedBrush), new SolidColorBrush(Color.Parse("#8A8780")));

    public static readonly StyledProperty<IBrush> SurfaceBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(SurfaceBrush), new SolidColorBrush(Color.Parse("#111115")));

    public static readonly StyledProperty<IBrush> BorderBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(BorderBrush), new SolidColorBrush(Color.Parse("#26ECEAE4")));

    static ThreatBridgeMiniGraphControl()
    {
        AffectsRender<ThreatBridgeMiniGraphControl>(
            CategoryTotalsProperty,
            TotalIndicatorsProperty,
            StateTextProperty,
            TextBrushProperty,
            MutedBrushProperty,
            SurfaceBrushProperty,
            BorderBrushProperty);
    }

    public IReadOnlyDictionary<string, int>? CategoryTotals
    {
        get => GetValue(CategoryTotalsProperty);
        set => SetValue(CategoryTotalsProperty, value);
    }

    public int TotalIndicators
    {
        get => GetValue(TotalIndicatorsProperty);
        set => SetValue(TotalIndicatorsProperty, value);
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

    protected override Size MeasureOverride(Size availableSize)
    {
        var w = double.IsInfinity(availableSize.Width) ? 540 : Math.Max(280, availableSize.Width);
        return new Size(w, 224);
    }

    public override void Render(DrawingContext context)
    {
        var w = Math.Max(280, Bounds.Width);
        var h = Math.Max(200, Bounds.Height);

        var surface = ResolveThemeBrush(SurfaceBrushProperty, "Ironshroud.Surface", SurfaceBrush);
        var border = ResolveThemeBrush(BorderBrushProperty, "Ironshroud.Border", BorderBrush);
        var textBrush = ResolveThemeBrush(TextBrushProperty, "Ironshroud.TextPrimary", TextBrush);
        var mutedBrush = ResolveThemeBrush(MutedBrushProperty, "Ironshroud.TextMuted", MutedBrush);
        var emerald = ResolveBrush("Ironshroud.Success", "#2D9B70");

        // Crisp architectural container (3px micro-chamfer, 1px hairline border)
        context.DrawRectangle(surface, new Pen(border, 1), new Rect(0.5, 0.5, w - 1, h - 1), 3, 3);

        var padX = 20.0;
        var padTop = 16.0;
        var innerW = w - padX * 2;

        var serifFace = new Typeface(IsSovereignTheme ? LuxurySerifFont : DefaultSansFont, FontStyle.Normal, FontWeight.Medium);
        var sansFace = new Typeface(IsSovereignTheme ? LuxurySansFont : DefaultSansFont, FontStyle.Normal, FontWeight.Normal);
        var sansMedium = new Typeface(IsSovereignTheme ? LuxurySansFont : DefaultSansFont, FontStyle.Normal, FontWeight.Medium);

        // Collect counts
        var totals = CategoryTotals;
        var counts = new int[CategorySpec.Length];
        var sumCounts = 0;
        for (var i = 0; i < CategorySpec.Length; i++)
        {
            var c = 0;
            if (totals is not null)
            {
                totals.TryGetValue(CategorySpec[i].Key, out c);
            }
            counts[i] = Math.Max(0, c);
            sumCounts += counts[i];
        }

        var displayTotal = TotalIndicators > 0 ? TotalIndicators : sumCounts;
        var denominator = Math.Max(1, sumCounts);

        // Top header strip: Title + Total indicators (left), Status Jewel + StateText (right)
        var kicker = new FormattedText("THREATBRIDGE SIGNED BLOOM INTELLIGENCE", CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansMedium, 9.5, mutedBrush);
        context.DrawText(kicker, new Point(padX, padTop));

        var totalFt = new FormattedText(
            displayTotal > 0 ? $"{FormatCompact(displayTotal)} verified indicators" : "Awaiting signed feed sync",
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            serifFace,
            21,
            textBrush);
        context.DrawText(totalFt, new Point(padX, padTop + 14));

        var stateLabel = string.IsNullOrWhiteSpace(StateText) ? "VERIFIED SYNC" : StateText.Trim().ToUpperInvariant();
        var stateFt = new FormattedText(stateLabel, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansMedium, 9.5, textBrush);
        var badgeRight = w - padX;
        var badgeX = Math.Max(padX + 180, badgeRight - stateFt.Width - 16);
        context.DrawEllipse(emerald, null, new Point(badgeX + 4, padTop + 6), 3.5, 3.5);
        context.DrawText(stateFt, new Point(badgeX + 13, padTop));

        // Segmented proportional composition strip (4px architectural bar)
        var stripY = padTop + 47;
        var trackBrush = new SolidColorBrush(Color.FromArgb(26, 0xEC, 0xEA, 0xE4));
        context.DrawRectangle(trackBrush, null, new Rect(padX, stripY, innerW, 4), 1, 1);

        if (sumCounts > 0)
        {
            var cursor = padX;
            for (var i = 0; i < CategorySpec.Length; i++)
            {
                if (counts[i] <= 0)
                {
                    continue;
                }
                var segW = Math.Max(3.0, innerW * counts[i] / denominator);
                if (cursor + segW > padX + innerW)
                {
                    segW = Math.Max(0, padX + innerW - cursor);
                }
                context.DrawRectangle(new SolidColorBrush(CategorySpec[i].Color), null, new Rect(cursor, stripY, segW, 4), 1, 1);
                cursor += segW + 2;
            }
        }

        // Hairline divider
        var dividerY = stripY + 14;
        context.DrawLine(new Pen(border, 1), new Point(padX, dividerY), new Point(w - padX, dividerY));

        // 5 Clean Architectural Category Rows
        var rowStartY = dividerY + 11;
        var rowHeight = 25.0;
        var maxCat = Math.Max(1, counts.Max());
        var labelColW = 128.0;
        var valueColW = 92.0;
        var barAreaW = Math.Max(60.0, innerW - labelColW - valueColW - 16);

        for (var i = 0; i < CategorySpec.Length; i++)
        {
            var (_, label, color) = CategorySpec[i];
            var count = counts[i];
            var pct = sumCounts > 0 ? (count * 100.0 / denominator) : 0.0;
            var y = rowStartY + i * rowHeight;

            // Mineral jewel dot
            context.DrawEllipse(new SolidColorBrush(color), null, new Point(padX + 4, y + 8), 3.0, 3.0);

            // Category name
            var lblFt = new FormattedText(label, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansFace, 11.5, textBrush);
            context.DrawText(lblFt, new Point(padX + 15, y + 1));

            // Hairline track + proportional fill bar
            var barX = padX + labelColW;
            var barY = y + 7;
            context.DrawRectangle(trackBrush, null, new Rect(barX, barY, barAreaW, 3), 1, 1);
            if (count > 0)
            {
                var fillW = Math.Max(4.0, barAreaW * count / maxCat);
                context.DrawRectangle(new SolidColorBrush(color), null, new Rect(barX, barY, fillW, 3), 1, 1);
            }

            // Right-aligned tabular count + share
            var valText = sumCounts > 0
                ? $"{FormatCompact(count)}  ({pct:0}%)"
                : "0";
            var valFt = new FormattedText(valText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, sansMedium, 11, count > 0 ? textBrush : mutedBrush);
            context.DrawText(valFt, new Point(w - padX - valFt.Width, y + 1));
        }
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

    private static string FormatCompact(int value)
    {
        if (value >= 1_000_000)
        {
            return $"{value / 1_000_000.0:0.#}M";
        }
        if (value >= 1_000)
        {
            return $"{value / 1_000.0:0.#}k";
        }
        return value.ToString(CultureInfo.InvariantCulture);
    }
}
