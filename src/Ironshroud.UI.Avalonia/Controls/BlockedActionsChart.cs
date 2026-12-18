// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// Architectural horizontal bars of blocked guard decisions per AI agent.
/// Harmonized with IronShroud's hairline telemetry typography and Venetian Ruby accent.
/// </summary>
public sealed class BlockedActionsChart : Control
{
    private static readonly FontFamily LuxurySansFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily DefaultSansFont = new("Segoe UI");

    private static FontFamily ActiveSansFont =>
        Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignPlatinum
        || Application.Current?.ActualThemeVariant == IronshroudThemeVariants.SovereignLight
            ? LuxurySansFont
            : DefaultSansFont;

    public static readonly StyledProperty<IReadOnlyList<AgentBlockBar>?> BarsProperty =
        AvaloniaProperty.Register<BlockedActionsChart, IReadOnlyList<AgentBlockBar>?>(nameof(Bars));

    public static readonly StyledProperty<IBrush> TextBrushProperty =
        AvaloniaProperty.Register<BlockedActionsChart, IBrush>(
            nameof(TextBrush), new SolidColorBrush(Color.FromRgb(0xEC, 0xEA, 0xE4)));

    public static readonly StyledProperty<IBrush> MutedBrushProperty =
        AvaloniaProperty.Register<BlockedActionsChart, IBrush>(
            nameof(MutedBrush), new SolidColorBrush(Color.FromRgb(0x8A, 0x87, 0x80)));

    public static readonly StyledProperty<IBrush> BarBrushProperty =
        AvaloniaProperty.Register<BlockedActionsChart, IBrush>(
            nameof(BarBrush), new SolidColorBrush(Color.FromRgb(0xC8, 0x41, 0x4B)));

    public static readonly StyledProperty<int> MaxRowsProperty =
        AvaloniaProperty.Register<BlockedActionsChart, int>(nameof(MaxRows), int.MaxValue);

    static BlockedActionsChart()
    {
        AffectsRender<BlockedActionsChart>(
            BarsProperty, TextBrushProperty, MutedBrushProperty, BarBrushProperty, MaxRowsProperty);
        AffectsMeasure<BlockedActionsChart>(BarsProperty, MaxRowsProperty);
    }

    public IReadOnlyList<AgentBlockBar>? Bars
    {
        get => GetValue(BarsProperty);
        set => SetValue(BarsProperty, value);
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

    public IBrush BarBrush
    {
        get => GetValue(BarBrushProperty);
        set => SetValue(BarBrushProperty, value);
    }

    /// <summary>Rows to draw; the remaining bars stay out of the compact views.</summary>
    public int MaxRows
    {
        get => GetValue(MaxRowsProperty);
        set => SetValue(MaxRowsProperty, value);
    }

    private const double RowHeight = 28;
    private const double LabelWidth = 118;
    private const double ValueWidth = 56;

    protected override Size MeasureOverride(Size availableSize)
    {
        var rows = Math.Min(Bars?.Count ?? 0, Math.Max(1, MaxRows));
        var width = double.IsInfinity(availableSize.Width) ? 420 : availableSize.Width;
        return new Size(width, Math.Max(48, rows * RowHeight + 8));
    }

    public override void Render(DrawingContext context)
    {
        var textBrush = ResolveThemeBrush(TextBrushProperty, "Ironshroud.TextPrimary", TextBrush);
        var mutedBrush = ResolveThemeBrush(MutedBrushProperty, "Ironshroud.TextMuted", MutedBrush);
        var barBrush = IsSet(BarBrushProperty) ? BarBrush : ResolveBrush("Ironshroud.Critical", BarBrush);
        var trackBrush = new SolidColorBrush(Color.FromArgb(26, 0xEC, 0xEA, 0xE4));
        var hairlinePen = new Pen(new SolidColorBrush(Color.FromArgb(20, 0xEC, 0xEA, 0xE4)), 1);

        var all = Bars;
        if (all is null || all.Count == 0)
        {
            var empty = new FormattedText(
                "No blocked actions recorded yet.",
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                new Typeface(ActiveSansFont),
                11.5,
                mutedBrush);
            context.DrawText(empty, new Point(2, 8));
            return;
        }

        var bars = all.Take(Math.Max(1, MaxRows)).ToArray();
        var width = Math.Max(240, Bounds.Width);
        var maximum = Math.Max(1, bars.Max(bar => bar.Count));
        var barArea = Math.Max(48, width - LabelWidth - ValueWidth - 8);
        var sansFace = new Typeface(ActiveSansFont, FontStyle.Normal, FontWeight.Normal);
        var sansMedium = new Typeface(ActiveSansFont, FontStyle.Normal, FontWeight.Medium);

        for (var index = 0; index < bars.Length; index++)
        {
            var bar = bars[index];
            var y = index * RowHeight;

            var label = new FormattedText(
                bar.Label,
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                sansFace,
                11.5,
                textBrush);
            context.DrawText(label, new Point(0, y + 6));

            // Full-width subtle hairline track + 4px architectural ruby bar
            context.DrawRectangle(trackBrush, null, new Rect(LabelWidth, y + 12, barArea, 4), 1, 1);
            var barWidth = Math.Max(4, barArea * bar.Count / maximum);
            context.DrawRectangle(barBrush, null, new Rect(LabelWidth, y + 12, barWidth, 4), 1, 1);

            var value = new FormattedText(
                bar.Count.ToString(CultureInfo.InvariantCulture),
                CultureInfo.CurrentCulture,
                FlowDirection.LeftToRight,
                sansMedium,
                11,
                textBrush);
            context.DrawText(value, new Point(width - value.Width - 2, y + 6));

            if (index < bars.Length - 1)
            {
                context.DrawLine(hairlinePen, new Point(0, y + RowHeight - 1), new Point(width, y + RowHeight - 1));
            }
        }
    }

    private IBrush ResolveThemeBrush(StyledProperty<IBrush> property, string key, IBrush fallback) =>
        IsSet(property) ? GetValue(property) : ResolveBrush(key, fallback);

    private static IBrush ResolveBrush(string key, IBrush fallback) =>
        Application.Current?.TryFindResource(key, Application.Current.ActualThemeVariant, out var value) == true &&
        value is IBrush brush
            ? brush
            : fallback;
}
