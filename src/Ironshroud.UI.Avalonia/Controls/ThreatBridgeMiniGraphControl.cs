// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// Native Avalonia mini-graph for ThreatBridge Cloud Threat Shield.
/// Renders the central ThreatBridge hub orbited by the 5 live threat categories
/// (Malware, Phishing, Spyware, Trackers, Ads) with zero WebView overhead.
/// </summary>
public sealed class ThreatBridgeMiniGraphControl : Control
{
    private static readonly (string Key, string Label, Color Color)[] CategorySpec =
    [
        ("security:malware", "Malware", Color.FromRgb(0xF4, 0x3F, 0x5E)),
        ("security:ransomware", "Ransomware", Color.FromRgb(0xEF, 0x44, 0x44)),
        ("security:phishing", "Phishing", Color.FromRgb(0xFB, 0x92, 0x3C)),
        ("security:spyware", "Spyware", Color.FromRgb(0xC0, 0x84, 0xFC)),
        ("security:ai_supply_chain", "AI Supply Chain", Color.FromRgb(0x38, 0xBD, 0xF8)),
    ];

    public static readonly StyledProperty<IReadOnlyDictionary<string, int>?> CategoryTotalsProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IReadOnlyDictionary<string, int>?>(nameof(CategoryTotals));

    public static readonly StyledProperty<int> TotalIndicatorsProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, int>(nameof(TotalIndicators));

    public static readonly StyledProperty<string> StateTextProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, string>(nameof(StateText), "VERIFIED SYNC");

    public static readonly StyledProperty<IBrush> TextBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(TextBrush), new SolidColorBrush(Color.Parse("#E6EDF3")));

    public static readonly StyledProperty<IBrush> MutedBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(MutedBrush), new SolidColorBrush(Color.Parse("#8A98A8")));

    public static readonly StyledProperty<IBrush> SurfaceBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(SurfaceBrush), new SolidColorBrush(Color.Parse("#161B22")));

    public static readonly StyledProperty<IBrush> BorderBrushProperty =
        AvaloniaProperty.Register<ThreatBridgeMiniGraphControl, IBrush>(
            nameof(BorderBrush), new SolidColorBrush(Color.Parse("#2E3A47")));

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
        var w = double.IsInfinity(availableSize.Width) ? 520 : Math.Max(260, availableSize.Width);
        return new Size(w, 210);
    }

    public override void Render(DrawingContext context)
    {
        var w = Math.Max(260, Bounds.Width);
        var h = Math.Max(180, Bounds.Height);

        // Subtle rounded canvas backdrop
        context.DrawRectangle(
            SurfaceBrush,
            new Pen(BorderBrush, 1),
            new Rect(0.5, 0.5, w - 1, h - 1),
            10,
            10);

        var cx = w * 0.5;
        var cy = h * 0.52;
        var rx = Math.Min(w * 0.34, 175);
        var ry = Math.Min(h * 0.33, 66);

        // Subtle orbital ring
        var orbitPen = new Pen(new SolidColorBrush(Color.FromArgb(55, 0x38, 0xBD, 0xF8)), 1, DashStyle.Dash);
        context.DrawEllipse(null, orbitPen, new Point(cx, cy), rx, ry);

        var totals = CategoryTotals;
        var typeface = new Typeface("Segoe UI");
        var boldFace = new Typeface("Segoe UI", FontStyle.Normal, FontWeight.SemiBold);

        // Draw category hubs + mini leaf dots
        for (var i = 0; i < CategorySpec.Length; i++)
        {
            var (key, label, color) = CategorySpec[i];
            var count = 0;
            if (totals is not null)
            {
                totals.TryGetValue(key, out count);
                if (count == 0 && key == "privacy:adblock")
                {
                    totals.TryGetValue("privacy:ad", out count);
                }
            }

            var angle = -Math.PI / 2.0 + (i * Math.PI * 2.0 / CategorySpec.Length);
            var hx = cx + Math.Cos(angle) * rx;
            var hy = cy + Math.Sin(angle) * ry;

            // Link from center core to category hub
            var edgePen = new Pen(new SolidColorBrush(Color.FromArgb(120, color.R, color.G, color.B)), 1.5);
            context.DrawLine(edgePen, new Point(cx, cy), new Point(hx, hy));

            // Mini satellite leaf dots around each hub
            var leafCount = count > 0 ? Math.Min(4, 2 + (int)Math.Log10(count + 1)) : 2;
            var leafBrush = new SolidColorBrush(Color.FromArgb(185, color.R, color.G, color.B));
            var leafPen = new Pen(new SolidColorBrush(Color.FromArgb(75, color.R, color.G, color.B)), 1);
            for (var k = 0; k < leafCount; k++)
            {
                var spread = angle + (k - (leafCount - 1) / 2.0) * 0.42;
                var lx = hx + Math.Cos(spread) * 26;
                var ly = hy + Math.Sin(spread) * 20;
                context.DrawLine(leafPen, new Point(hx, hy), new Point(lx, ly));
                context.DrawEllipse(leafBrush, null, new Point(lx, ly), 3.2, 3.2);
            }

            // Hub glow + circle
            var hubRadius = count > 0 ? 11.0 : 8.5;
            context.DrawEllipse(
                new SolidColorBrush(Color.FromArgb(52, color.R, color.G, color.B)),
                null,
                new Point(hx, hy),
                hubRadius + 5,
                hubRadius + 5);
            context.DrawEllipse(
                new SolidColorBrush(color),
                new Pen(new SolidColorBrush(Color.FromArgb(180, 0xFF, 0xFF, 0xFF)), 1),
                new Point(hx, hy),
                hubRadius,
                hubRadius);

            // Category label + count
            var countText = $"{label} ({FormatCompact(count)})";
            var ft = new FormattedText(countText, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, boldFace, 10.5, TextBrush);
            var tx = Math.Clamp(hx - ft.Width / 2.0, 8, w - ft.Width - 8);
            var ty = hy < cy ? hy - hubRadius - ft.Height - 4 : hy + hubRadius + 4;
            context.DrawText(ft, new Point(tx, Math.Clamp(ty, 6, h - ft.Height - 6)));
        }

        // Central ThreatBridge core hub
        var coreColor = Color.FromRgb(0x38, 0xBD, 0xF8);
        context.DrawEllipse(
            new SolidColorBrush(Color.FromArgb(60, coreColor.R, coreColor.G, coreColor.B)),
            null,
            new Point(cx, cy),
            24,
            24);
        context.DrawEllipse(
            new SolidColorBrush(Color.FromRgb(0x0F, 0x17, 0x2A)),
            new Pen(new SolidColorBrush(coreColor), 2.2),
            new Point(cx, cy),
            16,
            16);

        var coreLabel = new FormattedText("TB", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, boldFace, 11, new SolidColorBrush(coreColor));
        context.DrawText(coreLabel, new Point(cx - coreLabel.Width / 2.0, cy - coreLabel.Height / 2.0));

        // Top-left state pill & top-right indicator total
        var stateFt = new FormattedText(StateText ?? "VERIFIED SYNC", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, boldFace, 9.5, new SolidColorBrush(coreColor));
        context.DrawText(stateFt, new Point(12, 9));

        var totalLabel = TotalIndicators > 0 ? $"{TotalIndicators:N0} verified indicators" : "ThreatBridge Observatory";
        var totalFt = new FormattedText(totalLabel, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, typeface, 10, MutedBrush);
        context.DrawText(totalFt, new Point(w - totalFt.Width - 12, 9));
    }

    private static string FormatCompact(int n)
    {
        if (n >= 1_000_000) return $"{n / 1_000_000.0:F1}M";
        if (n >= 1_000) return $"{n / 1_000.0:F1}k";
        return n.ToString(CultureInfo.InvariantCulture);
    }
}
