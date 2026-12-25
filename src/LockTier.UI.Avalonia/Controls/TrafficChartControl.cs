// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Specialized;
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;

namespace LockTier.UI.Avalonia.Controls;

/// <summary>
/// Theme-adaptive smooth measured-throughput telemetry chart. Plots <c>TrafficEngine</c> samples
/// using monotone cubic Hermite splines (zero overshoot) with translucent theme-derived gradient
/// fills, live endpoint halos, nice-number scale headroom, and an interactive hover crosshair.
/// Genuine long pauses (NaN gaps) remain visible gaps rather than invented zeros.
/// </summary>
public sealed class TrafficChartControl : Control
{
    public static readonly StyledProperty<IList<double>?> UploadSeriesProperty =
        AvaloniaProperty.Register<TrafficChartControl, IList<double>?>(nameof(UploadSeries));

    public static readonly StyledProperty<IList<double>?> DownloadSeriesProperty =
        AvaloniaProperty.Register<TrafficChartControl, IList<double>?>(nameof(DownloadSeries));

    public static readonly StyledProperty<IBrush?> GridLineBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(GridLineBrush));

    public static readonly StyledProperty<IBrush?> UploadBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(UploadBrush));

    public static readonly StyledProperty<IBrush?> DownloadBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(DownloadBrush));

    public static readonly StyledProperty<IBrush?> MutedBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(MutedBrush));

    public static readonly StyledProperty<IBrush?> TextBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(TextBrush));

    public static readonly StyledProperty<IBrush?> TooltipBackgroundBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(TooltipBackgroundBrush));

    public static readonly StyledProperty<IBrush?> TooltipBorderBrushProperty =
        AvaloniaProperty.Register<TrafficChartControl, IBrush?>(nameof(TooltipBorderBrush));

    public static readonly StyledProperty<bool> IsCompactProperty =
        AvaloniaProperty.Register<TrafficChartControl, bool>(nameof(IsCompact));

    private static readonly DashStyle SubtleGridDash = new([3, 4], 0);
    private static readonly DashStyle CrosshairDash = new([2, 3], 0);
    private static readonly Typeface LabelTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.Medium);
    private static readonly Typeface TooltipTypeface = new(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold);

    private bool _isAttached;
    private double? _hoverX;

    static TrafficChartControl()
    {
        AffectsRender<TrafficChartControl>(
            GridLineBrushProperty,
            UploadBrushProperty,
            DownloadBrushProperty,
            MutedBrushProperty,
            TextBrushProperty,
            TooltipBackgroundBrushProperty,
            TooltipBorderBrushProperty,
            IsCompactProperty);
    }

    public TrafficChartControl()
    {
        ClipToBounds = true;
    }

    public IList<double>? UploadSeries
    {
        get => GetValue(UploadSeriesProperty);
        set => SetValue(UploadSeriesProperty, value);
    }

    public IList<double>? DownloadSeries
    {
        get => GetValue(DownloadSeriesProperty);
        set => SetValue(DownloadSeriesProperty, value);
    }

    public IBrush? GridLineBrush
    {
        get => GetValue(GridLineBrushProperty);
        set => SetValue(GridLineBrushProperty, value);
    }

    public IBrush? UploadBrush
    {
        get => GetValue(UploadBrushProperty);
        set => SetValue(UploadBrushProperty, value);
    }

    public IBrush? DownloadBrush
    {
        get => GetValue(DownloadBrushProperty);
        set => SetValue(DownloadBrushProperty, value);
    }

    public IBrush? MutedBrush
    {
        get => GetValue(MutedBrushProperty);
        set => SetValue(MutedBrushProperty, value);
    }

    public IBrush? TextBrush
    {
        get => GetValue(TextBrushProperty);
        set => SetValue(TextBrushProperty, value);
    }

    public IBrush? TooltipBackgroundBrush
    {
        get => GetValue(TooltipBackgroundBrushProperty);
        set => SetValue(TooltipBackgroundBrushProperty, value);
    }

    public IBrush? TooltipBorderBrush
    {
        get => GetValue(TooltipBorderBrushProperty);
        set => SetValue(TooltipBorderBrushProperty, value);
    }

    public bool IsCompact
    {
        get => GetValue(IsCompactProperty);
        set => SetValue(IsCompactProperty, value);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _isAttached = true;
        AttachSeries(UploadSeries as INotifyCollectionChanged);
        AttachSeries(DownloadSeries as INotifyCollectionChanged);
        InvalidateVisual();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _isAttached = false;
        _hoverX = null;
        DetachSeries(UploadSeries as INotifyCollectionChanged);
        DetachSeries(DownloadSeries as INotifyCollectionChanged);
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == UploadSeriesProperty || change.Property == DownloadSeriesProperty)
        {
            if (_isAttached)
            {
                DetachSeries(change.OldValue as INotifyCollectionChanged);
                AttachSeries(change.NewValue as INotifyCollectionChanged);
            }

            InvalidateVisual();
        }
    }

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var pos = e.GetPosition(this);
        if (!_hoverX.HasValue || Math.Abs(_hoverX.Value - pos.X) >= 1.0)
        {
            _hoverX = pos.X;
            InvalidateVisual();
        }
    }

    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        if (_hoverX.HasValue)
        {
            _hoverX = null;
            InvalidateVisual();
        }
    }

    private void AttachSeries(INotifyCollectionChanged? collection)
    {
        if (collection is null)
        {
            return;
        }

        collection.CollectionChanged -= OnSeriesChanged;
        collection.CollectionChanged += OnSeriesChanged;
    }

    private void DetachSeries(INotifyCollectionChanged? collection)
    {
        if (collection is null)
        {
            return;
        }

        collection.CollectionChanged -= OnSeriesChanged;
    }

    private void OnSeriesChanged(object? sender, NotifyCollectionChangedEventArgs e) => InvalidateVisual();

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        var width = Bounds.Width;
        var height = Bounds.Height;
        if (width <= 12 || height <= 12)
        {
            return;
        }

        // Transparent hit-test fill so pointer hover works everywhere over the plot area.
        context.FillRectangle(Brushes.Transparent, new Rect(0, 0, width, height));

        var compact = IsCompact || height < 100;
        var paddingLeft = compact ? 6d : 10d;
        var paddingRight = compact ? 54d : 66d;
        var paddingTop = compact ? 8d : 12d;
        var paddingBottom = compact ? 8d : 14d;
        var plotWidth = Math.Max(1, width - paddingLeft - paddingRight);
        var plotHeight = Math.Max(1, height - paddingTop - paddingBottom);
        var plotBottom = paddingTop + plotHeight;

        var gridColor = ExtractColor(GridLineBrush ?? ResolveBrush("LockTier.GridLine", "#288A98A8"), Color.Parse("#288A98A8"));
        var uploadBrush = UploadBrush ?? ResolveBrush("LockTier.Upload", "#9BA1AE");
        var downloadBrush = DownloadBrush ?? ResolveBrush("LockTier.Download", "#2D9B70");
        var mutedBrush = MutedBrush ?? ResolveBrush("LockTier.TextMuted", "#8A8780");
        var textBrush = TextBrush ?? ResolveBrush("LockTier.TextPrimary", "#ECEEF2");
        var tooltipBg = TooltipBackgroundBrush ?? ResolveBrush("LockTier.PopupSurface", "#F214151A");
        var tooltipBorder = TooltipBorderBrush ?? ResolveBrush("LockTier.BorderStrong", "#3A3E4A");

        var uploadColor = ExtractColor(uploadBrush, Color.Parse("#9BA1AE"));
        var downloadColor = ExtractColor(downloadBrush, Color.Parse("#2D9B70"));

        var dashedGridPen = new Pen(new SolidColorBrush(WithAlpha(gridColor, 130)), 1, dashStyle: SubtleGridDash);
        var baselinePen = new Pen(new SolidColorBrush(WithAlpha(gridColor, 190)), 1);

        var gridRows = compact ? 2 : 3;
        for (var row = 0; row <= gridRows; row++)
        {
            var y = paddingTop + (plotHeight * row / gridRows);
            var pen = row == gridRows ? baselinePen : dashedGridPen;
            context.DrawLine(pen, new Point(paddingLeft, y), new Point(paddingLeft + plotWidth, y));
        }

        var upload = UploadSeries;
        var download = DownloadSeries;
        var count = Math.Max(upload?.Count ?? 0, download?.Count ?? 0);
        var hasData = HasAnyFinite(upload) || HasAnyFinite(download);
        if (!hasData || count < 2)
        {
            DrawLabel(
                context,
                "Collecting live throughput…",
                new Point(paddingLeft + 8, paddingTop + (plotHeight / 2) - 7),
                mutedBrush,
                compact ? 9.5 : 10.5,
                LabelTypeface);
            return;
        }

        var rawMax = Math.Max(MaxFinite(upload), MaxFinite(download));
        var scaleMax = ComputeNiceCeiling(rawMax * 1.12);

        // Draw Upload first (secondary layer), then Download on top (primary layer) for clean depth.
        var strokeWidth = compact ? 1.75 : 2.15;
        if (upload is not null)
        {
            DrawSmoothAreaSeries(
                context,
                upload,
                count,
                uploadBrush,
                uploadColor,
                strokeWidth * 0.9,
                topFillAlpha: 0.16,
                midFillAlpha: 0.05,
                scaleMax,
                paddingLeft,
                paddingTop,
                plotWidth,
                plotHeight);
        }

        if (download is not null)
        {
            DrawSmoothAreaSeries(
                context,
                download,
                count,
                downloadBrush,
                downloadColor,
                strokeWidth,
                topFillAlpha: 0.28,
                midFillAlpha: 0.09,
                scaleMax,
                paddingLeft,
                paddingTop,
                plotWidth,
                plotHeight);
        }

        // Right-axis scale labels (aligned cleanly to horizontal gridlines).
        var labelFontSize = compact ? 8.5 : 9.5;
        var axisX = paddingLeft + plotWidth + 8;
        DrawLabel(context, FormatRate(scaleMax), new Point(axisX, paddingTop - 6), mutedBrush, labelFontSize, LabelTypeface);
        if (!compact)
        {
            DrawLabel(context, FormatRate(scaleMax * 0.5), new Point(axisX, paddingTop + (plotHeight * 0.5) - 6), mutedBrush, labelFontSize, LabelTypeface);
        }

        DrawLabel(context, compact ? "0" : "0 B/s", new Point(axisX, plotBottom - 6), mutedBrush, labelFontSize, LabelTypeface);

        // Live endpoint glow indicators on the rightmost finite sample.
        DrawLiveEndpoint(context, upload, count, uploadBrush, uploadColor, scaleMax, paddingLeft, paddingTop, plotWidth, plotHeight, compact);
        DrawLiveEndpoint(context, download, count, downloadBrush, downloadColor, scaleMax, paddingLeft, paddingTop, plotWidth, plotHeight, compact);

        // Interactive pointer hover crosshair + theme-matched floating rate pill.
        if (_hoverX.HasValue && _hoverX.Value >= paddingLeft && _hoverX.Value <= paddingLeft + plotWidth)
        {
            var ratio = Math.Clamp((_hoverX.Value - paddingLeft) / plotWidth, 0, 1);
            var idx = (int)Math.Round(ratio * (count - 1));
            var downVal = GetFiniteAt(download, idx);
            var upVal = GetFiniteAt(upload, idx);

            if (downVal.HasValue || upVal.HasValue)
            {
                var snapX = paddingLeft + (plotWidth * idx / Math.Max(1, count - 1));
                var crossPen = new Pen(new SolidColorBrush(WithAlpha(ExtractColor(mutedBrush, Color.Parse("#8A98A8")), 145)), 1, dashStyle: CrosshairDash);
                context.DrawLine(crossPen, new Point(snapX, paddingTop), new Point(snapX, plotBottom));

                if (upVal.HasValue)
                {
                    var uy = MapY(upVal.Value, scaleMax, paddingTop, plotHeight);
                    DrawHighlightDot(context, new Point(snapX, uy), uploadBrush, uploadColor, tooltipBg);
                }

                if (downVal.HasValue)
                {
                    var dy = MapY(downVal.Value, scaleMax, paddingTop, plotHeight);
                    DrawHighlightDot(context, new Point(snapX, dy), downloadBrush, downloadColor, tooltipBg);
                }

                DrawHoverTooltip(
                    context,
                    snapX,
                    paddingLeft,
                    paddingTop,
                    plotWidth,
                    downVal,
                    upVal,
                    downloadBrush,
                    uploadBrush,
                    textBrush,
                    tooltipBg,
                    tooltipBorder,
                    compact);
            }
        }
    }

    private static void DrawSmoothAreaSeries(
        DrawingContext context,
        IList<double> values,
        int totalCount,
        IBrush strokeBrush,
        Color baseColor,
        double strokeWidth,
        double topFillAlpha,
        double midFillAlpha,
        double scaleMax,
        double left,
        double top,
        double width,
        double height)
    {
        var bottom = top + height;
        var segments = SplitFiniteSegments(values, totalCount, scaleMax, left, top, width, height);
        if (segments.Count == 0)
        {
            return;
        }

        var fillBrush = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(0, 1, RelativeUnit.Relative),
            GradientStops =
            {
                new GradientStop(WithAlpha(baseColor, (byte)Math.Round(255 * topFillAlpha)), 0.0),
                new GradientStop(WithAlpha(baseColor, (byte)Math.Round(255 * midFillAlpha)), 0.58),
                new GradientStop(WithAlpha(baseColor, 0), 1.0),
            },
        };

        var strokePen = new Pen(strokeBrush, strokeWidth, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);

        foreach (var pts in segments)
        {
            if (pts.Count == 1)
            {
                context.DrawEllipse(strokeBrush, null, pts[0], strokeWidth * 1.1, strokeWidth * 1.1);
                continue;
            }

            var tangents = ComputeMonotoneTangents(pts);

            // Area fill geometry
            var areaGeometry = new StreamGeometry();
            using (var area = areaGeometry.Open())
            {
                area.BeginFigure(new Point(pts[0].X, bottom), isFilled: true);
                area.LineTo(pts[0]);
                TraceMonotoneCurve(area, pts, tangents, top, bottom);
                area.LineTo(new Point(pts[^1].X, bottom));
                area.EndFigure(isClosed: true);
            }

            context.DrawGeometry(fillBrush, null, areaGeometry);

            // Crisp top stroke geometry
            var lineGeometry = new StreamGeometry();
            using (var line = lineGeometry.Open())
            {
                line.BeginFigure(pts[0], isFilled: false);
                TraceMonotoneCurve(line, pts, tangents, top, bottom);
                line.EndFigure(isClosed: false);
            }

            context.DrawGeometry(null, strokePen, lineGeometry);
        }
    }

    private static List<List<Point>> SplitFiniteSegments(
        IList<double> values,
        int totalCount,
        double scaleMax,
        double left,
        double top,
        double width,
        double height)
    {
        var segments = new List<List<Point>>();
        List<Point>? current = null;
        var denom = Math.Max(1, totalCount - 1);

        for (var i = 0; i < values.Count; i++)
        {
            var v = values[i];
            if (!double.IsFinite(v) || v < 0)
            {
                current = null;
                continue;
            }

            var x = left + (width * i / denom);
            var y = MapY(v, scaleMax, top, height);
            if (current is null)
            {
                current = [];
                segments.Add(current);
            }

            current.Add(new Point(x, y));
        }

        return segments;
    }

    /// <summary>
    /// Fritsch-Carlson monotone cubic Hermite tangents: smooth curves that never ring or overshoot
    /// below 0 B/s or above local peaks.
    /// </summary>
    private static double[] ComputeMonotoneTangents(List<Point> pts)
    {
        var n = pts.Count;
        var m = new double[n];
        if (n < 2)
        {
            return m;
        }

        var d = new double[n - 1];
        for (var i = 0; i < n - 1; i++)
        {
            var dx = pts[i + 1].X - pts[i].X;
            d[i] = dx > 1e-6 ? (pts[i + 1].Y - pts[i].Y) / dx : 0;
        }

        m[0] = d[0];
        m[n - 1] = d[n - 2];

        for (var i = 1; i < n - 1; i++)
        {
            if (d[i - 1] * d[i] <= 0)
            {
                m[i] = 0;
            }
            else
            {
                m[i] = (d[i - 1] + d[i]) * 0.5;
            }
        }

        for (var i = 0; i < n - 1; i++)
        {
            if (Math.Abs(d[i]) < 1e-9)
            {
                m[i] = 0;
                m[i + 1] = 0;
                continue;
            }

            var alpha = m[i] / d[i];
            var beta = m[i + 1] / d[i];
            var sumSq = (alpha * alpha) + (beta * beta);
            if (sumSq > 9.0)
            {
                var scale = 3.0 / Math.Sqrt(sumSq);
                m[i] = scale * alpha * d[i];
                m[i + 1] = scale * beta * d[i];
            }
        }

        return m;
    }

    private static void TraceMonotoneCurve(
        StreamGeometryContext stream,
        List<Point> pts,
        double[] tangents,
        double minY,
        double maxY)
    {
        for (var i = 0; i < pts.Count - 1; i++)
        {
            var p0 = pts[i];
            var p1 = pts[i + 1];
            var dx = p1.X - p0.X;
            var cp1Y = Math.Clamp(p0.Y + (tangents[i] * dx / 3.0), minY, maxY);
            var cp2Y = Math.Clamp(p1.Y - (tangents[i + 1] * dx / 3.0), minY, maxY);
            stream.CubicBezierTo(
                new Point(p0.X + (dx / 3.0), cp1Y),
                new Point(p1.X - (dx / 3.0), cp2Y),
                p1);
        }
    }

    private static void DrawLiveEndpoint(
        DrawingContext context,
        IList<double>? values,
        int totalCount,
        IBrush brush,
        Color baseColor,
        double scaleMax,
        double left,
        double top,
        double width,
        double height,
        bool compact)
    {
        if (values is null || values.Count == 0)
        {
            return;
        }

        for (var i = values.Count - 1; i >= 0; i--)
        {
            var v = values[i];
            if (!double.IsFinite(v) || v < 0)
            {
                continue;
            }

            var x = left + (width * i / Math.Max(1, totalCount - 1));
            var y = MapY(v, scaleMax, top, height);
            var center = new Point(x, y);
            var haloRadius = compact ? 4.5 : 6.0;
            var coreRadius = compact ? 2.2 : 2.8;
            context.DrawEllipse(new SolidColorBrush(WithAlpha(baseColor, 62)), null, center, haloRadius, haloRadius);
            context.DrawEllipse(brush, null, center, coreRadius, coreRadius);
            return;
        }
    }

    private static void DrawHighlightDot(
        DrawingContext context,
        Point center,
        IBrush brush,
        Color baseColor,
        IBrush ringBrush)
    {
        context.DrawEllipse(new SolidColorBrush(WithAlpha(baseColor, 82)), null, center, 6.0, 6.0);
        context.DrawEllipse(brush, new Pen(ringBrush, 1.5), center, 3.2, 3.2);
    }

    private static void DrawHoverTooltip(
        DrawingContext context,
        double snapX,
        double plotLeft,
        double plotTop,
        double plotWidth,
        double? downVal,
        double? upVal,
        IBrush downloadBrush,
        IBrush uploadBrush,
        IBrush textBrush,
        IBrush bgBrush,
        IBrush borderBrush,
        bool compact)
    {
        var fontSize = compact ? 9.5 : 10.5;
        var downText = downVal.HasValue ? $"↓ {FormatRate(downVal.Value)}" : "↓ —";
        var upText = upVal.HasValue ? $"↑ {FormatRate(upVal.Value)}" : "↑ —";

        var ftDown = new FormattedText(downText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, TooltipTypeface, fontSize, downloadBrush);
        var ftUp = new FormattedText(upText, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, TooltipTypeface, fontSize, uploadBrush);
        var ftSep = new FormattedText(" · ", CultureInfo.InvariantCulture, FlowDirection.LeftToRight, LabelTypeface, fontSize, textBrush);

        var padX = 9.0;
        var padY = 4.5;
        var pillW = (padX * 2) + ftDown.Width + ftSep.Width + ftUp.Width;
        var pillH = (padY * 2) + Math.Max(ftDown.Height, ftUp.Height);

        var pillX = snapX + 10;
        if (pillX + pillW > plotLeft + plotWidth - 2)
        {
            pillX = Math.Max(plotLeft + 2, snapX - 10 - pillW);
        }

        var pillY = plotTop + 2;
        var rect = new RoundedRect(new Rect(pillX, pillY, pillW, pillH), 6);
        context.DrawRectangle(bgBrush, new Pen(borderBrush, 1), rect);

        var textX = pillX + padX;
        var textY = pillY + padY;
        context.DrawText(ftDown, new Point(textX, textY));
        context.DrawText(ftSep, new Point(textX + ftDown.Width, textY));
        context.DrawText(ftUp, new Point(textX + ftDown.Width + ftSep.Width, textY));
    }

    private static double MapY(double value, double scaleMax, double top, double height) =>
        top + height - (Math.Clamp(value / scaleMax, 0, 1) * height);

    private static double? GetFiniteAt(IList<double>? values, int index)
    {
        if (values is null || index < 0 || index >= values.Count)
        {
            return null;
        }

        var v = values[index];
        return double.IsFinite(v) && v >= 0 ? v : null;
    }

    private static bool HasAnyFinite(IList<double>? values)
    {
        if (values is null)
        {
            return false;
        }

        foreach (var value in values)
        {
            if (double.IsFinite(value) && value >= 0)
            {
                return true;
            }
        }

        return false;
    }

    private static double MaxFinite(IList<double>? values)
    {
        if (values is null)
        {
            return 0;
        }

        var max = 0d;
        foreach (var value in values)
        {
            if (double.IsFinite(value) && value > max)
            {
                max = value;
            }
        }

        return max;
    }

    private static double ComputeNiceCeiling(double value)
    {
        if (!double.IsFinite(value) || value <= 1024)
        {
            return 1024;
        }

        var exp = Math.Floor(Math.Log10(value));
        var mag = Math.Pow(10, exp);
        var norm = value / mag;
        var nice = norm switch
        {
            <= 1.2 => 1.2,
            <= 1.5 => 1.5,
            <= 2.0 => 2.0,
            <= 2.5 => 2.5,
            <= 3.0 => 3.0,
            <= 4.0 => 4.0,
            <= 5.0 => 5.0,
            <= 6.0 => 6.0,
            <= 8.0 => 8.0,
            _ => 10.0,
        };
        return nice * mag;
    }

    private static string FormatRate(double bytesPerSecond) =>
        bytesPerSecond >= 1024 * 1024 * 1024
            ? string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / (1024d * 1024d * 1024d):0.0} GB/s")
            : bytesPerSecond >= 1024 * 1024
                ? string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / (1024d * 1024d):0.0} MB/s")
                : bytesPerSecond >= 1024
                    ? string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond / 1024d:0.0} KB/s")
                    : string.Create(CultureInfo.InvariantCulture, $"{bytesPerSecond:0} B/s");

    private static void DrawLabel(
        DrawingContext context,
        string text,
        Point origin,
        IBrush brush,
        double fontSize,
        Typeface typeface)
    {
        var formatted = new FormattedText(
            text,
            CultureInfo.InvariantCulture,
            FlowDirection.LeftToRight,
            typeface,
            fontSize,
            brush);
        context.DrawText(formatted, origin);
    }

    private static Color ExtractColor(IBrush brush, Color fallback) => brush switch
    {
        ISolidColorBrush solid => solid.Color,
        IGradientBrush gradient when gradient.GradientStops.Count > 0 => gradient.GradientStops[0].Color,
        _ => fallback,
    };

    private static Color WithAlpha(Color c, byte alpha) => Color.FromArgb(alpha, c.R, c.G, c.B);

    private IBrush ResolveBrush(string key, string fallback) =>
        this.TryFindResource(key, out var value) && value is IBrush brush
            ? brush
            : new SolidColorBrush(Color.Parse(fallback));
}
