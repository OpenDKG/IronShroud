// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;

namespace Ironshroud.UI.Avalonia.Controls;

/// <summary>
/// macOS-style scroll chaining for nested <see cref="ScrollViewer"/> containers.
/// When an inner list or scroll box cannot scroll further in the pointer-wheel direction
/// (no vertical overflow, or already at top/bottom boundary), the wheel delta is seamlessly
/// forwarded to the nearest scrollable ancestor instead of trapping the page scroll.
/// </summary>
internal static class ScrollWheelChaining
{
    private const double VerticalStepPixels = 52.0;

    public static void Attach(Window window)
    {
        window.AddHandler(
            InputElement.PointerWheelChangedEvent,
            OnPointerWheelChanged,
            RoutingStrategies.Tunnel,
            handledEventsToo: false);
    }

    private static void OnPointerWheelChanged(object? sender, PointerWheelEventArgs e)
    {
        if (Math.Abs(e.Delta.Y) < 0.001 || e.Source is not Visual source)
        {
            return;
        }

        // Skip if the wheel is over a ComboBox popup or open dropdown.
        var inner = FindNearestScrollViewer(source);
        if (inner is null)
        {
            return;
        }

        var parent = FindScrollableAncestor(inner, e.Delta.Y);
        if (parent is null)
        {
            return;
        }

        if (CanScrollVertically(inner, e.Delta.Y))
        {
            return;
        }

        var maxY = Math.Max(0, parent.Extent.Height - parent.Viewport.Height);
        var nextY = Math.Clamp(parent.Offset.Y - (e.Delta.Y * VerticalStepPixels), 0, maxY);
        parent.Offset = new Vector(parent.Offset.X, nextY);
        e.Handled = true;
    }

    private static ScrollViewer? FindNearestScrollViewer(Visual start)
    {
        for (Visual? current = start; current is not null; current = current.GetVisualParent())
        {
            if (current is ScrollViewer viewer)
            {
                return viewer;
            }
        }

        return null;
    }

    private static ScrollViewer? FindScrollableAncestor(ScrollViewer inner, double deltaY)
    {
        for (Visual? current = inner.GetVisualParent(); current is not null; current = current.GetVisualParent())
        {
            if (current is ScrollViewer viewer && CanScrollVertically(viewer, deltaY))
            {
                return viewer;
            }
        }

        return null;
    }

    private static bool CanScrollVertically(ScrollViewer viewer, double deltaY)
    {
        var maxY = viewer.Extent.Height - viewer.Viewport.Height;
        if (maxY <= 1.0)
        {
            return false;
        }

        // Positive deltaY scrolls UP (decreasing Offset.Y); negative deltaY scrolls DOWN (increasing Offset.Y).
        return deltaY > 0
            ? viewer.Offset.Y > 0.5
            : viewer.Offset.Y < maxY - 0.5;
    }
}
