// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Styling;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// Custom Avalonia theme variants. They inherit from a built-in variant so Fluent controls keep a
/// readable base while the Ironshroud resource dictionaries override the palette.
/// </summary>
public static class IronshroudThemeVariants
{
    public static ThemeVariant DarkMidnight { get; } =
        new("DarkMidnight", ThemeVariant.Dark);

    public static ThemeVariant LightWarm { get; } =
        new("LightWarm", ThemeVariant.Light);

    public static ThemeVariant GlassDark { get; } =
        new("GlassDark", ThemeVariant.Dark);

    public static ThemeVariant GlassLight { get; } =
        new("GlassLight", ThemeVariant.Light);

    public static ThemeVariant MatteCarbon { get; } =
        new("MatteCarbon", ThemeVariant.Dark);

    public static ThemeVariant BrushedPlatinum { get; } =
        new("BrushedPlatinum", ThemeVariant.Light);

    public static ThemeVariant SovereignPlatinum { get; } =
        new("SovereignPlatinum", ThemeVariant.Dark);

    public static ThemeVariant SovereignLight { get; } =
        new("SovereignLight", ThemeVariant.Light);
}
