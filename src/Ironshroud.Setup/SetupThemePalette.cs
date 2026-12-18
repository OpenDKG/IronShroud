// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Presentation;

namespace Ironshroud.Setup;

/// <summary>
/// Maps Ironshroud's active UiTheme (from ThemeSettingsStore) onto matching GDI+ and Win32 colors
/// so Ironshroud Setup shares the exact palette, contrast, and 6 px geometry of the desktop app.
/// </summary>
internal sealed record SetupThemePalette(
    bool IsDark,
    uint BgTop,
    uint BgBottom,
    uint HeaderTop,
    uint HeaderBottom,
    uint FooterBg,
    uint Surface,
    uint SurfaceHover,
    uint CardActiveTop,
    uint CardActiveBottom,
    uint CardActiveHighlight,
    uint Border,
    uint BorderStrong,
    uint Accent,
    uint AccentHover,
    uint AccentPressed,
    uint AccentContrast,
    uint PillFill,
    uint PillBorder,
    uint PillText,
    uint BtnBg,
    uint BtnHover,
    uint BtnPressed,
    uint BtnDisabledBg,
    uint DangerBg,
    uint DangerHover,
    uint DangerBorder,
    uint DangerText,
    uint TextPrimary,
    uint TextSecondary,
    uint TextMuted,
    uint WarnBg,
    uint WarnBorder,
    uint WarnAccent,
    uint WarnText,
    uint SuccessBg,
    uint SuccessBorder,
    uint SuccessAccent,
    uint SuccessText,
    uint ErrorBg,
    uint ErrorBorder,
    uint ErrorAccent,
    uint ErrorText,
    int EditBgGdi,
    int EditTextGdi,
    int DwmCaptionGdi,
    int DwmBorderGdi)
{
    public static SetupThemePalette LoadCurrent() => ForTheme(ThemeSettingsStore.Load());

    public static SetupThemePalette ForTheme(UiTheme theme) => theme switch
    {
        UiTheme.SovereignPlatinum => CreateSovereignPlatinum(),
        UiTheme.Dark or UiTheme.MatteCarbon => CreateDark(),
        UiTheme.DarkMidnight => CreateDarkMidnight(),
        UiTheme.Light or UiTheme.BrushedPlatinum => CreateLight(),
        UiTheme.GlassLight => CreateGlassLight(),
        UiTheme.LightWarm or UiTheme.SovereignLight => CreateLightWarm(),
        _ => CreateGlassDark(),
    };

    /// <summary>
    /// Italian Quiet Luxury (Milanese Architectural Obsidian, Warm Alabaster-Platinum &amp; Mineral Emerald).
    /// </summary>
    private static SetupThemePalette CreateSovereignPlatinum() => new(
        IsDark: true,
        BgTop: SetupGdiPlus.Rgb(9, 9, 11),              // #09090B matte basalt obsidian
        BgBottom: SetupGdiPlus.Rgb(8, 8, 10),           // #08080A
        HeaderTop: SetupGdiPlus.Rgb(11, 11, 14),        // #0B0B0E
        HeaderBottom: SetupGdiPlus.Rgb(9, 9, 11),       // #09090B
        FooterBg: SetupGdiPlus.Rgb(8, 8, 10),           // #08080A
        Surface: SetupGdiPlus.Rgb(17, 17, 21),          // #111115 architectural card
        SurfaceHover: SetupGdiPlus.Rgb(23, 23, 28),     // #17171C
        CardActiveTop: SetupGdiPlus.Rgb(24, 24, 30),    // #18181E
        CardActiveBottom: SetupGdiPlus.Rgb(17, 17, 21), // #111115
        CardActiveHighlight: SetupGdiPlus.Argb(110, 236, 234, 228),
        Border: SetupGdiPlus.Rgb(34, 34, 40),           // subtle hairline platinum
        BorderStrong: SetupGdiPlus.Rgb(72, 71, 70),     // warm platinum seam
        Accent: SetupGdiPlus.Rgb(236, 234, 228),        // #ECEAE4 warm alabaster-platinum CTA
        AccentHover: SetupGdiPlus.Rgb(247, 245, 240),   // #F7F5F0
        AccentPressed: SetupGdiPlus.Rgb(214, 210, 202),
        AccentContrast: SetupGdiPlus.Rgb(10, 10, 13),   // #0A0A0D deep obsidian ink
        PillFill: SetupGdiPlus.Rgb(22, 22, 27),
        PillBorder: SetupGdiPlus.Rgb(64, 63, 62),
        PillText: SetupGdiPlus.Rgb(236, 234, 228),
        BtnBg: SetupGdiPlus.Rgb(19, 19, 23),
        BtnHover: SetupGdiPlus.Rgb(29, 29, 36),
        BtnPressed: SetupGdiPlus.Rgb(14, 14, 18),
        BtnDisabledBg: SetupGdiPlus.Rgb(14, 14, 17),
        DangerBg: SetupGdiPlus.Rgb(120, 32, 39),
        DangerHover: SetupGdiPlus.Rgb(148, 39, 47),
        DangerBorder: SetupGdiPlus.Rgb(200, 65, 75),    // #C8414B Venetian ruby
        DangerText: SetupGdiPlus.Rgb(246, 243, 236),
        TextPrimary: SetupGdiPlus.Rgb(236, 234, 228),   // #ECEAE4 warm alabaster
        TextSecondary: SetupGdiPlus.Rgb(166, 163, 155), // #A6A39B stone silver
        TextMuted: SetupGdiPlus.Rgb(111, 108, 102),     // #6F6C66 muted slate
        WarnBg: SetupGdiPlus.Rgb(24, 21, 16),
        WarnBorder: SetupGdiPlus.Rgb(125, 98, 52),
        WarnAccent: SetupGdiPlus.Rgb(201, 162, 91),     // #C9A25B warm bronze-amber
        WarnText: SetupGdiPlus.Rgb(224, 193, 132),
        SuccessBg: SetupGdiPlus.Rgb(14, 25, 21),
        SuccessBorder: SetupGdiPlus.Rgb(38, 110, 82),
        SuccessAccent: SetupGdiPlus.Rgb(45, 155, 112),  // #2D9B70 mineral emerald
        SuccessText: SetupGdiPlus.Rgb(106, 210, 166),
        ErrorBg: SetupGdiPlus.Rgb(28, 15, 17),
        ErrorBorder: SetupGdiPlus.Rgb(148, 46, 54),
        ErrorAccent: SetupGdiPlus.Rgb(200, 65, 75),     // #C8414B Venetian ruby
        ErrorText: SetupGdiPlus.Rgb(232, 162, 168),
        EditBgGdi: GdiRgb(11, 11, 14),
        EditTextGdi: GdiRgb(236, 234, 228),
        DwmCaptionGdi: GdiRgb(11, 11, 14),
        DwmBorderGdi: GdiRgb(38, 38, 44));

    private static SetupThemePalette CreateGlassDark() => new(
        IsDark: true,
        BgTop: SetupGdiPlus.Rgb(9, 13, 20),             // #090D14 stealth obsidian glass
        BgBottom: SetupGdiPlus.Rgb(5, 8, 13),           // #05080D deep glass base
        HeaderTop: SetupGdiPlus.Rgb(15, 21, 33),        // #0F1521 frosted obsidian header
        HeaderBottom: SetupGdiPlus.Rgb(9, 13, 21),      // #090D15
        FooterBg: SetupGdiPlus.Rgb(7, 11, 18),          // #070B12
        Surface: SetupGdiPlus.Rgb(19, 25, 37),          // #131925 glass card surface
        SurfaceHover: SetupGdiPlus.Rgb(27, 35, 50),     // #1B2332
        CardActiveTop: SetupGdiPlus.Rgb(31, 41, 59),    // #1F293B illuminated glass blade
        CardActiveBottom: SetupGdiPlus.Rgb(19, 26, 39), // #131A27
        CardActiveHighlight: SetupGdiPlus.Argb(145, 226, 232, 240),
        Border: SetupGdiPlus.Rgb(35, 45, 63),           // #232D3F subtle glass edge
        BorderStrong: SetupGdiPlus.Rgb(79, 95, 122),    // #4F5F7A specular edge
        Accent: SetupGdiPlus.Rgb(226, 232, 240),        // #E2E8F0 brushed silver chrome
        AccentHover: SetupGdiPlus.Rgb(255, 255, 255),
        AccentPressed: SetupGdiPlus.Rgb(203, 213, 225),
        AccentContrast: SetupGdiPlus.Rgb(9, 13, 20),    // #090D14
        PillFill: SetupGdiPlus.Rgb(24, 32, 46),
        PillBorder: SetupGdiPlus.Rgb(74, 90, 116),
        PillText: SetupGdiPlus.Rgb(226, 232, 240),
        BtnBg: SetupGdiPlus.Rgb(26, 34, 48),
        BtnHover: SetupGdiPlus.Rgb(39, 50, 70),
        BtnPressed: SetupGdiPlus.Rgb(18, 24, 35),
        BtnDisabledBg: SetupGdiPlus.Rgb(17, 22, 32),
        DangerBg: SetupGdiPlus.Rgb(127, 29, 29),
        DangerHover: SetupGdiPlus.Rgb(153, 27, 27),
        DangerBorder: SetupGdiPlus.Rgb(248, 113, 113),
        DangerText: SetupGdiPlus.Rgb(255, 255, 255),
        TextPrimary: SetupGdiPlus.Rgb(255, 255, 255),
        TextSecondary: SetupGdiPlus.Rgb(226, 232, 240),
        TextMuted: SetupGdiPlus.Rgb(160, 174, 192),
        WarnBg: SetupGdiPlus.Rgb(26, 21, 15),
        WarnBorder: SetupGdiPlus.Rgb(146, 64, 14),
        WarnAccent: SetupGdiPlus.Rgb(251, 191, 36),
        WarnText: SetupGdiPlus.Rgb(251, 191, 36),
        SuccessBg: SetupGdiPlus.Rgb(16, 28, 25),
        SuccessBorder: SetupGdiPlus.Rgb(22, 101, 52),
        SuccessAccent: SetupGdiPlus.Rgb(74, 222, 128),
        SuccessText: SetupGdiPlus.Rgb(134, 239, 172),
        ErrorBg: SetupGdiPlus.Rgb(34, 16, 20),
        ErrorBorder: SetupGdiPlus.Rgb(153, 27, 27),
        ErrorAccent: SetupGdiPlus.Rgb(251, 113, 133),
        ErrorText: SetupGdiPlus.Rgb(254, 205, 211),
        EditBgGdi: GdiRgb(11, 15, 23),
        EditTextGdi: GdiRgb(226, 232, 240),
        DwmCaptionGdi: GdiRgb(15, 20, 30),
        DwmBorderGdi: GdiRgb(39, 49, 65));

    private static SetupThemePalette CreateDark() => CreateGlassDark() with
    {
        BgTop = SetupGdiPlus.Rgb(20, 27, 38),           // #141B26
        BgBottom = SetupGdiPlus.Rgb(17, 23, 33),        // #111721
        HeaderTop = SetupGdiPlus.Rgb(24, 32, 45),       // #18202D
        HeaderBottom = SetupGdiPlus.Rgb(21, 28, 39),    // #151C27
        FooterBg = SetupGdiPlus.Rgb(18, 24, 34),        // #121822
        Surface = SetupGdiPlus.Rgb(37, 47, 62),
        SurfaceHover = SetupGdiPlus.Rgb(49, 61, 80),
        CardActiveTop = SetupGdiPlus.Rgb(53, 66, 85),    // #354255
        CardActiveBottom = SetupGdiPlus.Rgb(40, 50, 66), // #283242
        Border = SetupGdiPlus.Rgb(43, 53, 69),          // #2B3545
        BorderStrong = SetupGdiPlus.Rgb(77, 91, 114),   // #4D5B72
        EditBgGdi = GdiRgb(24, 32, 44),                 // #18202C
        DwmCaptionGdi = GdiRgb(24, 32, 45),
        DwmBorderGdi = GdiRgb(43, 53, 69),
    };

    private static SetupThemePalette CreateDarkMidnight() => new(
        IsDark: true,
        BgTop: SetupGdiPlus.Rgb(14, 20, 36),            // #0E1424
        BgBottom: SetupGdiPlus.Rgb(12, 17, 31),         // #0C111F
        HeaderTop: SetupGdiPlus.Rgb(18, 25, 45),        // #12192D
        HeaderBottom: SetupGdiPlus.Rgb(14, 20, 36),     // #0E1424
        FooterBg: SetupGdiPlus.Rgb(12, 17, 31),
        Surface: SetupGdiPlus.Rgb(26, 36, 61),
        SurfaceHover: SetupGdiPlus.Rgb(36, 49, 82),
        CardActiveTop: SetupGdiPlus.Rgb(38, 51, 87),    // #263357
        CardActiveBottom: SetupGdiPlus.Rgb(26, 36, 61),
        CardActiveHighlight: SetupGdiPlus.Argb(120, 199, 210, 254),
        Border: SetupGdiPlus.Rgb(38, 51, 82),           // #263352
        BorderStrong: SetupGdiPlus.Rgb(71, 91, 140),    // #475B8C
        Accent: SetupGdiPlus.Rgb(165, 180, 252),        // #A5B4FC periwinkle-platinum
        AccentHover: SetupGdiPlus.Rgb(199, 210, 254),   // #C7D2FE
        AccentPressed: SetupGdiPlus.Rgb(129, 140, 248),
        AccentContrast: SetupGdiPlus.Rgb(11, 15, 36),   // #0B0F24
        PillFill: SetupGdiPlus.Rgb(37, 49, 86),         // #253156
        PillBorder: SetupGdiPlus.Rgb(71, 91, 140),
        PillText: SetupGdiPlus.Rgb(199, 210, 254),
        BtnBg: SetupGdiPlus.Rgb(33, 44, 74),            // #212C4A
        BtnHover: SetupGdiPlus.Rgb(44, 58, 97),         // #2C3A61
        BtnPressed: SetupGdiPlus.Rgb(23, 32, 56),
        BtnDisabledBg: SetupGdiPlus.Rgb(22, 30, 52),
        DangerBg: SetupGdiPlus.Rgb(127, 29, 29),
        DangerHover: SetupGdiPlus.Rgb(153, 27, 27),
        DangerBorder: SetupGdiPlus.Rgb(251, 113, 133),
        DangerText: SetupGdiPlus.Rgb(255, 255, 255),
        TextPrimary: SetupGdiPlus.Rgb(248, 250, 252),   // #F8FAFC
        TextSecondary: SetupGdiPlus.Rgb(203, 213, 225), // #CBD5E1
        TextMuted: SetupGdiPlus.Rgb(138, 154, 192),     // #8A9AC0
        WarnBg: SetupGdiPlus.Rgb(28, 22, 18),
        WarnBorder: SetupGdiPlus.Rgb(146, 64, 14),
        WarnAccent: SetupGdiPlus.Rgb(251, 191, 36),
        WarnText: SetupGdiPlus.Rgb(251, 191, 36),
        SuccessBg: SetupGdiPlus.Rgb(14, 30, 30),
        SuccessBorder: SetupGdiPlus.Rgb(17, 94, 89),
        SuccessAccent: SetupGdiPlus.Rgb(52, 211, 153),
        SuccessText: SetupGdiPlus.Rgb(110, 231, 183),
        ErrorBg: SetupGdiPlus.Rgb(36, 15, 24),
        ErrorBorder: SetupGdiPlus.Rgb(153, 27, 27),
        ErrorAccent: SetupGdiPlus.Rgb(251, 113, 133),
        ErrorText: SetupGdiPlus.Rgb(254, 205, 211),
        EditBgGdi: GdiRgb(17, 24, 43),                  // #11182B
        EditTextGdi: GdiRgb(248, 250, 252),
        DwmCaptionGdi: GdiRgb(18, 25, 45),
        DwmBorderGdi: GdiRgb(38, 51, 82));

    private static SetupThemePalette CreateLight() => new(
        IsDark: false,
        BgTop: SetupGdiPlus.Rgb(230, 236, 244),         // #E6ECF4
        BgBottom: SetupGdiPlus.Rgb(215, 224, 236),      // #D7E0EC
        HeaderTop: SetupGdiPlus.Rgb(233, 239, 246),     // #E9EFF6
        HeaderBottom: SetupGdiPlus.Rgb(227, 234, 242),  // #E3EAF2
        FooterBg: SetupGdiPlus.Rgb(222, 229, 239),      // #DEE5EF
        Surface: SetupGdiPlus.Rgb(244, 247, 252),
        SurfaceHover: SetupGdiPlus.Rgb(252, 253, 255),
        CardActiveTop: SetupGdiPlus.Rgb(255, 255, 255),
        CardActiveBottom: SetupGdiPlus.Rgb(240, 244, 250),
        CardActiveHighlight: SetupGdiPlus.Rgb(255, 255, 255),
        Border: SetupGdiPlus.Rgb(207, 216, 229),        // #CFD8E5
        BorderStrong: SetupGdiPlus.Rgb(140, 155, 176),  // #8C9BB0
        Accent: SetupGdiPlus.Rgb(43, 49, 58),           // #2B313A graphite accent
        AccentHover: SetupGdiPlus.Rgb(21, 25, 32),      // #151920
        AccentPressed: SetupGdiPlus.Rgb(68, 76, 89),
        AccentContrast: SetupGdiPlus.Rgb(255, 255, 255),
        PillFill: SetupGdiPlus.Rgb(215, 224, 236),      // #D7E0EC
        PillBorder: SetupGdiPlus.Rgb(140, 155, 176),
        PillText: SetupGdiPlus.Rgb(30, 41, 59),
        BtnBg: SetupGdiPlus.Rgb(238, 242, 248),         // #EEF2F8
        BtnHover: SetupGdiPlus.Rgb(255, 255, 255),
        BtnPressed: SetupGdiPlus.Rgb(215, 224, 236),
        BtnDisabledBg: SetupGdiPlus.Rgb(226, 232, 240),
        DangerBg: SetupGdiPlus.Rgb(220, 38, 38),
        DangerHover: SetupGdiPlus.Rgb(185, 28, 28),
        DangerBorder: SetupGdiPlus.Rgb(185, 28, 28),
        DangerText: SetupGdiPlus.Rgb(255, 255, 255),
        TextPrimary: SetupGdiPlus.Rgb(15, 23, 42),      // #0F172A
        TextSecondary: SetupGdiPlus.Rgb(30, 41, 59),    // #1E293B
        TextMuted: SetupGdiPlus.Rgb(71, 85, 105),       // #475569
        WarnBg: SetupGdiPlus.Rgb(254, 243, 199),
        WarnBorder: SetupGdiPlus.Rgb(217, 119, 6),
        WarnAccent: SetupGdiPlus.Rgb(180, 83, 9),       // #B45309
        WarnText: SetupGdiPlus.Rgb(146, 64, 14),
        SuccessBg: SetupGdiPlus.Rgb(220, 252, 231),
        SuccessBorder: SetupGdiPlus.Rgb(22, 163, 74),
        SuccessAccent: SetupGdiPlus.Rgb(21, 128, 61),
        SuccessText: SetupGdiPlus.Rgb(20, 83, 45),
        ErrorBg: SetupGdiPlus.Rgb(254, 226, 226),
        ErrorBorder: SetupGdiPlus.Rgb(220, 38, 38),
        ErrorAccent: SetupGdiPlus.Rgb(220, 38, 38),
        ErrorText: SetupGdiPlus.Rgb(153, 27, 27),
        EditBgGdi: GdiRgb(248, 250, 253),
        EditTextGdi: GdiRgb(15, 23, 42),
        DwmCaptionGdi: GdiRgb(233, 239, 246),
        DwmBorderGdi: GdiRgb(207, 216, 229));

    private static SetupThemePalette CreateGlassLight() => CreateLight() with
    {
        BgTop = SetupGdiPlus.Rgb(236, 241, 247),
        BgBottom = SetupGdiPlus.Rgb(223, 231, 241),
        HeaderTop = SetupGdiPlus.Rgb(241, 245, 250),
        HeaderBottom = SetupGdiPlus.Rgb(234, 239, 246),
        FooterBg = SetupGdiPlus.Rgb(232, 238, 245),
        Surface = SetupGdiPlus.Rgb(248, 250, 253),
        Border = SetupGdiPlus.Rgb(198, 209, 223),
        DwmCaptionGdi = GdiRgb(241, 245, 250),
        DwmBorderGdi = GdiRgb(198, 209, 223),
    };

    private static SetupThemePalette CreateLightWarm() => CreateLight() with
    {
        BgTop = SetupGdiPlus.Rgb(241, 237, 231),        // #F1EDE7
        BgBottom = SetupGdiPlus.Rgb(227, 220, 211),     // #E3DCD3
        HeaderTop = SetupGdiPlus.Rgb(243, 239, 233),    // #F3EFE9
        HeaderBottom = SetupGdiPlus.Rgb(237, 232, 225), // #EDE8E1
        FooterBg = SetupGdiPlus.Rgb(230, 224, 215),      // #E6E0D7
        Surface = SetupGdiPlus.Rgb(250, 248, 245),      // #FAF8F5
        SurfaceHover = SetupGdiPlus.Rgb(255, 255, 255),
        CardActiveTop = SetupGdiPlus.Rgb(255, 255, 255),
        CardActiveBottom = SetupGdiPlus.Rgb(244, 240, 234),
        Border = SetupGdiPlus.Rgb(221, 213, 202),       // #DDD5CA
        BorderStrong = SetupGdiPlus.Rgb(163, 150, 134), // #A39686
        Accent = SetupGdiPlus.Rgb(68, 60, 53),          // #443C35 obsidian-bronze
        AccentHover = SetupGdiPlus.Rgb(41, 35, 30),      // #29231E
        AccentPressed = SetupGdiPlus.Rgb(88, 78, 69),
        AccentContrast = SetupGdiPlus.Rgb(250, 248, 245),
        PillFill = SetupGdiPlus.Rgb(227, 221, 212),      // #E3DDD4
        PillBorder = SetupGdiPlus.Rgb(163, 150, 134),
        PillText = SetupGdiPlus.Rgb(41, 35, 30),
        BtnBg = SetupGdiPlus.Rgb(244, 240, 234),         // #F4F0EA
        BtnPressed = SetupGdiPlus.Rgb(227, 221, 212),
        BtnDisabledBg = SetupGdiPlus.Rgb(232, 225, 216),
        TextPrimary = SetupGdiPlus.Rgb(30, 27, 24),      // #1E1B18
        TextSecondary = SetupGdiPlus.Rgb(71, 64, 57),    // #474039
        TextMuted = SetupGdiPlus.Rgb(107, 98, 88),       // #6B6258
        EditBgGdi = GdiRgb(250, 248, 245),
        EditTextGdi = GdiRgb(30, 27, 24),
        DwmCaptionGdi = GdiRgb(243, 239, 233),
        DwmBorderGdi = GdiRgb(221, 213, 202),
    };

    private static int GdiRgb(int r, int g, int b) => r | (g << 8) | (b << 16);
}
