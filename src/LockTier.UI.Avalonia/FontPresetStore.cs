// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Avalonia.Media;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Persists the user's chosen free OFL/system typography preset in
/// <c>%LocalAppData%\LockTier\font-preset.txt</c> so preferences survive restarts and updates.
/// </summary>
public static class FontPresetStore
{
    public const string Auto = "Auto (Theme Default)";
    public const string MilanoEditorial = "Milano Editorial";
    public const string Inter = "Inter";
    public const string PlayfairDisplay = "Playfair Display";
    public const string SpaceGrotesk = "Space Grotesk";
    public const string JetBrainsMono = "JetBrains Mono";
    public const string SystemClassic = "System Classic";

    public static IReadOnlyList<string> AllPresets { get; } =
    [
        Auto,
        MilanoEditorial,
        Inter,
        PlayfairDisplay,
        SpaceGrotesk,
        JetBrainsMono,
        SystemClassic,
    ];

    public static event Action? Changed;

    private static readonly FontFamily InterFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily CormorantFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#Cormorant Garamond");
    private static readonly FontFamily PlayfairFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#Playfair Display");
    private static readonly FontFamily SpaceGroteskFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#Space Grotesk");
    private static readonly FontFamily JetBrainsMonoFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#JetBrains Mono");
    private static readonly FontFamily SystemFont = new("Segoe UI Variable Text, Segoe UI, Inter, Noto Sans");

    private static volatile string? _cachedPreset;

    public static string Load()
    {
        var cached = _cachedPreset;
        if (cached is not null)
        {
            return cached;
        }

        var resolved = Auto;
        try
        {
            var path = GetPath();
            if (File.Exists(path))
            {
                var raw = File.ReadAllText(path).Trim();
                if (AllPresets.Contains(raw, StringComparer.Ordinal))
                {
                    resolved = raw;
                }
            }
        }
        catch
        {
            // Ignore unreadable preference file; fall back to Auto.
        }

        _cachedPreset = resolved;
        return resolved;
    }

    public static void Save(string preset)
    {
        var normalized = AllPresets.Contains(preset, StringComparer.Ordinal) ? preset : Auto;
        _cachedPreset = normalized;
        try
        {
            var path = GetPath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllText(path, normalized);
        }
        catch
        {
            // Best-effort persistence on read-only environments.
        }

        Changed?.Invoke();
    }

    public static FontFamily ResolveBodyFont(string preset, bool isSovereignTheme) => preset switch
    {
        MilanoEditorial => InterFont,
        Inter => InterFont,
        PlayfairDisplay => PlayfairFont,
        SpaceGrotesk => SpaceGroteskFont,
        JetBrainsMono => JetBrainsMonoFont,
        SystemClassic => SystemFont,
        _ => isSovereignTheme ? InterFont : SystemFont,
    };

    public static FontFamily ResolveHeadingFont(string preset, bool isSovereignTheme) => preset switch
    {
        MilanoEditorial => CormorantFont,
        Inter => InterFont,
        PlayfairDisplay => PlayfairFont,
        SpaceGrotesk => SpaceGroteskFont,
        JetBrainsMono => JetBrainsMonoFont,
        SystemClassic => SystemFont,
        _ => isSovereignTheme ? CormorantFont : SystemFont,
    };

    private static string GetPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "font-preset.txt");
}
