// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace Ironshroud.Presentation;

/// <summary>
/// Persists the user's interface scale choice (Compact / Comfortable / Large) in a tiny local file.
/// </summary>
public static class UiScaleSettingsStore
{
    private static string SettingsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Ironshroud",
        "ui-scale.txt");

    public static UiScale Load()
    {
        try
        {
            if (!File.Exists(SettingsPath))
            {
                return UiScale.Comfortable;
            }

            var value = File.ReadAllText(SettingsPath).Trim();
            return Enum.TryParse<UiScale>(value, ignoreCase: true, out var scale)
                ? scale
                : UiScale.Comfortable;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return UiScale.Comfortable;
        }
    }

    public static void Save(UiScale scale)
    {
        try
        {
            var directory = Path.GetDirectoryName(SettingsPath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            File.WriteAllText(SettingsPath, scale.ToString());
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Ignore read-only profile errors during runtime scaling changes.
        }
    }

    public static double ToFactor(UiScale scale) => scale switch
    {
        UiScale.Compact => 0.94,
        UiScale.Large => 1.10,
        _ => 1.0,
    };
}
