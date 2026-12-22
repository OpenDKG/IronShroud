// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using LockTier.Contracts;
using LockTier.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

/// <summary>
/// About LockTier page: explains what LockTier is, its 7 core protection layers,
/// and how it defends your PC across Windows, macOS, and Linux.
/// </summary>
public sealed partial class AboutLockTierPageViewModel : PageViewModel
{
    public AboutLockTierPageViewModel(string versionText)
        : base("About LockTier", "Core protection architecture & how LockTier defends your PC", "S")
    {
        VersionText = string.IsNullOrWhiteSpace(versionText) ? "v1.8.x" : versionText;
    }

    public string VersionText { get; }

    public string ObservatoryUrl => $"{LockTierGuardModeStore.DefaultRelayBaseUrl}/graph";

    [RelayCommand]
    private void OpenWebsite() => OpenUrl(ProjectLinks.Website);

    [RelayCommand]
    private void OpenRepository() => OpenUrl(ProjectLinks.Repository);

    [RelayCommand]
    private void OpenIssues() => OpenUrl(ProjectLinks.NewIssue);

    [RelayCommand]
    private void OpenObservatory() => OpenUrl(ObservatoryUrl);

    [RelayCommand]
    private void OpenSupport() => OpenUrl(ProjectLinks.Support);

    private static void OpenUrl(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                Process.Start("open", url);
            }
            else
            {
                Process.Start("xdg-open", url);
            }
        }
        catch
        {
            // Ignore browser launch failures on headless environments.
        }
    }
}
