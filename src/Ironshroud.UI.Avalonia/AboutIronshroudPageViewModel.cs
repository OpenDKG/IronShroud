// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using Ironshroud.Contracts;
using Ironshroud.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// About Ironshroud page: explains what Ironshroud is, its 7 core protection layers,
/// and how it defends your PC across Windows, macOS, and Linux.
/// </summary>
public sealed partial class AboutIronshroudPageViewModel : PageViewModel
{
    public AboutIronshroudPageViewModel(string versionText)
        : base("About Ironshroud", "Core protection architecture & how Ironshroud defends your PC", "S")
    {
        VersionText = string.IsNullOrWhiteSpace(versionText) ? "v1.8.x" : versionText;
    }

    public string VersionText { get; }

    public string ObservatoryUrl => $"{ThreatBridgeModeStore.DefaultRelayBaseUrl}/graph";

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
