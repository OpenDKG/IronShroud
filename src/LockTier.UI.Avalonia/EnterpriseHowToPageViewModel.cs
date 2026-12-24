// SPDX-License-Identifier: GPL-3.0-or-later
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Dedicated 5-section visual walkthrough for corporate teams &amp; IT administrators inside the
/// ENTERPRISE sidebar group: License &amp; Activation, SIEM &amp; Fleet, 2-Way PII DLP &amp; Packs,
/// Shadow AI &amp; Compliance Bundles, and MDM Rollout &amp; CI/CD.
/// </summary>
public sealed partial class EnterpriseHowToPageViewModel : PageViewModel
{
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLicenseTab))]
    [NotifyPropertyChangedFor(nameof(IsSiemFleetTab))]
    [NotifyPropertyChangedFor(nameof(IsDlpPacksTab))]
    [NotifyPropertyChangedFor(nameof(IsShadowAiComplianceTab))]
    [NotifyPropertyChangedFor(nameof(IsMdmCiTab))]
    [NotifyPropertyChangedFor(nameof(IsNeuralEnterpriseTab))]
    private int _selectedTab;

    public EnterpriseHowToPageViewModel()
        : base("Enterprise Guide", "Visual team walkthrough: licensing, SIEM/Fleet, DLP, Neural AI, Shadow AI & MDM rollout", "E")
    {
    }

    public bool IsLicenseTab => SelectedTab == 0;
    public bool IsSiemFleetTab => SelectedTab == 1;
    public bool IsDlpPacksTab => SelectedTab == 2;
    public bool IsShadowAiComplianceTab => SelectedTab == 3;
    public bool IsMdmCiTab => SelectedTab == 4;
    public bool IsNeuralEnterpriseTab => SelectedTab == 5;

    [RelayCommand]
    private void SelectLicenseTab() => SelectedTab = 0;

    [RelayCommand]
    private void SelectSiemFleetTab() => SelectedTab = 1;

    [RelayCommand]
    private void SelectDlpPacksTab() => SelectedTab = 2;

    [RelayCommand]
    private void SelectShadowAiComplianceTab() => SelectedTab = 3;

    [RelayCommand]
    private void SelectMdmCiTab() => SelectedTab = 4;

    [RelayCommand]
    private void SelectNeuralEnterpriseTab() => SelectedTab = 5;
}
