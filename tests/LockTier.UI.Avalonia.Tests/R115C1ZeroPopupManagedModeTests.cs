// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections;
using System.IO;
using System.Reflection;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Threading;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("AlertCenterSerial")]
public sealed class R115C1ZeroPopupManagedModeTests
{
    [Fact]
    public void Managed_zero_popup_suppresses_regular_critical_toast_but_records_alert()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var previous = NotificationSettingsStore.Enabled;
            ResetAlertState();
            var host = new Window { Width = 400, Height = 300 };
            try
            {
                host.Show();
                NotificationSettingsStore.SetEnabled(true);
                LockTierAlertService.Configure(() => host, () => { }, (_, _) => { });
                LockTierAlertService.FullscreenOverrideForTests = () => false;
                LockTierAlertService.SuppressUserPromptsOverrideForTests = () => true;

                LockTierAlertService.Show(
                    "Managed regular alert",
                    "Recorded silently without a desktop toast.",
                    onOpen: () => { },
                    critical: true);
                Dispatcher.UIThread.RunJobs();

                var item = Assert.Single(AlertCenter.Items);
                Assert.Equal("Managed regular alert", item.Title);
                Assert.Equal(0, GetPendingAlertCount());
                Assert.Null(GetCurrentAlertWindow());
            }
            finally
            {
                ResetAlertState();
                try { host.Close(); } catch { }
                NotificationSettingsStore.SetEnabled(previous);
                AlertCenter.Clear();
            }
        });
    }

    [Fact]
    public void Managed_zero_popup_suppresses_forced_critical_toast_but_records_alert()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var previous = NotificationSettingsStore.Enabled;
            ResetAlertState();
            var host = new Window { Width = 400, Height = 300 };
            try
            {
                host.Show();
                NotificationSettingsStore.SetEnabled(true);
                LockTierAlertService.Configure(() => host, () => { }, (_, _) => { });
                LockTierAlertService.FullscreenOverrideForTests = () => false;
                LockTierAlertService.SuppressUserPromptsOverrideForTests = () => true;

                LockTierAlertService.Show(
                    "Managed forced alert",
                    "Forced alerts must still be silent while Zero-Popup Managed Mode is active.",
                    onOpen: () => { },
                    force: true,
                    critical: true);
                Dispatcher.UIThread.RunJobs();

                var item = Assert.Single(AlertCenter.Items);
                Assert.Equal("Managed forced alert", item.Title);
                Assert.Equal(0, GetPendingAlertCount());
                Assert.Null(GetCurrentAlertWindow());
            }
            finally
            {
                ResetAlertState();
                try { host.Close(); } catch { }
                NotificationSettingsStore.SetEnabled(previous);
                AlertCenter.Clear();
            }
        });
    }

    [Fact]
    public void Managed_zero_popup_drains_already_queued_forced_alert_when_previous_toast_closes()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var previous = NotificationSettingsStore.Enabled;
            ResetAlertState();
            var host = new Window { Width = 400, Height = 300 };
            try
            {
                host.Show();
                NotificationSettingsStore.SetEnabled(true);
                LockTierAlertService.Configure(() => host, () => { }, (_, _) => { });
                LockTierAlertService.FullscreenOverrideForTests = () => false;
                LockTierAlertService.SuppressUserPromptsOverrideForTests = () => false;

                LockTierAlertService.Show("First visible alert", "Initial toast", onOpen: () => { }, critical: true);
                Dispatcher.UIThread.RunJobs();
                var first = GetCurrentAlertWindow();
                Assert.NotNull(first);

                LockTierAlertService.Show(
                    "Queued forced alert",
                    "Queued while another toast was on screen.",
                    onOpen: () => { },
                    force: true,
                    critical: true);
                Assert.Equal(1, GetPendingAlertCount());
                Assert.Same(first, GetCurrentAlertWindow());

                // Policy becomes active (or the next 15 s cache refresh picks it up) before the
                // queued forced toast gets its turn behind the visible toast.
                LockTierAlertService.SuppressUserPromptsOverrideForTests = () => true;
                first!.Close();
                Dispatcher.UIThread.RunJobs();

                Assert.Equal(2, AlertCenter.Items.Count);
                Assert.Equal(0, GetPendingAlertCount());
                Assert.Null(GetCurrentAlertWindow());
            }
            finally
            {
                ResetAlertState();
                try { host.Close(); } catch { }
                NotificationSettingsStore.SetEnabled(previous);
                AlertCenter.Clear();
            }
        });
    }

    [Fact]
    public void Deployment_kit_view_model_presets_emit_loader_accepted_policy_json_with_suppress_flag()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var tempDir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115c1-vm-{Guid.NewGuid():N}"));
            try
            {
                var license = new LockTierLicenseInfo(
                    IsValid: true,
                    Organization: "Acme Corp",
                    Tier: "enterprise",
                    Seats: 25,
                    ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
                    Features: ["managed-policy"],
                    StatusMessage: "Active",
                    LicenseId: "LIC-R115-C1",
                    Modules: ["managed-policy"]);
                var vm = new EnterpriseGuidePageViewModel();

                foreach (var (apply, expectedSuppress, expectedPack) in new (Action, bool, string)[]
                         {
                             (() => vm.ApplyStandardPresetCommand.Execute(null), false, "engineering"),
                             (() => vm.ApplyAirGappedPresetCommand.Execute(null), true, "finance-pci"),
                             (() => vm.ApplyWeb3TreasuryPresetCommand.Execute(null), true, "web3-treasury"),
                         })
                {
                    apply();
                    using var doc = JsonDocument.Parse(vm.ManagedPolicySampleJson);
                    var packs = doc.RootElement.GetProperty("activeDlpPacks").EnumerateArray().Select(e => e.GetString()).ToArray();
                    Assert.Contains(expectedPack, packs);
                    Assert.Equal(expectedSuppress, doc.RootElement.GetProperty("suppressUserPrompts").GetBoolean());

                    var path = Path.Combine(tempDir.FullName, $"{Guid.NewGuid():N}-managed-policy.json");
                    File.WriteAllText(path, vm.ManagedPolicySampleJson);
                    var policy = EnterpriseManagedPolicy.Load(license, path);
                    Assert.True(policy.IsEnforced, policy.StatusMessage);
                    Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
                    Assert.Equal(expectedSuppress, policy.SuppressUserPrompts);
                    Assert.Equal(vm.ForceStrictOffline, policy.ForceStrictOffline);
                }
            }
            finally
            {
                try { tempDir.Delete(recursive: true); } catch { }
            }
        });
    }

    private static int GetPendingAlertCount()
    {
        var field = typeof(LockTierAlertService).GetField("Pending", BindingFlags.Static | BindingFlags.NonPublic);
        Assert.NotNull(field);
        var pending = field!.GetValue(null);
        Assert.NotNull(pending);
        return ((ICollection)pending!).Count;
    }

    private static Window? GetCurrentAlertWindow()
    {
        var field = typeof(LockTierAlertService).GetField("_current", BindingFlags.Static | BindingFlags.NonPublic);
        return field?.GetValue(null) as Window;
    }

    private static void ResetAlertState()
    {
        try
        {
            LockTierAlertService.FullscreenOverrideForTests = null;
            LockTierAlertService.SuppressUserPromptsOverrideForTests = null;
        }
        catch
        {
        }

        try
        {
            var pendingField = typeof(LockTierAlertService).GetField("Pending", BindingFlags.Static | BindingFlags.NonPublic);
            if (pendingField?.GetValue(null) is { } pending)
            {
                pending.GetType().GetMethod("Clear")?.Invoke(pending, null);
            }

            var currentField = typeof(LockTierAlertService).GetField("_current", BindingFlags.Static | BindingFlags.NonPublic);
            if (currentField?.GetValue(null) is Window toast)
            {
                try { toast.Close(); } catch { }
            }

            currentField?.SetValue(null, null);
        }
        catch
        {
        }

        try
        {
            LockTierAlertService.Configure(() => null, () => { }, null);
        }
        catch
        {
        }

        Dispatcher.UIThread.RunJobs();
    }
}
