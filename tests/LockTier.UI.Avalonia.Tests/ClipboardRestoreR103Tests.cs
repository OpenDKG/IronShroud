// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Runtime.CompilerServices;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class ClipboardRestoreR103Tests
{
    [Fact]
    public void Restore_cleared_allow_once_is_consumed_on_first_observed_payload()
    {
        var vm = (ThreatShieldPageViewModel)RuntimeHelpers.GetUninitializedObject(typeof(ThreatShieldPageViewModel));
        var gate = typeof(ThreatShieldPageViewModel).GetField(
            "_clipboardRestoreGate", BindingFlags.Instance | BindingFlags.NonPublic)!;
        gate.SetValue(vm, new object());
        var remember = typeof(ThreatShieldPageViewModel).GetMethod(
            "RememberClearedClipboardPayload", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!;
        var consume = typeof(ThreatShieldPageViewModel).GetMethod(
            "ConsumeRestorableClipboardPayload", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!;
        var allowed = typeof(ThreatShieldPageViewModel).GetMethod(
            "IsTemporarilyAllowedClipboardPayload", BindingFlags.Instance | BindingFlags.NonPublic)!;

        const string payload = "=cmd|'/C calc'!A0";
        remember.Invoke(vm, new object[] { payload, "clipboard.clickfix.deobfuscated" });
        var restored = (string?)consume.Invoke(vm, new object?[] { null });
        Assert.Equal(payload, restored);

        // First observed restored payload is allowed once; later clipboard changes and a second
        // appearance of the same payload inside the 60s window must not bypass auto-clear again.
        Assert.True((bool)allowed.Invoke(vm, new object[] { restored! })!);
        Assert.False((bool)allowed.Invoke(vm, new object[] { "benign intermediate clipboard text" })!);
        Assert.False((bool)allowed.Invoke(vm, new object[] { restored! })!);
    }
}
