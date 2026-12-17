// SPDX-License-Identifier: GPL-3.0-or-later
namespace Ironshroud.Contracts.Modules;

/// <summary>Which optional module a loopback listener is expected to be.</summary>
public enum LoopbackModuleKind
{
    Dkg = 0,
    Blackbox = 1,
}

/// <summary>
/// Ties a loopback listener to the expected module runtime where the host can inspect it. Shared by
/// the read-only status probe and by every client that sends a token or a settings write to a
/// module, so both apply the same owner rule.
/// </summary>
public static class LoopbackListenerVerifier
{
    /// <summary>
    /// A mismatched owner is <see cref="ModuleEndpointIdentityLevel.ProcessMismatch"/>; an
    /// unreadable or unnamed owner is <see cref="ModuleEndpointIdentityLevel.Unverified"/>; only a
    /// module runtime whose path or command line names the module is
    /// <see cref="ModuleEndpointIdentityLevel.ProcessObserved"/>.
    /// </summary>
    public static ModuleEndpointIdentity Verify(
        ILoopbackListenerInspector? inspector,
        Uri endpoint,
        LoopbackModuleKind kind)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        if (inspector is null)
        {
            return new ModuleEndpointIdentity
            {
                Level = ModuleEndpointIdentityLevel.Unverified,
                Detail = "owning process not inspected on this host",
            };
        }

        ModuleListenerOwner? owner;
        try
        {
            owner = inspector.FindOwner(endpoint);
        }
        catch (Exception exception) when (exception is
                     InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return new ModuleEndpointIdentity
            {
                Level = ModuleEndpointIdentityLevel.Unverified,
                Detail = "owning process could not be read",
            };
        }

        if (owner is null || string.IsNullOrWhiteSpace(owner.ProcessName))
        {
            return new ModuleEndpointIdentity
            {
                Level = ModuleEndpointIdentityLevel.Unverified,
                Detail = "listening process not resolved",
            };
        }

        var dkg = kind == LoopbackModuleKind.Dkg;
        var runtime = dkg ? IsDkgRuntime(owner.ProcessName) : IsBlackboxRuntime(owner.ProcessName);
        if (!runtime)
        {
            return new ModuleEndpointIdentity
            {
                Level = ModuleEndpointIdentityLevel.ProcessMismatch,
                Detail = $"process {owner.ProcessName} (PID {owner.ProcessId})",
                ProcessId = owner.ProcessId,
                ProcessName = owner.ProcessName,
            };
        }

        var evidence = $"{owner.ExecutablePath} {owner.CommandLine}";
        var token = dkg ? "dkg" : "blackbox";
        var named = evidence.Contains(token, StringComparison.OrdinalIgnoreCase);

        return new ModuleEndpointIdentity
        {
            Level = named ? ModuleEndpointIdentityLevel.ProcessObserved : ModuleEndpointIdentityLevel.Unverified,
            Detail = named
                ? $"process {owner.ProcessName} (PID {owner.ProcessId}) names {token}"
                : $"process {owner.ProcessName} (PID {owner.ProcessId}) without {token} evidence",
            ProcessId = owner.ProcessId,
            ProcessName = owner.ProcessName,
        };
    }

    private static bool IsDkgRuntime(string processName) =>
        RuntimeName(processName).Equals("node", StringComparison.OrdinalIgnoreCase)
        || RuntimeName(processName).Equals("dkg", StringComparison.OrdinalIgnoreCase);

    private static bool IsBlackboxRuntime(string processName) =>
        RuntimeName(processName).Equals("node", StringComparison.OrdinalIgnoreCase)
        || RuntimeName(processName).Equals("blackbox", StringComparison.OrdinalIgnoreCase)
        || RuntimeName(processName).Equals("hermes", StringComparison.OrdinalIgnoreCase)
        || RuntimeName(processName).StartsWith("python", StringComparison.OrdinalIgnoreCase);

    /// <summary>Windows reports "node.exe"; the runtime match must not depend on the suffix.</summary>
    private static string RuntimeName(string processName) =>
        processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? processName[..^4]
            : processName;
}
