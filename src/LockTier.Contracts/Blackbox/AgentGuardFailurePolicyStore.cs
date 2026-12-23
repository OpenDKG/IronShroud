// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;

namespace LockTier.Contracts.Blackbox;

/// <summary>Determines how cooperative agent hooks behave when the Blackbox guard cannot answer.</summary>
public enum AgentGuardFailureMode
{
    FailOpen = 0,
    FailClosed = 1,
}

/// <summary>
/// Persists the operator's opt-in agent guard failure policy (`fail-open` default vs `fail-closed`
/// strict refusal) under `<c>LocalApplicationData\LockTier\guard-failure-policy.txt</c>` so Python
/// and JS/TS hook adapters can read it directly with zero service round-trips.
/// </summary>
public static class AgentGuardFailurePolicyStore
{
    public const string FileName = "guard-failure-policy.txt";
    public const string FailOpenToken = "fail-open";
    public const string FailClosedToken = "fail-closed";
    public const int MaxPolicyFileBytes = 128;

    public static string ResolvePath(string? localAppData = null)
    {
        var root = string.IsNullOrWhiteSpace(localAppData)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : localAppData;
        return Path.Combine(root, "LockTier", FileName);
    }

    public static AgentGuardFailureMode Read(string? localAppData = null)
    {
        try
        {
            var path = ResolvePath(localAppData);
            if (!File.Exists(path))
            {
                return AgentGuardFailureMode.FailOpen;
            }

            var info = new FileInfo(path);
            if (!info.Exists || info.Length is <= 0 or > MaxPolicyFileBytes)
            {
                return AgentGuardFailureMode.FailClosed;
            }

            var value = File.ReadAllText(path, Encoding.UTF8).Trim();
            if (value.Equals(FailClosedToken, StringComparison.OrdinalIgnoreCase) ||
                value.Equals("fail_closed", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("strict", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("1", StringComparison.OrdinalIgnoreCase))
            {
                return AgentGuardFailureMode.FailClosed;
            }

            if (value.Equals(FailOpenToken, StringComparison.OrdinalIgnoreCase) ||
                value.Equals("fail_open", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("false", StringComparison.OrdinalIgnoreCase) ||
                value.Equals("0", StringComparison.OrdinalIgnoreCase))
            {
                return AgentGuardFailureMode.FailOpen;
            }

            // Existing but truncated/corrupt/unrecognized policy files (e.g., interrupted write)
            // must never silently downgrade an operator's fail-closed guard back to fail-open.
            return AgentGuardFailureMode.FailClosed;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return AgentGuardFailureMode.FailClosed;
        }
    }

    public static bool IsFailClosed(string? localAppData = null) =>
        Read(localAppData) == AgentGuardFailureMode.FailClosed;

    public static bool Write(AgentGuardFailureMode mode, string? localAppData = null)
    {
        var temp = string.Empty;
        try
        {
            var path = ResolvePath(localAppData);
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var token = mode == AgentGuardFailureMode.FailClosed ? FailClosedToken : FailOpenToken;
            temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, token + Environment.NewLine, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(temp, path, overwrite: true);
            temp = string.Empty;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (!string.IsNullOrEmpty(temp))
            {
                try
                {
                    File.Delete(temp);
                }
                catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
                {
                }
            }

            return false;
        }
    }

    public static bool SetFailClosed(bool failClosed, string? localAppData = null) =>
        Write(failClosed ? AgentGuardFailureMode.FailClosed : AgentGuardFailureMode.FailOpen, localAppData);
}
