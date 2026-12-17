// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ironshroud.Presentation;

public sealed record PersistenceOrHostsFinding(
    string Indicator,
    string Category,
    string SourceLabel,
    string Summary,
    string? FilePath = null);

/// <summary>
/// Ultra-lightweight cross-platform Persistence / Startup Watcher &amp; Hosts-File Tamper Guard.
/// Runs periodically (~every 60s, ~0% CPU):
/// 1. Tracks SHA-256 baseline of the OS hosts file (Windows System32\drivers\etc\hosts or /etc/hosts)
///    and flags silent hijacks/redirects added by malware.
/// 2. Tracks baseline snapshot of user startup persistence entries (Windows Startup folder,
///    macOS ~/Library/LaunchAgents, Linux ~/.config/autostart) and flags newly dropped entries,
///    computing SHA-256 hashes of suspicious executables for ThreatBridge verification &amp; sharing.
/// </summary>
public sealed class PersistenceAndHostsGuard
{
    private static readonly HashSet<string> BenignHostsEntries = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "localhost.localdomain",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "host.docker.internal",
        "gateway.docker.internal",
        "kubernetes.docker.internal",
    };

    private static readonly string[] BenignStartupPrefixes =
    [
        "ironshroud", "onedrive", "microsoft", "securityhealth", "steam", "discord",
        "spotify", "protonvpn", "docker", "tailscale", "1password", "bitwarden",
        "com.apple.", "com.docker.", "com.microsoft.", "com.google.",
        "org.mozilla.", "com.brave.", "com.vivaldi.", "com.jetbrains.",
    ];

    private static bool IsBenignHostsDomain(string domain) =>
        BenignHostsEntries.Contains(domain) ||
        domain.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsBenignStartupName(string fileName) =>
        BenignStartupPrefixes.Any(prefix => fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

    private static readonly string[] HighRiskPathMarkers =
    [
        @"\temp\", "/tmp/", @"\downloads\", "/downloads/", @"\appdata\local\temp\",
    ];

    private readonly string _statePath;
    private readonly string _hostsPath;
    private readonly IReadOnlyList<string> _startupDirs;

    public PersistenceAndHostsGuard(
        string? statePath = null,
        string? hostsPath = null,
        IEnumerable<string>? startupDirs = null)
    {
        if (!string.IsNullOrWhiteSpace(statePath))
        {
            _statePath = statePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData))
            {
                appData = Path.GetTempPath();
            }

            _statePath = Path.Combine(appData, "Ironshroud", "persistence_hosts_baseline.json");
        }

        _hostsPath = !string.IsNullOrWhiteSpace(hostsPath)
            ? hostsPath
            : ResolveDefaultHostsPath();

        _startupDirs = startupDirs is not null
            ? startupDirs.Where(p => !string.IsNullOrWhiteSpace(p)).ToArray()
            : ResolveDefaultStartupDirs();
    }

    public IReadOnlyList<PersistenceOrHostsFinding> CheckForChanges()
    {
        var findings = new List<PersistenceOrHostsFinding>();
        var state = LoadState();
        var changed = false;

        // 1. Hosts file tamper check
        if (!string.IsNullOrWhiteSpace(_hostsPath) && File.Exists(_hostsPath))
        {
            try
            {
                var content = File.ReadAllText(_hostsPath, Encoding.UTF8);
                var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));
                var currentEntries = ExtractHostsDomains(content);

                if (string.IsNullOrWhiteSpace(state.HostsSha256))
                {
                    state.HostsSha256 = hash;
                    state.KnownHostsDomains = currentEntries;
                    changed = true;
                }
                else if (!string.Equals(state.HostsSha256, hash, StringComparison.OrdinalIgnoreCase))
                {
                    var knownSet = new HashSet<string>(state.KnownHostsDomains, StringComparer.OrdinalIgnoreCase);
                    var addedDomains = currentEntries
                        .Where(d => !knownSet.Contains(d) && !IsBenignHostsDomain(d))
                        .Take(5)
                        .ToArray();
                    if (addedDomains.Length > 0)
                    {
                        foreach (var dom in addedDomains)
                        {
                            findings.Add(new PersistenceOrHostsFinding(
                                $"ioc:domain:{dom}",
                                "security:phishing",
                                "Hosts Tamper Guard",
                                $"System hosts file modified — unexpected redirect added for '{dom}'",
                                _hostsPath));
                        }
                    }
                    else if (!currentEntries.All(d => knownSet.Contains(d) || IsBenignHostsDomain(d)))
                    {
                        findings.Add(new PersistenceOrHostsFinding(
                            "ioc:behavior:hosts-file-tampered",
                            "security:spyware",
                            "Hosts Tamper Guard",
                            $"System hosts file was modified unexpectedly (SHA-256 {hash[..12]}…)",
                            _hostsPath));
                    }

                    state.HostsSha256 = hash;
                    state.KnownHostsDomains = currentEntries;
                    changed = true;
                }
            }
            catch
            {
                // Non-fatal on restricted environments
            }
        }

        // 2. Startup / persistence directory check
        var currentStartup = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in _startupDirs)
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    var name = Path.GetFileName(file);
                    if (string.IsNullOrWhiteSpace(name) ||
                        name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
                        IsBenignStartupName(name))
                    {
                        continue;
                    }

                    currentStartup[file] = ComputeQuickHash(file) ?? "present";
                }
            }
            catch
            {
                // Ignore permission errors
            }
        }

        if (!state.StartupInitialized)
        {
            state.StartupEntries = currentStartup;
            state.StartupInitialized = true;
            changed = true;
        }
        else
        {
            foreach (var (filePath, fileHash) in currentStartup)
            {
                if (state.StartupEntries.TryGetValue(filePath, out var prevHash) &&
                    string.Equals(prevHash, fileHash, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var indicator = fileHash.Length == 64
                    ? $"ioc:hash:{fileHash}"
                    : $"ioc:behavior:startup-persistence:{Path.GetFileName(filePath).ToLowerInvariant()}";
                var isHighRisk = IsHighRiskTarget(filePath);
                findings.Add(new PersistenceOrHostsFinding(
                    indicator,
                    "security:malware",
                    "Persistence Guard",
                    isHighRisk
                        ? $"Suspicious new startup persistence entry detected: {Path.GetFileName(filePath)}"
                        : $"New startup persistence entry added: {Path.GetFileName(filePath)}",
                    filePath));
            }

            if (findings.Any(f => f.SourceLabel == "Persistence Guard") ||
                currentStartup.Count != state.StartupEntries.Count)
            {
                state.StartupEntries = currentStartup;
                changed = true;
            }
        }

        if (changed)
        {
            SaveState(state);
        }

        return findings;
    }

    public static bool IsHighRiskTarget(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var lower = path.ToLowerInvariant();
        foreach (var marker in HighRiskPathMarkers)
        {
            if (lower.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        var ext = Path.GetExtension(lower);
        return ext is ".bat" or ".cmd" or ".ps1" or ".vbs" or ".js" or ".hta" or ".scr" or ".exe";
    }

    public static List<string> ExtractHostsDomains(string content)
    {
        var list = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            var hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            for (var i = 1; i < parts.Length; i++)
            {
                var dom = parts[i].Trim().TrimEnd('.').ToLowerInvariant();
                if (string.IsNullOrEmpty(dom) ||
                    dom is "localhost" or "localhost.localdomain" or "broadcasthost" or "ip6-localhost" or "ip6-loopback" ||
                    !dom.Contains('.'))
                {
                    continue;
                }

                list.Add(dom);
            }
        }

        return list.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string? ComputeQuickHash(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > 32 * 1024 * 1024)
            {
                return null;
            }

            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        catch
        {
            return null;
        }
    }

    private static string ResolveDefaultHostsPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            return Path.Combine(sys, "drivers", "etc", "hosts");
        }

        return "/etc/hosts";
    }

    private static string[] ResolveDefaultStartupDirs()
    {
        var dirs = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (!string.IsNullOrWhiteSpace(startup)) dirs.Add(startup);
            var commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (!string.IsNullOrWhiteSpace(commonStartup)) dirs.Add(commonStartup);
        }
        else if (OperatingSystem.IsMacOS())
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(home)) dirs.Add(Path.Combine(home, "Library", "LaunchAgents"));
        }
        else
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(home)) dirs.Add(Path.Combine(home, ".config", "autostart"));
        }

        return dirs.ToArray();
    }

    private BaselineState LoadState()
    {
        try
        {
            if (File.Exists(_statePath))
            {
                var parsed = JsonSerializer.Deserialize<BaselineState>(File.ReadAllText(_statePath));
                if (parsed is not null)
                {
                    parsed.StartupEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    parsed.KnownHostsDomains ??= new List<string>();
                    return parsed;
                }
            }
        }
        catch
        {
            // Ignore corrupted state
        }

        return new BaselineState();
    }

    private void SaveState(BaselineState state)
    {
        try
        {
            var dir = Path.GetDirectoryName(_statePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(_statePath, JsonSerializer.Serialize(state));
        }
        catch
        {
            // Ignore write errors
        }
    }

    private sealed class BaselineState
    {
        public string? HostsSha256 { get; set; }
        public List<string> KnownHostsDomains { get; set; } = new();
        public bool StartupInitialized { get; set; }
        public Dictionary<string, string> StartupEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
