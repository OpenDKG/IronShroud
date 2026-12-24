// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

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
///    computing SHA-256 hashes of suspicious executables for LockTierGuard verification &amp; sharing.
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
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts",
        "host.docker.internal",
        "gateway.docker.internal",
        "kubernetes.docker.internal",
    };

    private static bool IsIgnoredHostsDomain(string domain) =>
        BenignHostsEntries.Contains(domain);

    private static bool IsBenignHostsDomain(string domain) =>
        BenignHostsEntries.Contains(domain) ||
        domain.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    private static readonly string[] HighRiskPathMarkers =
    [
        @"\temp\", "/tmp/", @"\downloads\", "/downloads/", @"\appdata\local\temp\",
    ];

    private readonly string _statePath;
    private readonly string _hostsPath;
    private readonly IReadOnlyList<string> _startupDirs;
    private readonly Dictionary<string, (long Length, long LastWriteUtcTicks, string Hash)> _startupHashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private BaselineState? _cachedState;
    private (long Length, long LastWriteUtcTicks) _cachedStateStamp;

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

            _statePath = Path.Combine(appData, "LockTier", "persistence_hosts_baseline.json");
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
                var currentMappings = ExtractHostsMappings(content);
                var currentEntries = currentMappings.Keys.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToList();

                if (string.IsNullOrWhiteSpace(state.HostsSha256))
                {
                    state.HostsSha256 = hash;
                    state.KnownHostsDomains = currentEntries;
                    state.KnownHostsEntries = currentMappings;
                    changed = true;
                }
                else if (!string.Equals(state.HostsSha256, hash, StringComparison.OrdinalIgnoreCase))
                {
                    var knownSet = new HashSet<string>(state.KnownHostsDomains, StringComparer.OrdinalIgnoreCase);
                    var knownMappings = state.KnownHostsEntries ??
                        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var reported = 0;

                    foreach (var (domain, mapping) in currentMappings)
                    {
                        if (reported >= 5 || IsBenignHostsDomain(domain))
                        {
                            continue;
                        }

                        if (!knownSet.Contains(domain))
                        {
                            findings.Add(new PersistenceOrHostsFinding(
                                $"ioc:domain:{domain}",
                                "security:phishing",
                                "Hosts Tamper Guard",
                                $"System hosts file modified — unexpected redirect added for '{domain}'",
                                _hostsPath));
                            reported++;
                        }
                        else if (knownMappings.TryGetValue(domain, out var previousMapping) &&
                                 !string.Equals(previousMapping, mapping, StringComparison.OrdinalIgnoreCase))
                        {
                            findings.Add(new PersistenceOrHostsFinding(
                                "ioc:behavior:hosts-file-tampered",
                                "security:spyware",
                                "Hosts Tamper Guard",
                                $"System hosts file mapping changed unexpectedly for '{domain}' (was {previousMapping}, now {mapping})",
                                _hostsPath));
                            reported++;
                        }
                    }

                    foreach (var domain in state.KnownHostsDomains)
                    {
                        if (reported >= 5 || IsBenignHostsDomain(domain) || currentMappings.ContainsKey(domain))
                        {
                            continue;
                        }

                        findings.Add(new PersistenceOrHostsFinding(
                            "ioc:behavior:hosts-file-tampered",
                            "security:spyware",
                            "Hosts Tamper Guard",
                            $"System hosts file mapping removed unexpectedly for '{domain}'",
                            _hostsPath));
                        reported++;
                    }

                    state.HostsSha256 = hash;
                    state.KnownHostsDomains = currentEntries;
                    state.KnownHostsEntries = currentMappings;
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
                        name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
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

    public static List<string> ExtractHostsDomains(string content) =>
        ExtractHostsMappings(content).Keys
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();

    internal static Dictionary<string, string> ExtractHostsMappings(string content)
    {
        var addresses = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            var hashIdx = line.IndexOf('#');
            if (hashIdx >= 0) line = line[..hashIdx].Trim();
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var address = parts[0].Trim();
            if (address.Length == 0) continue;
            for (var i = 1; i < parts.Length; i++)
            {
                var dom = parts[i].Trim().TrimEnd('.').ToLowerInvariant();
                if (string.IsNullOrEmpty(dom) || IsIgnoredHostsDomain(dom))
                {
                    continue;
                }

                if (!addresses.TryGetValue(dom, out var set))
                {
                    set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    addresses[dom] = set;
                }

                set.Add(address);
            }
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (domain, set) in addresses)
        {
            result[domain] = string.Join(",", set.OrderBy(a => a, StringComparer.OrdinalIgnoreCase));
        }

        return result;
    }

    private string? ComputeQuickHash(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > 32 * 1024 * 1024)
            {
                return null;
            }

            var length = info.Length;
            var writeTicks = info.LastWriteTimeUtc.Ticks;
            if (_startupHashCache.TryGetValue(filePath, out var cached) &&
                cached.Length == length &&
                cached.LastWriteUtcTicks == writeTicks)
            {
                return cached.Hash;
            }

            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = Convert.ToHexStringLower(SHA256.HashData(stream));
            if (_startupHashCache.Count >= 512)
            {
                _startupHashCache.Clear();
            }

            _startupHashCache[filePath] = (length, writeTicks, hash);
            return hash;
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
            var info = new FileInfo(_statePath);
            if (info.Exists)
            {
                var stamp = (info.Length, info.LastWriteTimeUtc.Ticks);
                if (_cachedState is not null && _cachedStateStamp == stamp)
                {
                    return _cachedState;
                }

                var parsed = JsonSerializer.Deserialize<BaselineState>(File.ReadAllText(_statePath));
                if (parsed is not null)
                {
                    parsed.StartupEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    parsed.KnownHostsDomains ??= new List<string>();
                    parsed.KnownHostsEntries ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    _cachedState = parsed;
                    _cachedStateStamp = stamp;
                    return parsed;
                }
            }
        }
        catch
        {
            // Ignore corrupted state
        }

        _cachedState = null;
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
            var info = new FileInfo(_statePath);
            if (info.Exists)
            {
                _cachedState = state;
                _cachedStateStamp = (info.Length, info.LastWriteTimeUtc.Ticks);
            }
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
        public Dictionary<string, string> KnownHostsEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public bool StartupInitialized { get; set; }
        public Dictionary<string, string> StartupEntries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
