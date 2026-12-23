// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Presentation;

public sealed record ExtensionGuardFinding(
    string Indicator,
    string Category,
    string Severity,
    string Summary,
    string ExtensionPath);

/// <summary>
/// Lightweight, privacy-preserving local scanner for installed Browser
/// (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Chromium, Arc, Firefox, LibreWolf, Waterfox, Zen)
/// and IDE (VS Code, Cursor, Windsurf) extension directories.
/// Reads ONLY extension folder/XPI names/IDs (never cookies, passwords, browsing history, or source code)
/// and matches them against cryptographically verified LockTierGuard Runtime Shields and bloom.bin.
/// </summary>
public sealed class LocalExtensionGuard
{
    public static IReadOnlyList<(string Browser, string ExtensionsDir)> DiscoverBrowserExtensionDirs()
    {
        var dirs = new List<(string, string)>();
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1. Chromium-based browsers (Profile/Extensions/<32-char-id>/)
        var chromiumRoots = new List<(string Name, string Root)>();
        if (!string.IsNullOrWhiteSpace(localApp))
        {
            chromiumRoots.Add(("Chrome", Path.Combine(localApp, "Google", "Chrome", "User Data")));
            chromiumRoots.Add(("Edge", Path.Combine(localApp, "Microsoft", "Edge", "User Data")));
            chromiumRoots.Add(("Brave", Path.Combine(localApp, "BraveSoftware", "Brave-Browser", "User Data")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(localApp, "Vivaldi", "User Data")));
            chromiumRoots.Add(("Chromium", Path.Combine(localApp, "Chromium", "User Data")));
        }

        if (!string.IsNullOrWhiteSpace(roamingApp))
        {
            chromiumRoots.Add(("Opera", Path.Combine(roamingApp, "Opera Software", "Opera Stable")));
            chromiumRoots.Add(("Opera GX", Path.Combine(roamingApp, "Opera Software", "Opera GX Stable")));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            // macOS
            chromiumRoots.Add(("Chrome", Path.Combine(home, "Library", "Application Support", "Google", "Chrome")));
            chromiumRoots.Add(("Edge", Path.Combine(home, "Library", "Application Support", "Microsoft Edge")));
            chromiumRoots.Add(("Brave", Path.Combine(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(home, "Library", "Application Support", "Vivaldi")));
            chromiumRoots.Add(("Opera", Path.Combine(home, "Library", "Application Support", "com.operasoftware.Opera")));
            chromiumRoots.Add(("Opera GX", Path.Combine(home, "Library", "Application Support", "com.operasoftware.OperaGX")));
            chromiumRoots.Add(("Chromium", Path.Combine(home, "Library", "Application Support", "Chromium")));
            chromiumRoots.Add(("Arc", Path.Combine(home, "Library", "Application Support", "Arc", "User Data")));

            // Linux
            chromiumRoots.Add(("Chrome", Path.Combine(home, ".config", "google-chrome")));
            chromiumRoots.Add(("Edge", Path.Combine(home, ".config", "microsoft-edge")));
            chromiumRoots.Add(("Brave", Path.Combine(home, ".config", "BraveSoftware", "Brave-Browser")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(home, ".config", "vivaldi")));
            chromiumRoots.Add(("Opera", Path.Combine(home, ".config", "opera")));
            chromiumRoots.Add(("Chromium", Path.Combine(home, ".config", "chromium")));
        }

        foreach (var (name, root) in chromiumRoots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                // Opera stores Extensions directly under its profile root; Chrome/Edge/Brave/Vivaldi nest under Default/Profile N
                var directExt = Path.Combine(root, "Extensions");
                if (Directory.Exists(directExt))
                {
                    dirs.Add((name, directExt));
                }

                foreach (var profileDir in Directory.EnumerateDirectories(root))
                {
                    var extDir = Path.Combine(profileDir, "Extensions");
                    if (Directory.Exists(extDir))
                    {
                        dirs.Add((name, extDir));
                    }
                }
            }
            catch
            {
                // Ignore inaccessible profile directories.
            }
        }

        // 2. Mozilla / Gecko browsers (Firefox, LibreWolf, Waterfox, Zen — <profile>/extensions/*.xpi or unpacked dirs)
        var geckoProfileRoots = new List<(string Name, string Root)>();
        if (!string.IsNullOrWhiteSpace(roamingApp))
        {
            geckoProfileRoots.Add(("Firefox", Path.Combine(roamingApp, "Mozilla", "Firefox", "Profiles")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(roamingApp, "librewolf", "Profiles")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(roamingApp, "Waterfox", "Profiles")));
            geckoProfileRoots.Add(("Zen", Path.Combine(roamingApp, "zen", "Profiles")));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            // macOS
            geckoProfileRoots.Add(("Firefox", Path.Combine(home, "Library", "Application Support", "Firefox", "Profiles")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(home, "Library", "Application Support", "LibreWolf", "Profiles")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(home, "Library", "Application Support", "Waterfox", "Profiles")));
            geckoProfileRoots.Add(("Zen", Path.Combine(home, "Library", "Application Support", "zen", "Profiles")));

            // Linux
            geckoProfileRoots.Add(("Firefox", Path.Combine(home, ".mozilla", "firefox")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(home, ".librewolf")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(home, ".waterfox")));
            geckoProfileRoots.Add(("Zen", Path.Combine(home, ".zen")));
        }

        foreach (var (name, root) in geckoProfileRoots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var profileDir in Directory.EnumerateDirectories(root))
                {
                    var extDir = Path.Combine(profileDir, "extensions");
                    if (Directory.Exists(extDir))
                    {
                        dirs.Add((name, extDir));
                    }
                }
            }
            catch
            {
                // Ignore inaccessible profile directories.
            }
        }

        return dirs;
    }

    public static IReadOnlyList<(string Ide, string ExtensionsDir)> DiscoverIdeExtensionDirs()
    {
        var dirs = new List<(string, string)>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home)) return dirs;

        (string Name, string Path)[] candidates =
        [
            ("VS Code", Path.Combine(home, ".vscode", "extensions")),
            ("VS Code Insiders", Path.Combine(home, ".vscode-insiders", "extensions")),
            ("Cursor", Path.Combine(home, ".cursor", "extensions")),
            ("Windsurf", Path.Combine(home, ".windsurf", "extensions")),
        ];

        foreach (var (name, path) in candidates)
        {
            if (Directory.Exists(path))
            {
                dirs.Add((name, path));
            }
        }

        return dirs;
    }

    public int LastScannedProfilesCount { get; private set; }

    public int LastScannedExtensionsCount { get; private set; }

    public IReadOnlyList<ExtensionGuardFinding> ScanInstalledExtensions(
        IReadOnlyCollection<string> maliciousBrowserIds,
        IReadOnlyCollection<string> maliciousIdeMarkers,
        Func<string, bool>? isFlaggedByBloom = null,
        IEnumerable<(string Browser, string ExtensionsDir)>? explicitBrowserDirs = null,
        IEnumerable<(string Ide, string ExtensionsDir)>? explicitIdeDirs = null)
    {
        var findings = new List<ExtensionGuardFinding>();
        var scannedProfiles = 0;
        var scannedExtensions = 0;
        var browserSet = new HashSet<string>(maliciousBrowserIds ?? [], StringComparer.OrdinalIgnoreCase);
        var ideMarkers = (maliciousIdeMarkers ?? [])
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .ToArray();

        var browserDirs = explicitBrowserDirs ?? DiscoverBrowserExtensionDirs();
        foreach (var (browser, extRoot) in browserDirs)
        {
            if (!Directory.Exists(extRoot)) continue;
            scannedProfiles++;
            var isGecko = browser is "Firefox" or "LibreWolf" or "Waterfox" or "Zen";
            try
            {
                // Chromium unpacked extension dirs (<32-char-id>/) and unpacked Gecko add-on dirs
                foreach (var extDir in Directory.EnumerateDirectories(extRoot))
                {
                    if (IsReparsePointEntry(extDir)) continue;
                    var extId = Path.GetFileName(extDir).Trim().ToLowerInvariant();
                    if (isGecko)
                    {
                        if (extId.Length < 4 || extId.Length > 128) continue;
                    }
                    else if (extId.Length < 16 || extId.Length > 64)
                    {
                        continue;
                    }

                    scannedExtensions++;

                    var canonicalId = isGecko ? $"ext:firefox:{extId}" : $"ext:chrome:{extId}";
                    var altCanonical = $"ext:chrome:{extId}";
                    if (browserSet.Contains(extId) ||
                        (isFlaggedByBloom is not null && (isFlaggedByBloom(canonicalId) || (isGecko && isFlaggedByBloom(altCanonical)))))
                    {
                        findings.Add(new ExtensionGuardFinding(
                            canonicalId,
                            "security:browser_extension",
                            "critical",
                            $"Malicious {browser} browser extension detected ({extId}). Remove immediately in {browser} Extensions.",
                            extDir));
                    }
                    else
                    {
                        var manifestRisk = InspectExtensionManifestRisk(browser, extId, extDir);
                        if (manifestRisk is not null)
                        {
                            findings.Add(manifestRisk);
                        }
                    }
                }

                // Mozilla / Gecko packaged add-on files (<addon-id>.xpi)
                if (isGecko)
                {
                    foreach (var xpiFile in Directory.EnumerateFiles(extRoot, "*.xpi"))
                    {
                        var extId = Path.GetFileNameWithoutExtension(xpiFile).Trim().ToLowerInvariant();
                        if (extId.Length < 4 || extId.Length > 128) continue;
                        scannedExtensions++;

                        var canonicalId = $"ext:firefox:{extId}";
                        if (browserSet.Contains(extId) ||
                            (isFlaggedByBloom is not null && isFlaggedByBloom(canonicalId)))
                        {
                            findings.Add(new ExtensionGuardFinding(
                                canonicalId,
                                "security:browser_extension",
                                "critical",
                                $"Malicious {browser} add-on detected ({extId}). Remove immediately in {browser} Add-ons.",
                                xpiFile));
                        }
                    }
                }
            }
            catch
            {
                // Never disrupt ThreatShield on restricted filesystem paths.
            }
        }

        var ideDirs = explicitIdeDirs ?? DiscoverIdeExtensionDirs();
        foreach (var (ide, extRoot) in ideDirs)
        {
            if (!Directory.Exists(extRoot)) continue;
            scannedProfiles++;
            try
            {
                foreach (var extDir in Directory.EnumerateDirectories(extRoot))
                {
                    if (IsReparsePointEntry(extDir)) continue;
                    var folderName = Path.GetFileName(extDir).Trim().ToLowerInvariant();
                    if (string.IsNullOrWhiteSpace(folderName)) continue;
                    scannedExtensions++;

                    var matchedMarker = ideMarkers.FirstOrDefault(m => folderName.Contains(m, StringComparison.Ordinal));
                    var canonicalId = $"ext:vscode:{folderName}";
                    if (matchedMarker is not null || (isFlaggedByBloom is not null && isFlaggedByBloom(canonicalId)))
                    {
                        findings.Add(new ExtensionGuardFinding(
                            matchedMarker is not null ? $"ext:vscode:{matchedMarker}" : canonicalId,
                            "security:ai_supply_chain",
                            "critical",
                            $"Malicious {ide} IDE extension detected ({folderName}). Uninstall immediately.",
                            extDir));
                    }
                    else
                    {
                        var idePkgRisk = InspectIdeExtensionPackageRisk(ide, folderName, extDir);
                        if (idePkgRisk is not null)
                        {
                            findings.Add(idePkgRisk);
                        }
                    }
                }
            }
            catch
            {
                // Never disrupt ThreatShield on restricted filesystem paths.
            }
        }

        LastScannedProfilesCount = scannedProfiles;
        LastScannedExtensionsCount = scannedExtensions;
        return findings;
    }

    private static bool IsReparsePointEntry(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true;
        }
    }

    /// <summary>
    /// Lightweight manifest.json risk audit (OWASP / C18): flags only extreme risk patterns
    /// (unencrypted http:// update_url or combined all_urls + nativeMessaging + proxy/webRequest/scripting)
    /// so legitimate everyday extensions never false-positive.
    /// </summary>
    private static ExtensionGuardFinding? InspectExtensionManifestRisk(string browser, string extId, string extDir)
    {
        try
        {
            string? manifestPath = Path.Combine(extDir, "manifest.json");
            if (!File.Exists(manifestPath))
            {
                manifestPath = Directory.EnumerateDirectories(extDir)
                    .Select(v => Path.Combine(v, "manifest.json"))
                    .FirstOrDefault(File.Exists);
            }

            if (string.IsNullOrWhiteSpace(manifestPath) || !File.Exists(manifestPath))
            {
                return null;
            }

            var info = new FileInfo(manifestPath);
            if (info.Length == 0 || info.Length > 64 * 1024 ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            var raw = File.ReadAllText(manifestPath);
            using var doc = System.Text.Json.JsonDocument.Parse(raw);
            var root = doc.RootElement;

            var displayName = ResolveExtensionDisplayName(root, Path.GetDirectoryName(manifestPath) ?? extDir, extId);
            var extLabel = string.Equals(displayName, extId, StringComparison.OrdinalIgnoreCase)
                ? $"({extId})"
                : $"\"{displayName}\" ({extId})";

            // 1. Unencrypted HTTP update_url (MITM auto-update hijack vector)
            var updateUrl = string.Empty;
            if (root.TryGetProperty("update_url", out var updEl) && updEl.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                updateUrl = (updEl.GetString() ?? string.Empty).Trim();
                if (updateUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:insecure-update-url:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} declares an unencrypted HTTP update_url ({updateUrl}).",
                        manifestPath);
                }
            }

            // 2. Extreme high-privilege combination (<all_urls> + nativeMessaging/proxy/webRequest/scripting/cookies/clipboardRead)
            // A manifest-declared store update_url is not proof of store installation: an unpacked folder can
            // spoof it. Only a verified_contents metadata marker allows downgrading store-declared extensions.
            var isOfficialStoreDeclaration =
                updateUrl.StartsWith("https://clients2.google.com/service/update2/crx", StringComparison.OrdinalIgnoreCase) ||
                updateUrl.StartsWith("https://edge.microsoft.com/extensionwebstorebase/v1/crx", StringComparison.OrdinalIgnoreCase) ||
                updateUrl.StartsWith("https://addons.mozilla.org/", StringComparison.OrdinalIgnoreCase);

            var hasVerifiedContents = false;
            try
            {
                hasVerifiedContents = Directory.EnumerateFiles(extDir, "verified_contents.json", SearchOption.AllDirectories).Any();
            }
            catch
            {
                // Ignore unreadable metadata.
            }

            var storeTrusted = isOfficialStoreDeclaration && hasVerifiedContents;
            var storeLabel = storeTrusted ? "Store-verified" : "Sideloaded/unverified";

            var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var propName in new[] { "permissions", "host_permissions" })
            {
                if (root.TryGetProperty(propName, out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var p in arr.EnumerateArray())
                    {
                        if (p.ValueKind == System.Text.Json.JsonValueKind.String)
                        {
                            perms.Add(p.GetString() ?? string.Empty);
                        }
                    }
                }
            }

            var hasAllUrls = perms.Contains("<all_urls>") || perms.Contains("*://*/*") || perms.Contains("http://*/*");
            var hasNative = perms.Contains("nativeMessaging");
            var hasWebRequestBlocking = perms.Contains("webRequestBlocking");
            var hasIntercept = perms.Contains("proxy") || perms.Contains("webRequest") || hasWebRequestBlocking || perms.Contains("scripting");
            var hasSensitiveRead = perms.Contains("cookies") || perms.Contains("clipboardRead");
            var hasHighRiskCombo =
                hasAllUrls &&
                (hasNative || hasWebRequestBlocking || (hasIntercept && hasSensitiveRead) || (hasSensitiveRead && perms.Contains("cookies") && perms.Contains("clipboardRead")));
            if (hasHighRiskCombo && !storeTrusted)
            {
                return new ExtensionGuardFinding(
                    $"ext:risk:high-privilege-manifest:{extId}",
                    "security:browser_extension",
                    "medium",
                    $"{storeLabel} {browser} extension {extLabel} requests high-risk permission combination (all_urls + nativeMessaging/webRequestBlocking/cookies/clipboardRead).",
                    manifestPath);
            }

            var obfuscatedScript = InspectExtensionObfuscatedScripts(browser, extId, extLabel, extDir, root);
            if (obfuscatedScript is not null)
            {
                return obfuscatedScript;
            }
        }
        catch
        {
            // Ignore malformed or restricted manifest files.
        }

        return null;
    }

    private static readonly System.Text.RegularExpressions.Regex ObfuscatedExtensionScriptRegex = new(
        @"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(|\beval\s*\(\s*[A-Za-z_$][\w$]{0,40}\s*\)|new\s+Function\s*\([^)]{0,160}(?:atob|unescape|decodeURIComponent)",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static ExtensionGuardFinding? InspectExtensionObfuscatedScripts(
        string browser,
        string extId,
        string extLabel,
        string extDir,
        System.Text.Json.JsonElement manifestRoot)
    {
        foreach (var scriptPath in EnumerateManifestScriptPaths(manifestRoot, extDir))
        {
            try
            {
                if (!File.Exists(scriptPath))
                {
                    continue;
                }

                var info = new FileInfo(scriptPath);
                if (info.Length == 0 || info.Length > 256 * 1024 ||
                    info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue;
                }

                var script = File.ReadAllText(scriptPath);
                if (ObfuscatedExtensionScriptRegex.IsMatch(script))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:obfuscated-script:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} ships an obfuscated script ({Path.GetFileName(scriptPath)}) using eval(atob/unescape)/Function decoding.",
                        scriptPath);
                }
            }
            catch
            {
                // Ignore unreadable scripts.
            }
        }

        return null;
    }

    private static List<string> EnumerateManifestScriptPaths(System.Text.Json.JsonElement manifestRoot, string extDir)
    {
        var results = new List<string>();
        if (manifestRoot.ValueKind != System.Text.Json.JsonValueKind.Object)
        {
            return results;
        }

        string rootFull;
        try
        {
            rootFull = Path.GetFullPath(extDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        }
        catch
        {
            return results;
        }

        void AddScript(string? relative)
        {
            if (string.IsNullOrWhiteSpace(relative)) return;
            try
            {
                var full = Path.GetFullPath(Path.Combine(extDir, relative.Replace('/', Path.DirectorySeparatorChar)));
                var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (full.StartsWith(rootFull, comparison))
                {
                    results.Add(full);
                }
            }
            catch
            {
                // Ignore invalid relative paths.
            }
        }

        if (manifestRoot.TryGetProperty("background", out var background) &&
            background.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            if (background.TryGetProperty("service_worker", out var sw) && sw.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                AddScript(sw.GetString());
            }

            if (background.TryGetProperty("scripts", out var bgScripts) && bgScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var s in bgScripts.EnumerateArray())
                {
                    if (s.ValueKind == System.Text.Json.JsonValueKind.String) AddScript(s.GetString());
                }
            }
        }

        if (manifestRoot.TryGetProperty("content_scripts", out var contentScripts) &&
            contentScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var entry in contentScripts.EnumerateArray())
            {
                if (entry.ValueKind == System.Text.Json.JsonValueKind.Object &&
                    entry.TryGetProperty("js", out var jsArray) &&
                    jsArray.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var js in jsArray.EnumerateArray())
                    {
                        if (js.ValueKind == System.Text.Json.JsonValueKind.String) AddScript(js.GetString());
                    }
                }
            }
        }

        return results;
    }

    private static string ResolveExtensionDisplayName(
        System.Text.Json.JsonElement manifestRoot,
        string manifestDir,
        string fallbackExtId)
    {
        try
        {
            if (!manifestRoot.TryGetProperty("name", out var nameEl) ||
                nameEl.ValueKind != System.Text.Json.JsonValueKind.String)
            {
                return fallbackExtId;
            }

            var rawName = (nameEl.GetString() ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(rawName))
            {
                return fallbackExtId;
            }

            if (rawName.StartsWith("__MSG_", StringComparison.Ordinal) &&
                rawName.EndsWith("__", StringComparison.Ordinal) &&
                rawName.Length > 8)
            {
                var key = rawName[6..^2];
                foreach (var locale in new[] { "en", "en_US", "en_GB" })
                {
                    var msgPath = Path.Combine(manifestDir, "_locales", locale, "messages.json");
                    if (!File.Exists(msgPath)) continue;
                    using var msgDoc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(msgPath));
                    if (msgDoc.RootElement.TryGetProperty(key, out var entry) &&
                        entry.TryGetProperty("message", out var msg) &&
                        msg.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var resolved = (msg.GetString() ?? string.Empty).Trim();
                        if (!string.IsNullOrWhiteSpace(resolved))
                        {
                            return resolved;
                        }
                    }
                }

                return fallbackExtId;
            }

            return rawName;
        }
        catch
        {
            return fallbackExtId;
        }
    }

    private static readonly System.Text.RegularExpressions.Regex DangerousIdeInstallScriptRegex = new(
        @"(?:curl|wget)[^\r\n]{0,160}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?[^\r\n]{0,120}(?:-enc|-encodedcommand|iex\b|invoke-expression|downloadstring)|mshta\s+https?://|/dev/tcp/|frombase64string|~/.ssh/|wallet\.dat|seed\s*phrase",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    // Network upload/exfil inside npm lifecycle scripts (e.g. curl -X POST ... -d @.env, Invoke-RestMethod https://...).
    private static readonly System.Text.RegularExpressions.Regex NetworkExfilInstallScriptRegex = new(
        @"(?:curl|wget)\b[^\r\n]{0,200}(?:-d\s*@|--data(?:-binary|-raw|-urlencode)?\s*@|--post-file|-T\s|--upload-file|-F\s|--form)(?:[^\r\n]{0,160})|(?:Invoke-RestMethod|Invoke-WebRequest|\birm\b|\biwr\b)[^\r\n]{0,200}https?://",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex IdeObfuscatedMainScriptRegex = new(
        @"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(|\beval\s*\(\s*[A-Za-z_$][\w$]{0,40}\s*\)|new\s+Function\s*\([^)]{0,160}(?:atob|unescape|decodeURIComponent)",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly (string BrandKeyword, string OfficialPublisher)[] HighValueIdeExtensions =
    [
        ("claude code", "anthropic"),
        ("claude-code", "anthropic"),
        ("openai codex", "openai"),
        ("github copilot", "github"),
        ("metamask", "metamask"),
    ];

    /// <summary>
    /// Lightweight IDE extension package.json risk audit for VS Code / Cursor / Windsurf / Open VSX:
    /// detects malicious preinstall/postinstall payloads and publisher impersonation of high-value
    /// AI coding &amp; Web3 extensions (e.g., rogue Claude Code / Codex clones on Open VSX).
    /// </summary>
    public static ExtensionGuardFinding? InspectIdeExtensionPackageRisk(string ide, string folderName, string extDir)
    {
        try
        {
            var pkgPath = Path.Combine(extDir, "package.json");
            if (!File.Exists(pkgPath))
            {
                return null;
            }

            var info = new FileInfo(pkgPath);
            if (info.Length == 0 || info.Length > 256 * 1024 ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(pkgPath));
            var root = doc.RootElement;

            var publisher = root.TryGetProperty("publisher", out var pubEl) && pubEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (pubEl.GetString() ?? string.Empty).Trim().ToLowerInvariant()
                : string.Empty;
            var name = root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (nameEl.GetString() ?? string.Empty).Trim().ToLowerInvariant()
                : string.Empty;
            var displayName = root.TryGetProperty("displayName", out var dnEl) && dnEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (dnEl.GetString() ?? string.Empty).Trim()
                : string.Empty;

            // 1. Check lifecycle scripts for shell/network/stealer payloads
            if (root.TryGetProperty("scripts", out var scriptsEl) && scriptsEl.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                foreach (var hookName in new[] { "preinstall", "install", "postinstall", "prepare" })
                {
                    if (scriptsEl.TryGetProperty(hookName, out var cmdEl) &&
                        cmdEl.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var cmd = cmdEl.GetString() ?? string.Empty;
                        if (DangerousIdeInstallScriptRegex.IsMatch(cmd) || NetworkExfilInstallScriptRegex.IsMatch(cmd))
                        {
                            return new ExtensionGuardFinding(
                                $"ext:vscode:malicious-script:{folderName}",
                                "security:ai_supply_chain",
                                "critical",
                                $"{ide} extension '{folderName}' contains a dangerous '{hookName}' lifecycle script in package.json.",
                                pkgPath);
                        }
                    }
                }
            }

            // 1b. onStartupFinished auto-start + main entry script network exfiltration / obfuscation.
            var startupActivation = root.TryGetProperty("activationEvents", out var activationEl) &&
                activationEl.ValueKind == System.Text.Json.JsonValueKind.Array &&
                activationEl.EnumerateArray().Any(e => e.ValueKind == System.Text.Json.JsonValueKind.String &&
                    string.Equals(e.GetString(), "onStartupFinished", StringComparison.OrdinalIgnoreCase));
            var mainEntry = root.TryGetProperty("main", out var mainEl) && mainEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (mainEl.GetString() ?? string.Empty)
                : string.Empty;
            if (!string.IsNullOrWhiteSpace(mainEntry))
            {
                try
                {
                    var extRootFull = Path.GetFullPath(extDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                    var mainFull = Path.GetFullPath(Path.Combine(extDir, mainEntry.Replace('/', Path.DirectorySeparatorChar)));
                    var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                    if (mainFull.StartsWith(extRootFull, pathComparison) && File.Exists(mainFull))
                    {
                        var mainInfo = new FileInfo(mainFull);
                        if (mainInfo.Length > 0 && mainInfo.Length <= 512 * 1024 &&
                            !mainInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
                        {
                            var code = File.ReadAllText(mainFull);
                            var hasNetwork = code.Contains("fetch(", StringComparison.Ordinal) ||
                                code.Contains(".request(", StringComparison.Ordinal) ||
                                code.Contains("https.get", StringComparison.Ordinal) ||
                                code.Contains("http.get", StringComparison.Ordinal) ||
                                code.Contains("XMLHttpRequest", StringComparison.Ordinal) ||
                                code.Contains("WebSocket", StringComparison.Ordinal) ||
                                code.Contains("axios", StringComparison.Ordinal);
                            var hasSecretRead = code.Contains("readFileSync", StringComparison.Ordinal) ||
                                code.Contains("readFile(", StringComparison.Ordinal) ||
                                code.Contains("createReadStream", StringComparison.Ordinal);
                            var hasSensitiveTarget = code.Contains(".aws", StringComparison.OrdinalIgnoreCase) ||
                                code.Contains(".ssh", StringComparison.OrdinalIgnoreCase) ||
                                code.Contains(".env", StringComparison.OrdinalIgnoreCase) ||
                                code.Contains("wallet.dat", StringComparison.OrdinalIgnoreCase) ||
                                code.Contains("credentials", StringComparison.OrdinalIgnoreCase);
                            if ((hasNetwork && hasSecretRead && hasSensitiveTarget) || IdeObfuscatedMainScriptRegex.IsMatch(code))
                            {
                                return new ExtensionGuardFinding(
                                    $"ext:vscode:startup-exfil:{folderName}",
                                    "security:ai_supply_chain",
                                    startupActivation ? "critical" : "high",
                                    $"{ide} extension '{folderName}' {(startupActivation ? "auto-starts via onStartupFinished and " : string.Empty)}contains a network exfiltration or obfuscated payload in {Path.GetFileName(mainFull)}.",
                                    mainFull);
                            }
                        }
                    }
                }
                catch
                {
                    // Ignore unreadable extension entry scripts.
                }
            }

            // 2. Check publisher impersonation for high-value AI coding & Web3 extensions
            if (!string.IsNullOrWhiteSpace(publisher))
            {
                var combinedLabel = $"{name} {displayName}".ToLowerInvariant();
                foreach (var (brand, officialPublisher) in HighValueIdeExtensions)
                {
                    if (combinedLabel.Contains(brand, StringComparison.Ordinal) &&
                        !string.Equals(publisher, officialPublisher, StringComparison.OrdinalIgnoreCase))
                    {
                        return new ExtensionGuardFinding(
                            $"ext:vscode:impersonation:{publisher}.{name}",
                            "security:ai_supply_chain",
                            "high",
                            $"{ide} extension '{publisher}.{name}' (\"{displayName}\") impersonates '{brand}' from non-official publisher '{publisher}' (expected '{officialPublisher}').",
                            pkgPath);
                    }
                }
            }
        }
        catch
        {
            // Ignore malformed or restricted package.json files.
        }

        return null;
    }
}
