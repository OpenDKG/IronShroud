// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;

namespace LockTier.Presentation;

public sealed record LocalHeuristicMatch(
    string Indicator,
    string PolicyCategory,
    string Reason,
    double Confidence);

/// <summary>
/// Lightweight, zero-AV-bloat local heuristic detector for LockTier.
/// Detects suspicious DGA/punycode domains, crypto/brand phishing lookalikes,
/// and suspicious temporary-directory outbound raw-IP activity so LockTier can surface
/// novel local FLAG signals and push them to LockTierGuard for community verification.
/// </summary>
public static class LocalThreatHeuristics
{
    private static readonly string[] SuspiciousTlds =
    [
        ".xyz", ".top", ".click", ".tk", ".ml", ".gq", ".cf", ".zip", ".mov", ".rest", ".buzz", ".work",
    ];

    private static readonly (string Brand, string[] OfficialRoots)[] ProtectedBrands =
    [
        ("metamask", ["metamask.io"]),
        ("phantom", ["phantom.app", "phantomjs.org"]),
        ("ledger", ["ledger.com", "ledger-cli.org", "ledgerlive.com"]),
        ("trezor", ["trezor.io"]),
        ("binance", ["binance.com", "binance.us"]),
        ("coinbase", ["coinbase.com"]),
        ("kraken", ["kraken.com", "gitkraken.com"]),
        ("exodus", ["exodus.com", "exodusmovement.com"]),
        ("trustwallet", ["trustwallet.com"]),
        ("uniswap", ["uniswap.org"]),
        ("paypal", ["paypal.com"]),
        ("microsoft", ["microsoft.com", "microsoftonline.com", "microsoftonline.us", "partner.microsoftonline.cn", "microsoftonline.de", "live.com", "office.com", "azure.com", "sharepoint.com", "onedrive.com"]),
    ];

    // Generic English words that also name crypto brands: require a phishing keyword, suspicious
    // TLD, or brand-token boundary (e.g. ledger-support.com / phantom-wallet.io) so unrelated
    // technical domains like generalledger.io or gitkraken.com do not false-positive.
    private static readonly HashSet<string> AmbiguousWordCryptoBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "phantom", "ledger", "kraken", "exodus",
    };

    private static readonly string[] PhishKeywords =
    [
        "verify", "login", "wallet", "airdrop", "claim", "recover", "seed", "sync", "unlock", "support", "secure", "update",
    ];

    private static readonly string[] TempPathMarkers =
    [
        "\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\local\\temp\\",
    ];

    private static readonly ConcurrentDictionary<string, DateTimeOffset> Cooldown = new(StringComparer.OrdinalIgnoreCase);

    public static LocalHeuristicMatch? EvaluateIndicator(string? rawIndicator, string? processPath = null)
    {
        var raw = (rawIndicator ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var domain = ExtractDomain(raw);
        if (!string.IsNullOrWhiteSpace(domain))
        {
            var phish = CheckBrandPhishing(domain);
            if (phish is not null)
            {
                return phish;
            }

            var dga = CheckDgaOrPunycode(domain);
            if (dga is not null)
            {
                return dga;
            }
        }

        if (!string.IsNullOrWhiteSpace(processPath))
        {
            var staging = CheckSuspiciousTempOutbound(raw, processPath);
            if (staging is not null)
            {
                return staging;
            }
        }

        return null;
    }

    /// <summary>
    /// ClickFix / Script Guard &amp; Anti-Infostealer command-line heuristic.
    /// Flags encoded PowerShell, mshta/certutil remote payloads, curl|bash pipes,
    /// and unauthorized access to browser credential stores or crypto wallets.
    /// </summary>
    public static LocalHeuristicMatch? EvaluateCommandLine(string? commandLine, string? processName = null)
    {
        var cmd = (commandLine ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cmd))
        {
            return null;
        }

        var lower = CommandDeobfuscator.NormalizeAndDecode(cmd);
        var proc = (processName ?? string.Empty).Trim().ToLowerInvariant();

        // Phase 2: Cross-platform deobfuscated LOLBin, reverse-shell & PowerShell IEX detection
        var deobfMatch = CommandDeobfuscator.EvaluateNormalized(lower, proc, cmd);
        if (deobfMatch is not null)
        {
            return deobfMatch;
        }

        // ClickFix / encoded PowerShell / LOLBins
        if ((lower.Contains("powershell", StringComparison.Ordinal) || proc.Contains("powershell", StringComparison.Ordinal) || proc is "pwsh" or "pwsh.exe") &&
            (CommandDeobfuscator.HasEncodedCommandOption(lower) ||
             CommandDeobfuscator.HasEncodedCommandOption(cmd) ||
             lower.Contains("frombase64string", StringComparison.Ordinal) ||
             (lower.Contains("downloadstring", StringComparison.Ordinal) && lower.Contains("iex", StringComparison.Ordinal))))
        {
            return new LocalHeuristicMatch(
                "ioc:script:clickfix-powershell-encoded",
                "security:malware",
                "Encoded or in-memory PowerShell download/execution (ClickFix pattern)",
                0.86);
        }

        if ((lower.Contains("mshta", StringComparison.Ordinal) && (lower.Contains("http://", StringComparison.Ordinal) || lower.Contains("https://", StringComparison.Ordinal))) ||
            (lower.Contains("certutil", StringComparison.Ordinal) && lower.Contains("-urlcache", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:lolbin-remote-fetch",
                "security:malware",
                "Suspicious LOLBin remote payload execution (mshta/certutil)",
                0.84);
        }

        if ((lower.Contains("curl ", StringComparison.Ordinal) || lower.Contains("wget ", StringComparison.Ordinal)) &&
            CommandDeobfuscator.HasShellPipe(lower))
        {
            return new LocalHeuristicMatch(
                "ioc:script:remote-pipe-shell",
                "security:malware",
                "Remote script piped directly into shell (curl/wget | sh)",
                0.80);
        }

        // Anti-Ransomware: shadow-copy / backup / recovery destruction commands
        if ((lower.Contains("vssadmin", StringComparison.Ordinal) &&
             (lower.Contains("delete shadows", StringComparison.Ordinal) || lower.Contains("resize shadowstorage", StringComparison.Ordinal))) ||
            (lower.Contains("wmic", StringComparison.Ordinal) && lower.Contains("shadowcopy", StringComparison.Ordinal) && lower.Contains("delete", StringComparison.Ordinal)) ||
            (lower.Contains("wbadmin", StringComparison.Ordinal) && lower.Contains("delete", StringComparison.Ordinal) &&
             (lower.Contains("catalog", StringComparison.Ordinal) || lower.Contains("systemstatebackup", StringComparison.Ordinal))) ||
            (lower.Contains("bcdedit", StringComparison.Ordinal) &&
             (lower.Contains("recoveryenabled no", StringComparison.Ordinal) || lower.Contains("ignoreallfailures", StringComparison.Ordinal))))
        {
            return new LocalHeuristicMatch(
                "ioc:behavior:ransomware-shadow-deletion",
                "security:ransomware",
                "Ransomware backup/shadow-copy destruction command detected",
                0.96);
        }

        // Anti-Infostealer: non-browser process targeting credential stores or crypto wallets
        var isBrowser = proc is "chrome" or "chrome.exe" or "msedge" or "msedge.exe" or "brave" or "brave.exe" or "firefox" or "firefox.exe";
        if (!isBrowser &&
            (lower.Contains("login data", StringComparison.Ordinal) ||
             lower.Contains("nkbihfbeogaeaoehlefnkodbefgpgknn", StringComparison.Ordinal) ||
             lower.Contains("bfnaelmomeimhlpmgjnjophhpkkoljpa", StringComparison.Ordinal) ||
             lower.Contains("exodus.wallet", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:behavior:infostealer-wallet-or-browser-store",
                "security:spyware",
                "Non-browser process targeting browser credentials or crypto wallet store",
                0.85);
        }

        return null;
    }

    /// <summary>
    /// Ensures each novel heuristic indicator is pushed to LockTierGuard at most once per 6 hours.
    /// </summary>
    public static bool TryClaimPushSlot(string indicator)
    {
        var now = DateTimeOffset.UtcNow;
        if (Cooldown.TryGetValue(indicator, out var until) && until > now)
        {
            return false;
        }

        Cooldown[indicator] = now.AddHours(6);
        return true;
    }

    private static string? ExtractDomain(string raw)
    {
        var val = raw;
        if (val.StartsWith("ioc:domain:", StringComparison.OrdinalIgnoreCase))
        {
            val = val["ioc:domain:".Length..];
        }
        else if (val.StartsWith("ioc:url:", StringComparison.OrdinalIgnoreCase))
        {
            val = val["ioc:url:".Length..];
        }
        else if (val.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) ||
                 val.StartsWith("ioc:hash:", StringComparison.OrdinalIgnoreCase) ||
                 val.StartsWith("ioc:ip:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // Browsers treat '\' as '/' in http(s) URLs (WHATWG special-scheme parsing). Normalize it
        // before Uri parsing so https://attacker.tld\@api.github.com is attributed to attacker.tld
        // instead of the .NET Uri parser's api.github.com userinfo differential.
        val = val.Replace('\\', '/');

        // Parse absolute URLs, scheme-relative URLs and bare host[:port][/path][?query][#frag]
        // through Uri so userinfo, ports, paths and backslash normalization cannot disguise the
        // real host (e.g. https://slack.com@attacker.tld -> attacker.tld, api.github.com:443 -> api.github.com).
        var uriCandidate = val.StartsWith("//", StringComparison.Ordinal)
            ? "http:" + val
            : (val.Contains("://", StringComparison.Ordinal) ? val : "http://" + val);
        if (Uri.TryCreate(uriCandidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
        {
            var parsedHost = CanonicalizeDomain(uri.Host);
            if (parsedHost.Length > 0 &&
                parsedHost.Contains('.', StringComparison.Ordinal) &&
                !IPAddress.TryParse(parsedHost, out _))
            {
                return parsedHost;
            }

            return null;
        }

        // Fallback for malformed/Unicode forms that Uri rejects: strip scheme, path/query and
        // canonicalize (Unicode dots, fullwidth forms, trailing dot, Punycode).
        var fallback = val;
        var scheme = fallback.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
        {
            fallback = fallback[(scheme + 3)..];
        }

        var cut = fallback.IndexOfAny(['/', '?', '#']);
        if (cut > 0)
        {
            fallback = fallback[..cut];
        }

        var canonical = CanonicalizeDomain(fallback);
        return canonical.Contains('.', StringComparison.Ordinal) && !IPAddress.TryParse(canonical, out _) ? canonical : null;
    }

    // Canonicalize raw/IDN domains (Unicode dots, fullwidth/compatibility forms, Punycode) so
    // brand lookalikes cannot hide behind display-only Unicode variants.
    private static string CanonicalizeDomain(string? raw)
    {
        var s = (raw ?? string.Empty).Trim();
        if (s.Length == 0) return string.Empty;

        s = s.Replace('\u3002', '.').Replace('\uFF0E', '.').Replace('\uFF61', '.');
        s = s.Trim().TrimEnd('.');
        if (s.Length == 0) return string.Empty;

        if (!System.Text.Ascii.IsValid(s))
        {
            try
            {
                s = new System.Globalization.IdnMapping().GetAscii(s);
            }
            catch (ArgumentException)
            {
                // Keep the dot-normalized raw value when IDN conversion rejects the label.
            }
        }

        return s.ToLowerInvariant();
    }

    // K146: High-value crypto/wallet brands where ANY non-official lookalike domain (even on .com
    // without a phishing keyword, e.g., metamask-labs.com) is high-risk phishing.
    private static readonly HashSet<string> HighValueCryptoBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "metamask", "phantom", "ledger", "trezor", "rabby", "coinbase",
        "binance", "uniswap", "trustwallet", "exodus", "kraken", "opensea",
    };

    private static LocalHeuristicMatch? CheckBrandPhishing(string domain)
    {
        foreach (var (brand, officialRoots) in ProtectedBrands)
        {
            if (!domain.Contains(brand, StringComparison.Ordinal))
            {
                continue;
            }

            var isOfficial = officialRoots.Any(root =>
                string.Equals(domain, root, StringComparison.Ordinal) ||
                domain.EndsWith("." + root, StringComparison.Ordinal));
            if (isOfficial)
            {
                continue;
            }

            var hasKeyword = PhishKeywords.Any(k => domain.Contains(k, StringComparison.Ordinal));
            var hasSuspiciousTld = SuspiciousTlds.Any(tld => domain.EndsWith(tld, StringComparison.Ordinal));
            var isStrictCryptoBrand = HighValueCryptoBrands.Contains(brand) && !AmbiguousWordCryptoBrands.Contains(brand);
            if (hasKeyword || hasSuspiciousTld || isStrictCryptoBrand)
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{domain}",
                    "security:phishing",
                    $"Lookalike {brand} phishing domain detected by local heuristic",
                    hasKeyword && hasSuspiciousTld ? 0.88 : (hasKeyword || hasSuspiciousTld ? 0.74 : 0.70));
            }
        }

        return null;
    }

    private static LocalHeuristicMatch? CheckDgaOrPunycode(string domain)
    {
        var canonical = domain;
        if (!System.Text.Ascii.IsValid(canonical))
        {
            try
            {
                canonical = new System.Globalization.IdnMapping().GetAscii(canonical).ToLowerInvariant();
            }
            catch (ArgumentException)
            {
                // Keep raw domain if IdnMapping rejects malformed Unicode.
            }
        }

        var hasSuspiciousTld = SuspiciousTlds.Any(tld => canonical.EndsWith(tld, StringComparison.Ordinal));
        // K150/K151: Flag Punycode (IDN homograph) labels on ANY TLD (not just SuspiciousTlds)
        // when the domain is not an allowlisted infrastructure root.
        if (canonical.Contains("xn--", StringComparison.Ordinal) && !IsProtectedInfrastructureIndicator(canonical))
        {
            return new LocalHeuristicMatch(
                $"ioc:domain:{canonical}",
                "security:phishing",
                hasSuspiciousTld
                    ? "Punycode (IDN homograph) domain on high-risk TLD"
                    : "Punycode (IDN homograph) domain detected by local heuristic",
                hasSuspiciousTld ? 0.80 : 0.74);
        }

        var firstLabel = canonical.Split('.')[0];
        if (firstLabel.Length >= 16)
        {
            var entropy = ShannonEntropy(firstLabel);
            if (hasSuspiciousTld && entropy >= 3.85)
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{canonical}",
                    "security:malware",
                    $"High-entropy DGA-like domain (entropy {entropy:F2}) on high-risk TLD",
                    0.74);
            }

            // K151: High-entropy non-hyphenated DGA label on general TLDs (.com/.org/.net/.io)
            // using a calibrated threshold (>= 4.05) + infrastructure allowlist to avoid FPs.
            if (!hasSuspiciousTld &&
                !firstLabel.Contains('-', StringComparison.Ordinal) &&
                entropy >= 4.05 &&
                !IsProtectedInfrastructureIndicator(canonical) &&
                !IsHeuristicExemptSharedHostingHost(canonical))
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{canonical}",
                    "security:malware",
                    $"High-entropy DGA-like domain (entropy {entropy:F2}) detected by local heuristic",
                    0.71);
            }
        }

        // R35: DNS tunneling / exfil detection. Hex-encoded labels (dnscat2/Iodine default)
        // cannot exceed 4.0 bits/char so the 4.05 DGA threshold above never fires, and URL-safe
        // base64 labels contain '-' which the DGA branch skips. Inspect every label left of the
        // TLD for long high-entropy hex or base64/base32-like tunnel chunks.
        if (!IsProtectedInfrastructureIndicator($"ioc:domain:{canonical}") &&
            !IsHeuristicExemptSharedHostingHost(canonical))
        {
            var labels = canonical.Split('.');
            for (var index = 0; index < labels.Length - 1; index++)
            {
                var label = labels[index];
                if (label.Length < 24)
                {
                    continue;
                }

                var labelEntropy = ShannonEntropy(label);
                var hexOnly = label.All(Uri.IsHexDigit);
                if ((hexOnly && labelEntropy >= 3.0) ||
                    (label.Length >= 32 && labelEntropy >= 4.0))
                {
                    return new LocalHeuristicMatch(
                        $"ioc:domain:{canonical}",
                        "security:malware",
                        $"DNS tunneling/exfil subdomain pattern (label length {label.Length}, entropy {labelEntropy:F2})",
                        0.86);
                }
            }
        }

        return null;
    }

    private static LocalHeuristicMatch? CheckSuspiciousTempOutbound(string rawIndicator, string processPath)
    {
        // R36: Canonicalize the image path before classifying Temp/Downloads so separator
        // aliases ("/" vs "\"), "."/".." segments, trailing dots/spaces, extended-length
        // prefixes, NTFS streams and directory reparse points cannot hide a staging path.
        var normPath = NormalizeStagingPath(processPath);
        var lastSeparator = normPath.LastIndexOf('\\');
        var fileName = lastSeparator >= 0 ? normPath[(lastSeparator + 1)..] : normPath;
        var inTemp = TempPathMarkers.Any(m => normPath.Contains(m, StringComparison.Ordinal));
        if (!inTemp)
        {
            return null;
        }

        // R36: A bare allowlisted filename (update.exe, setup.exe, svchost.exe, installer.exe,
        // ...) must not exempt a binary running from a staging folder: malware can simply copy
        // itself under a trusted updater name. Only the vendor setup service folder is exempt
        // by path, because Windows Installer/VS/OneDrive updaters legitimately execute there.
        if (normPath.Contains("microsoft.visualstudio.setup.service", StringComparison.Ordinal))
        {
            return null;
        }

        var candidate = rawIndicator.StartsWith("ioc:ip:", StringComparison.OrdinalIgnoreCase)
            ? rawIndicator["ioc:ip:".Length..]
            : rawIndicator;

        // Only flag IPv4 raw-IP connections from Temp/Downloads; modern installers/CDNs routinely use IPv6.
        if (IPAddress.TryParse(candidate, out var ip) &&
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            !IPAddress.IsLoopback(ip) &&
            !IsPrivateIp(ip) &&
            !IsKnownLegitimateServiceIp(ip))
        {
            return new LocalHeuristicMatch(
                $"ioc:ip:{ip}",
                "security:malware",
                $"Executable in temporary/downloads folder contacted external raw IP {ip}",
                0.70);
        }

        return null;
    }

    /// <summary>
    /// R36: Canonical lowercase staging-path form: strips extended-length prefixes, converts
    /// separators to '\', resolves reparse points on existing directory ancestors, collapses
    /// '.'/'..' segments, trims Win32 trailing dots/spaces and strips NTFS stream suffixes.
    /// </summary>
    private static string NormalizeStagingPath(string? processPath)
    {
        var raw = (processPath ?? string.Empty).Trim().Trim('"', '\'');
        if (raw.Length == 0)
        {
            return string.Empty;
        }

        if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            raw = @"\\" + raw[8..];
        }
        else if (raw.StartsWith(@"\\?\", StringComparison.Ordinal) || raw.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }

        raw = raw.Replace('/', '\\');
        if (Path.IsPathFullyQualified(raw))
        {
            try
            {
                raw = ResolveDirectoryLinks(Path.GetFullPath(raw));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
            }
        }

        var isUnc = raw.StartsWith(@"\\", StringComparison.Ordinal);
        var rooted = !isUnc && raw.StartsWith('\\');
        var body = isUnc ? raw[2..] : (rooted ? raw[1..] : raw);
        var driveEnd = !isUnc && !rooted && body.Length >= 2 && char.IsAsciiLetter(body[0]) && body[1] == ':' ? 1 : 0;
        var parts = body.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            if (!(driveEnd == 1 && index == 0))
            {
                if (part == ".")
                {
                    continue;
                }

                if (part == "..")
                {
                    if (stack.Count > driveEnd)
                    {
                        stack.RemoveAt(stack.Count - 1);
                    }

                    continue;
                }

                part = part.TrimEnd('.', ' ');
                var colon = part.IndexOf(':', StringComparison.Ordinal);
                if (colon >= 0)
                {
                    part = part[..colon];
                }
            }

            if (part.Length > 0)
            {
                stack.Add(part);
            }
        }

        var joined = string.Join('\\', stack);
        return (isUnc ? @"\\" + joined : rooted ? "\\" + joined : joined).ToLowerInvariant();
    }

    private static string ResolveDirectoryLinks(string fullPath)
    {
        try
        {
            var root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root))
            {
                return fullPath;
            }

            var relative = fullPath[root.Length..];
            var parts = relative.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
            var current = root;
            foreach (var part in parts)
            {
                var next = Path.Combine(current, part);
                if (Directory.Exists(next))
                {
                    var info = new DirectoryInfo(next);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        var target = info.ResolveLinkTarget(returnFinalTarget: true);
                        if (target is not null)
                        {
                            current = target.FullName;
                            continue;
                        }
                    }
                }

                current = next;
            }

            return current;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return fullPath;
        }
    }

    private static readonly string[] ProtectedDomains =
    [
        "opendkg.org", "github.com", "githubusercontent.com", "ghcr.io",
        "microsoft.com", "microsoftonline.com", "microsoftonline.us", "partner.microsoftonline.cn", "windowsupdate.com", "windows.com", "msftncsi.com", "msedge.net",
        "live.com", "office.com", "office365.com", "visualstudio.com", "nuget.org", "azure.com",
        "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
        "ubuntu.com", "canonical.com", "debian.org", "fedoraproject.org", "archlinux.org", "kernel.org",
        "google.com", "googleapis.com", "gstatic.com", "akamaiedge.net", "akamai.net", "akadns.net", "fastly.net",
        "telegram.org", "t.me", "cloudflare.com", "stripe.com",
        "mozilla.org", "mozilla.com", "firefox.com", "brave.com", "vivaldi.com",
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net", "steamgames.com", "valvesoftware.com",
        "epicgames.com", "unrealengine.com", "battle.net", "blizzard.com", "activision.com", "riotgames.com", "leagueoflegends.com", "playvalorant.com",
        "ea.com", "origin.com", "ubisoft.com", "ubi.com", "gog.com", "xbox.com", "xboxlive.com", "playstation.com", "playstation.net", "nintendo.net",
        "twitch.tv", "ttvnw.net", "roblox.com", "minecraft.net", "mojang.com", "rockstargames.com", "easy.ac", "battleye.com", "faceit.com",
        "viber.com", "whatsapp.net", "whatsapp.com", "zoom.us",
        "npmjs.org", "pypi.org", "crates.io", "rust-lang.org", "golang.org", "python.org", "nodejs.org", "brew.sh",
        "docker.com", "docker.io", "jetbrains.com", "proton.me", "protonvpn.com", "mullvad.net", "tailscale.com",
        "amazonaws.com", "cloudfront.net", "openai.com", "anthropic.com", "claude.ai",
        "vercel.com", "netlify.com", "azureedge.net", "googleusercontent.com", "googlevideo.com", "ytimg.com",
        "fbcdn.net", "twimg.com", "gitlab.com", "bitbucket.org", "sentry.io", "datadoghq.com",
        "huggingface.co", "hf.co", "cursor.com", "cursor.sh", "windsurf.com", "deepseek.com",
        "x.ai", "mistral.ai", "groq.com", "openrouter.ai", "neon.tech",
        "gitkraken.com", "phantomjs.org", "ledger-cli.org", "exodusmovement.com",
        // SME, Corporate & Regulated Enterprise productivity / identity / accounting / collaboration
        "slack.com", "slack-edge.com", "sharepoint.com", "onedrive.com", "1drv.com", "skype.com",
        "webex.com", "ringcentral.com", "atlassian.net", "atlassian.com", "jira.com", "trello.com",
        "notion.so", "notion.site", "linear.app", "figma.com", "canva.com", "miro.com",
        "adobe.com", "adobelogin.com", "dropbox.com", "box.com", "docusign.com", "docusign.net",
        "hubspot.com", "salesforce.com", "force.com", "zendesk.com", "intercom.io", "intercom.com",
        "intuit.com", "quickbooks.com", "xero.com", "sap.com", "oracle.com", "workday.com", "servicenow.com",
        "okta.com", "oktacdn.com", "auth0.com", "duo.com", "duosecurity.com",
        "1password.com", "bitwarden.com", "bitwarden.net", "dashlane.com",
        // Corporate & SME VPN / Zero-Trust / MDM / RMM / EDR / SIEM coexistence
        "nordlayer.com", "nordvpn.com", "zscaler.net", "zscaler.com", "zscalertwo.net", "zscalerthree.net",
        "cisco.com", "paloaltonetworks.com", "fortinet.com", "wireguard.com", "openvpn.net", "zerotier.com",
        "cloudflareclient.com", "warp.plus",
        "ninjaone.com", "ninjarmm.com", "datto.com", "connectwise.com", "jamfcloud.com", "jamf.com", "kandji.io",
        "crowdstrike.com", "sentinelone.net", "bitdefender.com", "eset.com", "malwarebytes.com",
        "splunk.com", "splunkcloud.com", "elastic.co", "ibm.com", "citrix.com", "teamviewer.com", "anydesk.com",
        // Everyday consumer & developer ecosystem
        "signal.org", "spotify.com", "scdn.co", "netflix.com", "youtube.com", "youtu.be",
        "wikipedia.org", "stackoverflow.com", "stackexchange.com", "reddit.com", "linkedin.com", "zoom.com",
        "npmjs.com", "maven.org", "gradle.org", "packagist.org", "rubygems.org",
        "terraform.io", "hashicorp.com", "pulumi.com", "postman.com", "mongodb.com", "mongodb.net", "redis.io", "supabase.com",
    ];

    /// <summary>
    /// Shared-hosting/CDN wildcard roots where arbitrary subdomains are user-registrable.
    /// Subdomains under these roots are NEVER trusted/protected infrastructure (an attacker can
    /// register malicious.workers.dev, evil.vercel.app, ...): only benign-looking deployment
    /// names are exempted from DGA / DNS-tunnel heuristics so an attacker cannot hide random
    /// exfil labels under them, while community flags, Bloom matches and auto-pruning still apply.
    /// </summary>
    private static readonly HashSet<string> SharedHostingDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "workers.dev", "pages.dev", "vercel.app", "netlify.app", "r2.dev",
        "azurewebsites.net", "fly.dev", "supabase.co", "railway.app", "render.com",
    };

    // Exact first-party/vendor-owned hosts on shared-hosting roots that are safe to treat as
    // protected infrastructure. Arbitrary sibling subdomains remain untrusted.
    private static readonly HashSet<string> ProtectedSharedHostingHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "app.vercel.app", "render.com", "www.render.com",
    };

    private static readonly string[] ProtectedIpv6Prefixes =
    [
        "::1", "fe80:", "fc", "fd", "::ffff:127.", "::ffff:10.", "::ffff:192.168.",
        "2606:4700:", "2803:f800:", "2400:cb00:", "2405:b500:", "2405:8100:", "2a06:98c0:",
        "2001:4860:", "2a00:1450:", "2607:f8b0:", "2404:6800:",
        "2001:b28:", "2001:67c:4e8:", "2a0a:f280:",
        "2a02:26f0:", "2600:1400:", "2a04:4e40:", "2a04:4e42:", "2603:10", "2620:1ec:", "2001:4c28:",
    ];

    public static bool IsProtectedInfrastructureIndicator(string? rawIndicator)
    {
        var s = (rawIndicator ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(s)) return true;

        var candidate = s.StartsWith("ioc:ip:", StringComparison.Ordinal)
            ? s["ioc:ip:".Length..].Split('/')[0].Trim('[', ']')
            : s;

        if (IPAddress.TryParse(candidate, out var ip))
        {
            return IPAddress.IsLoopback(ip) || IsPrivateIp(ip) || IsKnownLegitimateServiceIp(ip);
        }

        var host = ExtractDomain(s);
        if (!string.IsNullOrWhiteSpace(host))
        {
            if (ProtectedSharedHostingHosts.Contains(host))
            {
                return true;
            }

            foreach (var dom in ProtectedDomains)
            {
                if (string.Equals(host, dom, StringComparison.Ordinal) ||
                    host.EndsWith("." + dom, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// True only for benign-looking shared-hosting deployments (e.g. hyphenated preview names),
    /// used to avoid DGA/DNS-tunnel false positives. This is NOT a trust decision: it must never
    /// be used to suppress community flags, Bloom matches, or blocking.
    /// </summary>
    private static bool IsHeuristicExemptSharedHostingHost(string host)
    {
        foreach (var root in SharedHostingDomains)
        {
            if (string.Equals(host, root, StringComparison.Ordinal) ||
                host.EndsWith("." + root, StringComparison.Ordinal))
            {
                return IsBenignSharedHostingSubdomain(host, root);
            }
        }

        return false;
    }

    private static bool IsBenignSharedHostingSubdomain(string host, string root)
    {
        if (string.Equals(host, root, StringComparison.Ordinal))
        {
            return true;
        }

        var subdomain = host[..^(root.Length + 1)];
        if (subdomain.Length == 0 || subdomain.Contains("xn--", StringComparison.Ordinal))
        {
            return false;
        }

        // Descriptive deployment names (e.g. "my-site-<id>.pages.dev") stay zero-FP; random
        // high-entropy labels without a descriptive hyphen are treated as exfil/DGA candidates.
        foreach (var label in subdomain.Split('.'))
        {
            if (label.Length == 0 || label.Length > 63)
            {
                return false;
            }

            if (label.Contains('-', StringComparison.Ordinal))
            {
                continue;
            }

            var looksRandom = label.Length >= 24 &&
                              (label.All(ch => Uri.IsHexDigit(ch) && ShannonEntropy(label) >= 3.0) ||
                               (label.Length >= 32 && ShannonEntropy(label) >= 4.0));
            if (looksRandom)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsKnownLegitimateServiceIp(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length == 16)
        {
            var ipStr = ip.ToString().ToLowerInvariant();
            foreach (var pfx in ProtectedIpv6Prefixes)
            {
                if (ipStr == pfx || ipStr.StartsWith(pfx, StringComparison.Ordinal)) return true;
            }
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
        }

        if (b.Length != 4) return false;
        // Telegram Messenger DCs (AS62041 / AS59930)
        if (b[0] == 149 && b[1] == 154 && b[2] >= 160 && b[2] <= 175) return true;
        if (b[0] == 91 && b[1] == 108 && ((b[2] >= 4 && b[2] <= 23) || (b[2] >= 56 && b[2] <= 59))) return true;
        if (b[0] == 95 && b[1] == 161 && b[2] >= 64 && b[2] <= 79) return true;
        // Cloudflare & public DNS
        if ((b[0] == 1 && (b[1] == 1 || b[1] == 0) && b[2] == 1) || (b[0] == 9 && b[1] == 9 && b[2] == 9)) return true;
        if (b[0] == 104 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 172 && b[1] >= 64 && b[1] <= 71) return true;
        if (b[0] == 162 && (b[1] == 158 || b[1] == 159)) return true;
        if (b[0] == 198 && b[1] == 41 && b[2] >= 128) return true;
        // Apple Inc. (17.0.0.0/8)
        if (b[0] == 17) return true;
        // Microsoft / Azure / Windows Update core ranges
        if (b[0] == 13 && b[1] >= 64 && b[1] <= 95) return true;
        if (b[0] == 20) return true;
        if (b[0] == 40 && b[1] >= 64 && b[1] <= 127) return true;
        if (b[0] == 52 && b[1] >= 96 && b[1] <= 111) return true;
        if (b[0] == 131 && b[1] == 107) return true;
        if (b[0] == 204 && b[1] == 79 && b[2] == 197) return true;
        // Akamai CDN (Microsoft / Apple / Linux mirrors)
        if (b[0] == 23 && ((b[1] >= 32 && b[1] <= 63) || (b[1] >= 192 && b[1] <= 223))) return true;
        if (b[0] == 92 && (b[1] == 122 || b[1] == 123)) return true;
        if (b[0] == 104 && b[1] >= 64 && b[1] <= 127) return true;
        // Fastly CDN (GitHub / PyPI / npm / RubyGems)
        if (b[0] == 151 && b[1] == 101) return true;
        // Google DNS & core services
        if (b[0] == 8 && b[1] == 8 && (b[2] == 8 || b[2] == 4)) return true;
        if (b[0] == 142 && (b[1] == 250 || b[1] == 251)) return true;
        if (b[0] == 172 && b[1] == 217) return true;
        if (b[0] == 216 && b[1] == 58 && b[2] >= 192 && b[2] <= 223) return true;
        // GitHub
        if (b[0] == 140 && b[1] == 82 && b[2] >= 112 && b[2] <= 127) return true;
        if (b[0] == 185 && b[1] == 199 && b[2] >= 108 && b[2] <= 111) return true;
        // Akamai CDN
        if (b[0] == 2 && b[1] >= 16 && b[1] <= 23) return true;
        if (b[0] == 23 && ((b[1] <= 95) || (b[1] >= 192 && b[1] <= 223))) return true;
        if (b[0] == 104 && b[1] >= 64 && b[1] <= 127) return true;
        // Google / YouTube
        if (b[0] == 8 && b[1] == 8 && (b[2] == 8 || b[2] == 4)) return true;
        if (b[0] == 142 && (b[1] == 250 || b[1] == 251)) return true;
        if (b[0] == 172 && b[1] == 217) return true;
        if (b[0] == 216 && b[1] == 58 && b[2] >= 192 && b[2] <= 223) return true;
        // Fastly, GitHub, Microsoft Azure, CloudFront
        if (b[0] == 151 && b[1] == 101) return true;
        if (b[0] == 140 && b[1] == 82 && b[2] >= 112 && b[2] <= 127) return true;
        if (b[0] == 185 && b[1] == 199 && b[2] >= 108 && b[2] <= 111) return true;
        if (b[0] == 13 && b[1] >= 64 && b[1] <= 95) return true;
        if (b[0] == 20 && b[1] <= 127) return true;
        if (b[0] == 40 && b[1] >= 64 && b[1] <= 127) return true;
        if (b[0] == 52 && b[1] >= 96 && b[1] <= 111) return true;
        if (b[0] == 13 && (b[1] == 32 || b[1] == 33)) return true;
        if (b[0] == 99 && b[1] == 84) return true;
        return false;
    }

    private static bool IsPrivateIp(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (b.Length != 4)
        {
            return false;
        }

        return b[0] == 10
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254);
    }

    private static double ShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0;
        }

        var counts = new Dictionary<char, int>();
        foreach (var ch in input)
        {
            counts[ch] = counts.TryGetValue(ch, out var c) ? c + 1 : 1;
        }

        double entropy = 0;
        var len = (double)input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
