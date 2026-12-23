// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Enforcement;

/// <summary>What to do with a process-creation event seen for an agent session.</summary>
public enum ProcessSpawnVerdict
{
    Allow,
    Record,
    Block,
}

/// <summary>A verdict plus the human-readable reason recorded with it.</summary>
public sealed record ProcessSpawnDecision(ProcessSpawnVerdict Verdict, string Reason);

/// <summary>One process-creation observation (fed later from ETW/WMI by the service).</summary>
public sealed record ProcessSpawnEvent(
    int ProcessId,
    int ParentProcessId,
    string ImagePath,
    string ParentImagePath,
    DateTimeOffset At);

/// <summary>
/// F-19 part B: decides what an agent child process means before the service records or stops it.
/// The policy is pure and testable; the ETW/WMI subscription and the optional termination live in
/// the service layer. A download/staging executable spawned by an agent is blocked; anything else
/// an agent spawns is recorded; unrelated children are ignored.
/// </summary>
public static class AgentProcessSpawnPolicy
{
    private static readonly string[] AgentNames =
    [
        "opencode", "openchamber", "claude", "codex", "hermes", "cursor", "windsurf",
        "gemini", "cline", "copilot", "deepseek", "zcode",
    ];

    private static readonly string[] StagingRoots =
    [
        "\\downloads\\",
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
    ];

    private static readonly string[] RiskyBinaries =
    [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe",
        "python.exe", "node.exe", "reg.exe", "sc.exe", "schtasks.exe", "wmic.exe",
    ];

    private static readonly string[] ExecutableExtensions =
    [
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".com", ".pif",
    ];

    /// <summary>
    /// Dedicated web/CMS/application server processes that must not spawn interactive shells,
    /// recon tools, or staging executables (ARTEX / Agentic Offensive Framework webshell defense).
    /// Includes IIS Express; generic node/dotnet/python dev runtimes remain excluded
    /// to prevent dev-workflow FPs (npm, Cursor, Claude Code, Vite legitimately spawn shells).
    /// </summary>
    private static readonly string[] WebServerParents =
    [
        "w3wp.exe", "w3wp",
        "nginx.exe", "nginx",
        "httpd.exe", "httpd",
        "apache2", "apache2.exe",
        "caddy.exe", "caddy", "iisexpress.exe", "iisexpress",
        "php.exe", "php", "php-fpm", "php-cgi.exe", "php-cgi",
        "tomcat.exe", "tomcat", "tomcat9.exe", "tomcat10.exe",
        "uvicorn", "gunicorn",
    ];

    private static readonly string[] WebServerShellOrReconChildren =
    [
        "cmd.exe", "cmd",
        "powershell.exe", "powershell", "pwsh.exe", "pwsh",
        "sh", "bash", "zsh", "dash", "ash",
        "conhost.exe", "conhost", "rundll32.exe", "rundll32", "svchost.exe", "svchost",
        "whoami.exe", "whoami",
        "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe",
        "curl.exe", "curl", "wget.exe", "wget",
        "certutil.exe", "bitsadmin.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "nc", "ncat", "socat",
    ];

    /// <summary>
    /// R37: Extensionless interpreter / LOLBin child names (and versioned spellings such as
    /// python3.11, php8.2, ruby3.2) that Unix webshells use as indirect brokers. Non-Node
    /// webserver parents block Windows executable extensions, so these names must be matched
    /// explicitly or nginx/php-fpm/apache2/caddy can spawn them with an Allow verdict.
    /// </summary>
    private static readonly string[] WebServerShellOrReconChildPrefixes =
    [
        "python", "perl", "ruby", "node", "nodejs", "php", "lua", "awk", "gawk", "mawk",
        "busybox", "expect", "base64", "openssl",
    ];

    /// <summary>
    /// Evaluates one spawn. <paramref name="allowlist"/> holds exact image paths the operator has
    /// approved; those always pass.
    /// </summary>
    public static ProcessSpawnDecision Evaluate(
        ProcessSpawnEvent spawn,
        IReadOnlyCollection<string>? allowlist = null,
        bool parentInAgentLineage = false)
    {
        ArgumentNullException.ThrowIfNull(spawn);

        var image = Normalize(spawn.ImagePath);
        if (image.Length == 0)
        {
            return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "no image path");
        }

        if (allowlist is not null)
        {
            foreach (var allowed in allowlist)
            {
                if (string.Equals(Normalize(allowed), image, StringComparison.OrdinalIgnoreCase))
                {
                    return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "allowlisted image");
                }
            }
        }

        var parent = Normalize(spawn.ParentImagePath);
        var directAgentParent = parent.Length > 0 && IsAgent(parent);
        var fromAgent = directAgentParent || parentInAgentLineage;
        var staging = IsStaging(image);
        var executable = HasExecutableExtension(image);
        var name = FileName(image);

        if (parent.Length > 0 &&
            IsWebServerParent(parent) &&
            (IsWebServerShellOrReconChild(name) ||
             (executable && (staging || !IsNodeRuntimeParent(parent)))))
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Block,
                "ARTEX/AOF webshell guard: web server spawned a shell, recon, staging, broker, or arbitrary executable");
        }

        if (fromAgent && staging && executable)
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Block,
                "agent spawned an executable from a download or staging folder");
        }

        if (fromAgent)
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "agent process spawned a child process");
        }

        if (staging && executable)
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "executable started from a download or staging folder");
        }

        if (Array.Exists(RiskyBinaries, binary => string.Equals(binary, name, StringComparison.OrdinalIgnoreCase)))
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "risky binary started outside an agent session");
        }

        return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "not agent-related");
    }

    /// <summary>
    /// True when <paramref name="path"/> names an AI coding agent executable (used by the
    /// process-spawn monitor to remember agent descendants across multi-hop chains).
    /// </summary>
    public static bool IsAgentImage(string? path)
    {
        var normalized = Normalize(path);
        return normalized.Length > 0 && IsAgent(normalized);
    }

    private static bool IsAgent(string parent)
    {
        var name = FileName(parent);
        foreach (var agent in AgentNames)
        {
            if (name.Contains(agent, StringComparison.OrdinalIgnoreCase) ||
                parent.Contains("\\" + agent + "\\", StringComparison.OrdinalIgnoreCase) ||
                parent.Contains("/" + agent + "/", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStaging(string image) =>
        Array.Exists(StagingRoots, root => image.Contains(root, StringComparison.OrdinalIgnoreCase));

    private static bool HasExecutableExtension(string image) =>
        Array.Exists(ExecutableExtensions, extension => image.EndsWith(extension, StringComparison.OrdinalIgnoreCase));

    private static bool IsWebServerParent(string parent)
    {
        var parentName = FileName(parent);
        return Array.Exists(WebServerParents, server => string.Equals(server, parentName, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsWebServerShellOrReconChild(string childName) =>
        Array.Exists(WebServerShellOrReconChildren, child => string.Equals(child, childName, StringComparison.OrdinalIgnoreCase)) ||
        Array.Exists(WebServerShellOrReconChildPrefixes, prefix => childName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

    private static bool IsNodeRuntimeParent(string parent)
    {
        var parentName = FileName(parent);
        return string.Equals(parentName, "node.exe", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(parentName, "node", StringComparison.OrdinalIgnoreCase);
    }

    private static string FileName(string path)
    {
        var index = path.LastIndexOfAny(['\\', '/']);
        return index < 0 ? path : path[(index + 1)..];
    }

    private static string Normalize(string? path)
    {
        var raw = (path ?? string.Empty).Trim().Trim('"', '\'');
        if (raw.Length == 0)
        {
            return string.Empty;
        }

        raw = StripExtendedPrefix(raw.Replace('/', '\\'));
        var resolved = TryResolveRealPath(raw) ?? raw;
        resolved = StripExtendedPrefix(resolved.Replace('/', '\\'));

        var isUnc = resolved.StartsWith(@"\\", StringComparison.Ordinal);
        var body = isUnc ? resolved[2..] : resolved;
        var driveEnd = !isUnc && body.Length >= 2 && char.IsAsciiLetter(body[0]) && body[1] == ':' ? 1 : 0;
        var parts = body.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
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

            if (!(driveEnd == 1 && index == 0))
            {
                // Win32 strips trailing dots/spaces per component, and NTFS streams ("::$DATA",
                // ":stream") alias the same file; both must not hide a staging path or extension.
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
        return isUnc ? @"\\" + joined : joined;
    }

    private static string StripExtendedPrefix(string value)
    {
        if (value.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + value[8..];
        }

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal) || value.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return value[4..];
        }

        return value;
    }

    private static string? TryResolveRealPath(string raw)
    {
        try
        {
            var full = Path.GetFullPath(raw);
            var resolvedAncestors = ResolveAncestorLinks(full);

            if (File.Exists(full))
            {
                var file = new FileInfo(raw);
                var target = file.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? resolvedAncestors;
            }

            if (Directory.Exists(full))
            {
                var directory = new DirectoryInfo(raw);
                var target = directory.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? resolvedAncestors;
            }

            var parent = Path.GetDirectoryName(full);
            var name = Path.GetFileName(full);
            if (!string.IsNullOrEmpty(parent) && !string.IsNullOrEmpty(name) && Directory.Exists(parent))
            {
                return resolvedAncestors;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        return null;
    }

    /// <summary>
    /// Resolves junction/symlink reparse points on every directory component of an absolute path,
    /// not only when the leaf file is missing or itself a symlink.
    /// </summary>
    private static string ResolveAncestorLinks(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            return fullPath;
        }

        var relative = fullPath[root.Length..];
        var parts = relative.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        for (var index = 0; index < parts.Length; index++)
        {
            var next = Path.Combine(current, parts[index]);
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
}
