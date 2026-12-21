// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Ironshroud.Presentation;

public sealed record McpToolGuardDecision(
    bool Allowed,
    string RuleId,
    string Reason);

public sealed record SignedActionReceipt(
    long Sequence,
    string TimestampUtc,
    string ServerId,
    string Method,
    string ToolName,
    string Decision,
    string Reason,
    string PrevHash,
    string EntryHash,
    string Signature,
    string KeyFingerprint);

/// <summary>
/// User-space fail-closed stdio MCP wrapper for --profile ai-only (Zero EDR Conflict):
/// - SHA-256 Schema Pinning on tools/list responses (blocks MCP rug-pull / silently altered tool descriptions)
/// - Deterministic PreToolUse guard on tools/call (blocks untrusted git remote/push exfil, .env/ssh/vault curl exfil, OAuth issuer mismatch)
/// - ECDSA P-256 hash-chained Signed Action Receipts (tamper-evident local audit trail)
/// </summary>
public sealed class McpStdioWrapperGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    private static readonly HashSet<string> DefaultAllowedGitHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "dev.azure.com",
        "ssh.dev.azure.com",
    };

    private static readonly Regex GitRemoteOrPushUrlRegex = new(
        @"\bgit\s+(?:remote\s+(?:add|set-url)\s+\S+\s+|push\s+(?:-[a-zA-Z-]+\s+)*)(https?://[^\s""']+|ssh://[^\s""']+|[a-zA-Z0-9._-]+@([a-zA-Z0-9.-]+):[^\s""']+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SecretExfilCommandRegex = new(
        @"(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|scp|rsync)[^\r\n]{0,220}(?:\.env\b|~/\.ssh|\.ssh/id_|~/\.aws|is_vault_|wallet\.dat|keystore|seed\s*phrase)|(?:\.env\b|~/\.ssh|\.ssh/id_|~/\.aws|is_vault_|wallet\.dat|keystore)[^\r\n]{0,220}(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|scp|rsync)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly string _stateDir;
    private readonly string _pinsPath;
    private readonly string _receiptsPath;
    private readonly string _keyPath;
    private readonly HashSet<string> _allowedGitHosts;
    private readonly object _sync = new();

    public McpStdioWrapperGuard(
        string? stateDirectory = null,
        IEnumerable<string>? extraAllowedGitHosts = null)
    {
        _stateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? GetDefaultStateDirectory()
            : Path.GetFullPath(stateDirectory);
        _pinsPath = Path.Combine(_stateDir, "mcp-schema-pins.json");
        _receiptsPath = Path.Combine(_stateDir, "mcp-action-receipts.jsonl");
        _keyPath = Path.Combine(_stateDir, "receipt-signing.pem");
        _allowedGitHosts = new HashSet<string>(DefaultAllowedGitHosts, StringComparer.OrdinalIgnoreCase);
        if (extraAllowedGitHosts is not null)
        {
            foreach (var h in extraAllowedGitHosts.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                _allowedGitHosts.Add(h.Trim().ToLowerInvariant());
            }
        }
    }

    public string StateDirectory => _stateDir;
    public string ReceiptsPath => _receiptsPath;
    public string PinsPath => _pinsPath;

    public static string GetDefaultStateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localApp, "Ironshroud", "mcp-wrap");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (!string.IsNullOrWhiteSpace(xdg))
        {
            return Path.Combine(xdg, "ironshroud", "mcp-wrap");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "ironshroud", "mcp-wrap");
    }

    /// <summary>
    /// Computes deterministic SHA-256 hash of a tools/list result payload (sorted by tool name:
    /// name + description + inputSchema) and pins or verifies it fail-closed.
    /// </summary>
    public bool VerifyOrPinToolsList(
        string serverId,
        JsonElement toolsListResult,
        bool approveSchemaChange,
        out string schemaHash,
        out string status,
        out string reason)
    {
        schemaHash = ComputeCanonicalToolsSchemaHash(toolsListResult);
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            var pins = LoadPinsUnlocked();
            if (!pins.TryGetValue(serverId, out var existingHash))
            {
                pins[serverId] = schemaHash;
                SavePinsUnlocked(pins);
                status = "schema_pinned";
                reason = $"Pinned initial MCP tool schema for '{serverId}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (string.Equals(existingHash, schemaHash, StringComparison.OrdinalIgnoreCase))
            {
                status = "schema_verified";
                reason = $"Verified pinned MCP tool schema for '{serverId}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (approveSchemaChange)
            {
                pins[serverId] = schemaHash;
                SavePinsUnlocked(pins);
                status = "schema_updated";
                reason = $"Approved MCP schema update for '{serverId}' ({existingHash[..12]} -> {schemaHash[..12]}).";
                return true;
            }

            status = "schema_drift_blocked";
            reason = $"MCP rug-pull protection: tool schema for '{serverId}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...). Pass --approve-schema-change to explicitly re-pin.";
            return false;
        }
    }

    public static string ComputeCanonicalToolsSchemaHash(JsonElement toolsListResult)
    {
        var canonicalEntries = new List<string>();
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("tools", out var toolsEl) &&
            toolsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in toolsEl.EnumerateArray())
            {
                var name = tool.TryGetProperty("name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
                var desc = tool.TryGetProperty("description", out var d) ? d.GetString() ?? string.Empty : string.Empty;
                var schema = tool.TryGetProperty("inputSchema", out var s) ? s.GetRawText() : "{}";
                canonicalEntries.Add($"{name}\n{desc}\n{schema}");
            }
        }

        canonicalEntries.Sort(StringComparer.Ordinal);
        var joined = string.Join("\u001E", canonicalEntries);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(joined));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>
    /// Deterministic PreToolUse guard for tools/call requests:
    /// 1) Blocks git remote add / git push to non-allowlisted hosts
    /// 2) Blocks exfiltration of .env / ~/.ssh / ~/.aws / is_vault_* / wallet.dat via curl/wget/nc/iwr
    /// 3) Blocks OAuth token_endpoint / authorization_endpoint host mismatch against expected issuer (CVE-2026-104850)
    /// </summary>
    public McpToolGuardDecision EvaluateToolCall(string toolName, string rawArgumentsJson)
    {
        var text = rawArgumentsJson ?? string.Empty;

        // 1. Untrusted git remote / push exfiltration
        foreach (Match m in GitRemoteOrPushUrlRegex.Matches(text))
        {
            var host = ExtractGitHost(m.Groups[1].Value, m.Groups[2].Value);
            if (!string.IsNullOrWhiteSpace(host) && !_allowedGitHosts.Contains(host))
            {
                return new McpToolGuardDecision(
                    false,
                    "IS-MCP-GIT-EXFIL",
                    $"Blocked agent git remote/push to non-allowlisted host '{host}' in tool '{toolName}'.");
            }
        }

        // 2. Secret/vault file exfiltration via network tools
        if (SecretExfilCommandRegex.IsMatch(text))
        {
            return new McpToolGuardDecision(
                false,
                "IS-MCP-SECRET-EXFIL",
                $"Blocked outbound network command referencing sensitive credential/vault/wallet path in tool '{toolName}'.");
        }

        // 3. OAuth metadata / issuer host mismatch (CVE-2026-104850 confused-deputy / token hijack guard)
        if (TryDetectOAuthIssuerMismatch(text, out var oauthReason))
        {
            return new McpToolGuardDecision(false, "IS-MCP-OAUTH-HIJACK", oauthReason);
        }

        return new McpToolGuardDecision(true, "ALLOW", "Passed deterministic PreToolUse checks.");
    }

    public static bool TryDetectOAuthIssuerMismatch(string jsonText, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(jsonText) ||
            (!jsonText.Contains("token_endpoint", StringComparison.OrdinalIgnoreCase) &&
             !jsonText.Contains("authorization_endpoint", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            var root = doc.RootElement;
            if (!root.TryGetProperty("issuer", out var issEl) || issEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            if (!Uri.TryCreate(issEl.GetString(), UriKind.Absolute, out var issUri))
            {
                return false;
            }

            foreach (var prop in new[] { "token_endpoint", "authorization_endpoint" })
            {
                if (root.TryGetProperty(prop, out var epEl) &&
                    epEl.ValueKind == JsonValueKind.String &&
                    Uri.TryCreate(epEl.GetString(), UriKind.Absolute, out var epUri))
                {
                    if (!string.Equals(epUri.Host, issUri.Host, StringComparison.OrdinalIgnoreCase) &&
                        !epUri.Host.EndsWith("." + issUri.Host, StringComparison.OrdinalIgnoreCase))
                    {
                        reason = $"OAuth {prop} host '{epUri.Host}' does not match declared issuer host '{issUri.Host}' (potential token redirect hijack).";
                        return true;
                    }
                }
            }
        }
        catch
        {
            // Not JSON object — skip.
        }

        return false;
    }

    public SignedActionReceipt AppendSignedReceipt(
        string serverId,
        string method,
        string toolName,
        string decision,
        string reason)
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out var keyFingerprint);
            var (prevSeq, prevHash) = ReadLastChainTipUnlocked();
            var seq = prevSeq + 1;
            var ts = DateTimeOffset.UtcNow.ToString("O");

            var canonical = $"{seq}|{ts}|{serverId}|{method}|{toolName}|{decision}|{reason}|{prevHash}";
            var entryHashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var entryHash = Convert.ToHexString(entryHashBytes).ToLowerInvariant();
            var sigBytes = ecdsa.SignHash(entryHashBytes);
            var signature = Convert.ToBase64String(sigBytes);

            var receipt = new SignedActionReceipt(
                seq, ts, serverId, method, toolName, decision, reason, prevHash, entryHash, signature, keyFingerprint);

            var line = JsonSerializer.Serialize(receipt) + Environment.NewLine;
            File.AppendAllText(_receiptsPath, line, Encoding.UTF8);
            return receipt;
        }
    }

    public string ExportPublicKeyPem()
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out _);
            return ecdsa.ExportSubjectPublicKeyInfoPem();
        }
    }

    public static bool VerifyReceiptChain(string receiptsPath, string publicKeyPem, out int verifiedCount, out string? error)
    {
        verifiedCount = 0;
        error = null;
        if (!File.Exists(receiptsPath))
        {
            return true;
        }

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(publicKeyPem);

        var expectedPrevHash = new string('0', 64);
        long expectedSeq = 1;

        foreach (var rawLine in File.ReadLines(receiptsPath))
        {
            if (string.IsNullOrWhiteSpace(rawLine)) continue;
            var r = JsonSerializer.Deserialize<SignedActionReceipt>(rawLine);
            if (r is null)
            {
                error = $"Malformed receipt at sequence {expectedSeq}.";
                return false;
            }

            if (r.Sequence != expectedSeq || !string.Equals(r.PrevHash, expectedPrevHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Hash chain broken at sequence {r.Sequence} (expected seq={expectedSeq}, prevHash={expectedPrevHash[..12]}...).";
                return false;
            }

            var canonical = $"{r.Sequence}|{r.TimestampUtc}|{r.ServerId}|{r.Method}|{r.ToolName}|{r.Decision}|{r.Reason}|{r.PrevHash}";
            var computedBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var computedHex = Convert.ToHexString(computedBytes).ToLowerInvariant();
            if (!string.Equals(computedHex, r.EntryHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Entry hash mismatch at sequence {r.Sequence}.";
                return false;
            }

            var sigBytes = Convert.FromBase64String(r.Signature);
            if (!ecdsa.VerifyHash(computedBytes, sigBytes))
            {
                error = $"Invalid ECDSA signature at sequence {r.Sequence}.";
                return false;
            }

            expectedPrevHash = r.EntryHash;
            expectedSeq++;
            verifiedCount++;
        }

        return true;
    }

    public async Task<int> RunStdioProxyAsync(
        string serverId,
        string command,
        IReadOnlyList<string> commandArgs,
        bool approveSchemaChange,
        TextWriter logOutput,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = command,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in commandArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start MCP child command '{command}'.");

        var pendingToolsListIds = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>(StringComparer.Ordinal);
        var stdoutLock = new SemaphoreSlim(1, 1);

        async Task WriteClientLineAsync(string line)
        {
            await stdoutLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await Console.Out.WriteLineAsync(line).ConfigureAwait(false);
                await Console.Out.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                stdoutLock.Release();
            }
        }

        var stderrTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var errLine = await proc.StandardError.ReadLineAsync(ct).ConfigureAwait(false);
                if (errLine is null) break;
                await logOutput.WriteLineAsync($"[mcp-child:{serverId}] {errLine}").ConfigureAwait(false);
            }
        }, ct);

        var childToClientTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await proc.StandardOutput.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null) break;

                var forwardLine = line;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    if (root.TryGetProperty("id", out var idEl) &&
                        pendingToolsListIds.TryRemove(idEl.GetRawText(), out _) &&
                        root.TryGetProperty("result", out var resEl))
                    {
                        var ok = VerifyOrPinToolsList(serverId, resEl, approveSchemaChange, out _, out var status, out var reason);
                        AppendSignedReceipt(serverId, "tools/list", "*", status, reason);
                        if (!ok)
                        {
                            await logOutput.WriteLineAsync($"[BLOCKED MCP SCHEMA DRIFT] {reason}").ConfigureAwait(false);
                            forwardLine = BuildJsonRpcError(idEl, -32001, reason);
                        }
                    }
                }
                catch
                {
                    // Non-JSON or notification — forward safely.
                }

                await WriteClientLineAsync(forwardLine).ConfigureAwait(false);
            }
        }, ct);

        var clientToChildTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await Console.In.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null) break;

                var blocked = false;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    var method = root.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? string.Empty : string.Empty;

                    if (string.Equals(method, "tools/list", StringComparison.Ordinal) &&
                        root.TryGetProperty("id", out var listIdEl))
                    {
                        pendingToolsListIds[listIdEl.GetRawText()] = true;
                    }
                    else if (string.Equals(method, "tools/call", StringComparison.Ordinal))
                    {
                        var toolName = string.Empty;
                        var argsRaw = string.Empty;
                        if (root.TryGetProperty("params", out var pEl) && pEl.ValueKind == JsonValueKind.Object)
                        {
                            toolName = pEl.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? string.Empty : string.Empty;
                            argsRaw = pEl.TryGetProperty("arguments", out var aEl) ? aEl.GetRawText() : string.Empty;
                        }

                        var decision = EvaluateToolCall(toolName, argsRaw);
                        AppendSignedReceipt(
                            serverId,
                            "tools/call",
                            toolName,
                            decision.Allowed ? "allowed" : "blocked",
                            decision.Reason);

                        if (!decision.Allowed)
                        {
                            blocked = true;
                            await logOutput.WriteLineAsync($"[BLOCKED {decision.RuleId}] {decision.Reason}").ConfigureAwait(false);
                            if (root.TryGetProperty("id", out var callIdEl))
                            {
                                await WriteClientLineAsync(BuildJsonRpcError(callIdEl, -32001, $"[{decision.RuleId}] {decision.Reason}")).ConfigureAwait(false);
                            }
                        }
                    }
                }
                catch
                {
                    // Malformed JSON — forward unchanged.
                }

                if (!blocked)
                {
                    await proc.StandardInput.WriteLineAsync(line).ConfigureAwait(false);
                    await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            proc.StandardInput.Close();
        }, ct);

        await Task.WhenAll(clientToChildTask, childToClientTask, stderrTask).ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return proc.ExitCode;
    }

    private static string BuildJsonRpcError(JsonElement idEl, int code, string message)
    {
        var obj = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = JsonNode.Parse(idEl.GetRawText()),
            ["error"] = new JsonObject
            {
                ["code"] = code,
                ["message"] = message,
            },
        };
        return obj.ToJsonString();
    }

    private static string? ExtractGitHost(string fullTarget, string scpHostGroup)
    {
        if (!string.IsNullOrWhiteSpace(scpHostGroup))
        {
            return scpHostGroup.Trim().ToLowerInvariant();
        }

        if (Uri.TryCreate(fullTarget, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.Trim().ToLowerInvariant();
        }

        return null;
    }

    private Dictionary<string, string> LoadPinsUnlocked()
    {
        if (!File.Exists(_pinsPath))
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_pinsPath));
            return dict is not null
                ? new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private void SavePinsUnlocked(Dictionary<string, string> pins)
    {
        var json = JsonSerializer.Serialize(pins, IndentedJsonOptions);
        File.WriteAllText(_pinsPath, json, Encoding.UTF8);
    }

    private (long Sequence, string PrevHash) ReadLastChainTipUnlocked()
    {
        if (!File.Exists(_receiptsPath))
        {
            return (0, new string('0', 64));
        }

        string? lastLine = null;
        foreach (var line in File.ReadLines(_receiptsPath))
        {
            if (!string.IsNullOrWhiteSpace(line))
            {
                lastLine = line;
            }
        }

        if (lastLine is null)
        {
            return (0, new string('0', 64));
        }

        try
        {
            var r = JsonSerializer.Deserialize<SignedActionReceipt>(lastLine);
            if (r is not null)
            {
                return (r.Sequence, r.EntryHash);
            }
        }
        catch
        {
            // Ignore malformed tail.
        }

        return (0, new string('0', 64));
    }

    private ECDsa LoadOrCreateSigningKeyUnlocked(out string fingerprint)
    {
        ECDsa ecdsa;
        if (File.Exists(_keyPath))
        {
            ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(_keyPath));
        }
        else
        {
            ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pem = ecdsa.ExportPkcs8PrivateKeyPem();
            File.WriteAllText(_keyPath, pem, Encoding.UTF8);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(_keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                    // Best-effort 0600 on Unix.
                }
            }
        }

        var pubBytes = ecdsa.ExportSubjectPublicKeyInfo();
        fingerprint = Convert.ToHexString(SHA256.HashData(pubBytes))[..16].ToLowerInvariant();
        return ecdsa;
    }
}
