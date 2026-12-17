// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Privacy;

namespace Ironshroud.Service;

/// <summary>
/// Stores the compiled, validated source rules atomically. The previous file is retained as a
/// rollback copy; malformed files are ignored rather than partially applied.
/// </summary>
public sealed class PrivacyShieldRuleStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _path;

    public PrivacyShieldRuleStore(string? path = null)
    {
        _path = path ?? PrivacyShieldPaths.Resolve("privacy-shield-rules.json");
    }

    public string RulesPath => _path;

    public string PreviousPath => _path + ".previous";

    public IReadOnlyList<PrivacyShieldStoredRule> Load()
    {
        var primary = TryLoadFromPath(_path);
        if (primary.Count > 0)
        {
            return primary;
        }

        // H6: Fall back to the previous verified ruleset snapshot if the primary file is missing
        // or corrupted on restart so Privacy Shield never drops into a 0-rule fail-open state.
        return TryLoadFromPath(PreviousPath);
    }

    private static List<PrivacyShieldStoredRule> TryLoadFromPath(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        try
        {
            // Stream the ruleset instead of reading a ~43 MB string first; the string alone would
            // add roughly 86 MB to the large object heap for the life of the process.
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 64 * 1024,
                FileOptions.SequentialScan);
            var loaded = JsonSerializer.Deserialize<List<PrivacyShieldStoredRule>>(stream, JsonOptions);
            if (loaded is null || loaded.Count == 0)
            {
                return [];
            }

            var sourcePool = new Dictionary<string, string>(StringComparer.Ordinal);
            for (var i = 0; i < loaded.Count; i++)
            {
                var item = loaded[i];
                if (!sourcePool.TryGetValue(item.SourceId, out var pooledSource))
                {
                    pooledSource = item.SourceId;
                    sourcePool[pooledSource] = pooledSource;
                }
                else if (!ReferenceEquals(item.SourceId, pooledSource))
                {
                    loaded[i] = item with { SourceId = pooledSource };
                }
            }

            return loaded;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    public bool Save(IReadOnlyList<PrivacyShieldStoredRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        try
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new InvalidOperationException("Privacy Shield rules path has no directory.");
            Directory.CreateDirectory(directory);

            var temporary = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            using (var stream = new FileStream(
                       temporary,
                       FileMode.Create,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 64 * 1024))
            {
                JsonSerializer.Serialize(stream, rules, JsonOptions);
            }

            ServiceFiles.SetOwnerOnly(temporary);

            if (File.Exists(_path))
            {
                File.Copy(_path, PreviousPath, overwrite: true);
                ServiceFiles.SetOwnerOnly(PreviousPath);
            }

            File.Move(temporary, _path, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }
}
