// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Setup;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class SetupPayloadIntegrityHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r88-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static byte[] MinimalPe()
    {
        var bytes = new byte[0x200];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        BitConverter.TryWriteBytes(bytes.AsSpan(0x3C, 4), 0x80);
        bytes[0x80] = (byte)'P';
        bytes[0x81] = (byte)'E';
        return bytes;
    }

    private static string Hex(byte[] content) =>
        Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

    private sealed record PayloadFixture(string Root, string Desktop, string Service, Dictionary<string, string> Hashes);

    private PayloadFixture CreatePayload()
    {
        var root = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "payload")).FullName;
        var desktop = Path.Combine(root, "LockTier.Desktop.exe");
        var service = Path.Combine(root, "LockTier.Service.exe");
        var deps = Path.Combine(root, "Deps.dll");
        var license = Path.Combine(root, "licenses", "LICENSE");
        Directory.CreateDirectory(Path.GetDirectoryName(license)!);

        var pe = MinimalPe();
        var depsBytes = Encoding.UTF8.GetBytes("dependency-bytes");
        var licenseBytes = Encoding.UTF8.GetBytes("license-text");
        File.WriteAllBytes(desktop, pe);
        File.WriteAllBytes(service, pe);
        File.WriteAllBytes(deps, depsBytes);
        File.WriteAllBytes(license, licenseBytes);

        return new PayloadFixture(
            root,
            desktop,
            service,
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["LockTier.Desktop.exe"] = Hex(pe),
                ["LockTier.Service.exe"] = Hex(pe),
                ["Deps.dll"] = Hex(depsBytes),
                ["licenses/LICENSE"] = Hex(licenseBytes),
            });
    }

    private static MemoryStream Manifest(Dictionary<string, string> hashes) =>
        new(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hashes)));

    private static (bool Ok, string Error, List<string> Reports) Verify(
        PayloadFixture fixture,
        Stream? manifest,
        bool hasEmbeddedArchive)
    {
        var reports = new List<string>();
        var ok = SetupInstaller.VerifyExtractedPayloadIntegrityCore(
            fixture.Root,
            fixture.Desktop,
            fixture.Service,
            manifest,
            hasEmbeddedArchive,
            reports.Add,
            out var error);
        return (ok, error, reports);
    }

    [Fact]
    public void Verifies_every_extracted_file_against_the_embedded_manifest()
    {
        var fixture = CreatePayload();
        using var manifest = Manifest(fixture.Hashes);
        var result = Verify(fixture, manifest, hasEmbeddedArchive: true);

        Assert.True(result.Ok, result.Error);
        Assert.Contains(result.Reports, line => line.Contains("Verified embedded SHA-256 integrity manifest (4 file(s))", StringComparison.Ordinal));
    }

    [Fact]
    public void Fails_closed_when_embedded_archive_has_no_manifest()
    {
        var fixture = CreatePayload();
        var result = Verify(fixture, manifest: null, hasEmbeddedArchive: true);

        Assert.False(result.Ok);
        Assert.Contains("manifest is missing", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void Development_fallback_without_embedded_archive_still_checks_pe_headers()
    {
        var fixture = CreatePayload();
        Assert.True(Verify(fixture, manifest: null, hasEmbeddedArchive: false).Ok);

        File.WriteAllText(fixture.Service, "not a PE file");
        var invalid = Verify(fixture, manifest: null, hasEmbeddedArchive: false);
        Assert.False(invalid.Ok);
        Assert.Contains("corrupted or not a valid Windows executable", invalid.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_tampered_missing_unlisted_and_malformed_manifest_entries()
    {
        var fixture = CreatePayload();

        // Tampered bytes after verification/extraction.
        File.WriteAllBytes(Path.Combine(fixture.Root, "Deps.dll"), Encoding.UTF8.GetBytes("tampered-deps"));
        using (var manifest = Manifest(fixture.Hashes))
        {
            var tampered = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(tampered.Ok);
            Assert.Contains("SHA-256 mismatch for 'Deps.dll'", tampered.Error, StringComparison.Ordinal);
        }

        // Restore content and remove a manifest-listed file.
        File.WriteAllBytes(Path.Combine(fixture.Root, "Deps.dll"), Encoding.UTF8.GetBytes("dependency-bytes"));
        File.Delete(Path.Combine(fixture.Root, "licenses", "LICENSE"));
        using (var manifest = Manifest(fixture.Hashes))
        {
            var missing = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(missing.Ok);
            Assert.Contains("missing expected file 'licenses/LICENSE'", missing.Error, StringComparison.Ordinal);
        }

        // Restore and add an unexpected file to the extraction directory.
        File.WriteAllBytes(Path.Combine(fixture.Root, "licenses", "LICENSE"), Encoding.UTF8.GetBytes("license-text"));
        File.WriteAllBytes(Path.Combine(fixture.Root, "extra.exe"), MinimalPe());
        using (var manifest = Manifest(fixture.Hashes))
        {
            var unexpected = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(unexpected.Ok);
            Assert.Contains("unexpected file 'extra.exe'", unexpected.Error, StringComparison.Ordinal);
        }

        File.Delete(Path.Combine(fixture.Root, "extra.exe"));

        var badHex = new Dictionary<string, string>(fixture.Hashes) { ["Deps.dll"] = "not-a-sha256" };
        using (var manifest = Manifest(badHex))
        {
            var malformed = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(malformed.Ok);
            Assert.Contains("malformed manifest entry", malformed.Error, StringComparison.Ordinal);
        }

        var traversal = new Dictionary<string, string>(fixture.Hashes) { ["../escape.dll"] = fixture.Hashes["Deps.dll"] };
        using (var manifest = Manifest(traversal))
        {
            var escaped = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(escaped.Ok);
            Assert.Contains("malformed manifest entry", escaped.Error, StringComparison.Ordinal);
        }

        File.WriteAllText(Path.Combine(fixture.Root, "payload-sha256.json"), "{}");
        using (var manifest = Manifest(fixture.Hashes))
        {
            var planted = Verify(fixture, manifest, hasEmbeddedArchive: true);
            Assert.False(planted.Ok);
            Assert.Contains("unexpected payload-sha256.json", planted.Error, StringComparison.Ordinal);
        }
    }
}
