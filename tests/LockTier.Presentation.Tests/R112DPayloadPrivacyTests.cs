// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DPayloadPrivacyTests
{
    [Fact]
    public async Task R112D_05_pre_execution_payload_redacts_entity_and_bounds_all_fields()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            var hugeSurface = new string('s', 5000);
            var ev = new NormalizedBehaviorEvent(
                EntityId: @"C:\Users\alice\Documents\secret-plan.txt",
                Surface: hugeSurface,
                AppFamily: "mcp-fs",
                ParentClass: "ai_agent",
                Text: @"powershell -c ""C:\Users\bob\repo\x.ps1"" token=sk-proj-0123456789abcdefghijklmnop alice@example.com",
                Domain: "example.test",
                McpSchemaPinned: true);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                ev,
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.NotNull(result);
            var request = Assert.Single(server.Requests);
            Assert.True(request.Body.Length <= 4096, $"Payload grew to {request.Body.Length} chars.");
            Assert.DoesNotContain("alice", request.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("bob", request.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("secret-plan", request.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sk-proj", request.Body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"C:\Users", request.Body, StringComparison.OrdinalIgnoreCase);

            using var doc = JsonDocument.Parse(request.Body);
            var rootEl = doc.RootElement;
            Assert.Equal(JsonValueKind.Object, rootEl.ValueKind);
            var properties = rootEl.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
            Assert.Equal(["canonicalText", "deltaT", "entityId", "features"], properties);

            var entityId = rootEl.GetProperty("entityId").GetString();
            Assert.NotNull(entityId);
            Assert.InRange(entityId!.Length, 1, 96);
            Assert.DoesNotContain("\\", entityId, StringComparison.Ordinal);
            Assert.DoesNotContain("/", entityId, StringComparison.Ordinal);
            Assert.DoesNotContain("@", entityId, StringComparison.Ordinal);
            Assert.DoesNotContain(" ", entityId, StringComparison.Ordinal);

            var canonicalText = rootEl.GetProperty("canonicalText").GetString();
            Assert.NotNull(canonicalText);
            Assert.InRange(canonicalText!.Length, 1, 800);
            Assert.DoesNotContain(new string('s', 64), canonicalText, StringComparison.Ordinal);

            var features = rootEl.GetProperty("features");
            Assert.Equal(JsonValueKind.Array, features.ValueKind);
            Assert.Equal(32, features.GetArrayLength());
            foreach (var feature in features.EnumerateArray())
            {
                Assert.Equal(JsonValueKind.Number, feature.ValueKind);
                var value = feature.GetSingle();
                Assert.True(float.IsFinite(value));
                Assert.InRange(value, 0f, 1f);
            }

            Assert.Equal(JsonValueKind.Number, rootEl.GetProperty("deltaT").ValueKind);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void R112D_05_reset_entity_payload_uses_same_opaque_entity_id()
    {
        using var doc = JsonDocument.Parse(NeuralGuardClient.BuildResetEntityPayloadJson(@"C:\Users\alice\session"));
        var raw = doc.RootElement.GetProperty("entityId").GetString();
        Assert.NotNull(raw);
        Assert.Equal(NeuralGuardClient.BuildOpaqueEntityId(@"C:\Users\alice\session"), raw);
        Assert.DoesNotContain("alice", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Users", raw, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(raw, NeuralGuardClient.BuildOpaqueEntityId(@"C:\Users\alice\session"));
    }

    [Fact]
    public async Task R112D_05_entity_id_is_opaque_and_stable_across_warm_calls()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            var evA = R112DTestSupport.NewEvent() with { EntityId = "mcp-session:fs" };
            var evB = R112DTestSupport.NewEvent() with { EntityId = "mcp-session:github" };

            await NeuralGuardClient.TryScoreViaRunningSidecarAsync(evA, timeoutMs: 500, descriptorPath: descriptorPath);
            await NeuralGuardClient.TryScoreViaRunningSidecarAsync(evA, timeoutMs: 500, descriptorPath: descriptorPath);
            await NeuralGuardClient.TryScoreViaRunningSidecarAsync(evB, timeoutMs: 500, descriptorPath: descriptorPath);

            Assert.Equal(3, server.Requests.Count);
            var ids = server.Requests
                .Select(r =>
                {
                    using var doc = JsonDocument.Parse(r.Body);
                    return doc.RootElement.GetProperty("entityId").GetString();
                })
                .ToArray();

            Assert.Equal(ids[0], ids[1]);
            Assert.NotEqual(ids[0], ids[2]);
            Assert.DoesNotContain("mcp-session", ids[0], StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("github", ids[2]!, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
