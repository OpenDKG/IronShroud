// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Dkg;
using Xunit;

namespace Ironshroud.Contracts.Tests;

public sealed class MembridgeClientTests
{
    [Fact]
    public void Rejects_non_loopback_or_non_http_uris_and_empty_tokens()
    {
        Assert.Throws<ArgumentException>(() => new MembridgeClient(new Uri("https://example.com:47192"), "tok"));
        Assert.Throws<ArgumentException>(() => new MembridgeClient(new Uri("https://127.0.0.1:47192"), "tok"));
        Assert.Throws<ArgumentException>(() => new MembridgeClient(new Uri("http://127.0.0.1:47192"), "  "));
    }

    [Fact]
    public async Task Calls_health_remember_find_and_job_with_bearer_token()
    {
        var handler = new StubHandler();
        handler.EnqueueJson(new { version = "1.0.0", nodeConfigured = false, workerEnabled = true });
        handler.EnqueueJson(new { id = "mb_01", visibility = "local", contentHash = "abc", createdAt = "2026-12-03T00:00:00Z" });
        handler.EnqueueJson(new { items = new[] { new { id = "mb_01", title = "Blocked shell", source = "local" } }, rulesStatus = "fresh", total = 1 });
        handler.EnqueueJson(new { jobId = "job_1", memoryId = "mb_01", operation = "share", status = "blocked", errorCode = "node_unavailable", retryable = true });

        using var http = new HttpClient(handler);
        using var client = new MembridgeClient(new Uri("http://127.0.0.1:47192"), "secret-token", http);

        var health = await client.GetHealthAsync();
        Assert.Equal("1.0.0", health.Version);
        Assert.Equal("Bearer", handler.LastAuthScheme);
        Assert.Equal("secret-token", handler.LastAuthParameter);
        Assert.Equal("/v1/health", handler.LastPath);

        var remembered = await client.RememberAsync(new MembridgeRememberRequest { Title = "Blocked shell" });
        Assert.Equal("mb_01", remembered.Id);
        Assert.Equal("/v1/remember", handler.LastPath);

        var found = await client.FindAsync(new MembridgeFindRequest { Text = "shell", IncludeSnapshots = true });
        Assert.Equal("fresh", found.RulesStatus);
        Assert.Single(found.Items);
        Assert.Equal("/v1/find", handler.LastPath);

        var job = await client.GetJobAsync("job_1");
        Assert.Equal("blocked", job.Status);
        Assert.Equal("node_unavailable", job.ErrorCode);
        Assert.Equal("/v1/jobs/job_1", handler.LastPath);
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Queue<string> _bodies = new();

        public string? LastPath { get; private set; }
        public string? LastAuthScheme { get; private set; }
        public string? LastAuthParameter { get; private set; }

        public void EnqueueJson(object payload) => _bodies.Enqueue(JsonSerializer.Serialize(payload));

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastPath = request.RequestUri?.AbsolutePath;
            LastAuthScheme = request.Headers.Authorization?.Scheme;
            LastAuthParameter = request.Headers.Authorization?.Parameter;
            var body = _bodies.Dequeue();
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
