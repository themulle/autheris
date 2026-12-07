using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products.Sync;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

[Trait("Category", "Security")]
public sealed class ProductSyncWebhookSecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly byte[] SecretA = Encoding.UTF8.GetBytes("secret-of-tenant-a");

    private sealed class CountingSecrets : IKeyVaultSecretProvider
    {
        public List<string> Requested { get; } = [];

        public byte[] GetSecretBytes(string secretRef)
        {
            Requested.Add(secretRef);
            return secretRef == ProductSyncWebhookService.SecretRef(TenantA) ? (byte[])SecretA.Clone() : throw new KeyNotFoundException();
        }
    }

    private sealed class NullAudit : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
    private readonly CountingSecrets _secrets = new();
    private readonly ProductSyncWebhookService _service;

    public ProductSyncWebhookSecurityTests() =>
        _service = new ProductSyncWebhookService(_secrets, new InMemoryClusterStateProvider(_time), new NullAudit(), _time);

    private DefaultHttpContext Delivery(string signature, params (string Name, string Value)[] extraHeaders)
    {
        var body = Encoding.UTF8.GetBytes("""{"after":"0123456789abcdef"}""");
        var ctx = new DefaultHttpContext();
        ctx.Request.Body = new MemoryStream(body);
        ctx.Request.ContentLength = body.Length;
        ctx.Request.ContentType = "application/json";
        ctx.Request.Headers["X-Autheris-Timestamp"] = _time.GetUtcNow().ToUnixTimeSeconds().ToString();
        ctx.Request.Headers["X-Autheris-Delivery"] = "d-1";
        ctx.Request.Headers["X-Autheris-Signature-256"] = signature;
        foreach (var (name, value) in extraHeaders)
        {
            ctx.Request.Headers[name] = value;
        }

        return ctx;
    }

    private static int Status(IResult r) => ((IStatusCodeHttpResult)r).StatusCode!.Value;

    [Fact]
    public async Task UnknownTenantAndBadSignature_IdenticalResponse()
    {
        // SEC-1625-11: an unknown tenant and a bad signature of a known tenant cannot be told apart
        var bad = "sha256=" + new string('0', 64);

        var unknown = await ProductEndpoints.WebhookAsync("no-such-tenant", Delivery(bad), _service);
        var badSignature = await ProductEndpoints.WebhookAsync(TenantA.Value, Delivery(bad), _service);

        Status(unknown).ShouldBe(Status(badSignature));
        Status(unknown).ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    public async Task InvalidTenantRoute_Is401BeforeSecretLookup()
    {
        // SEC-1625-11: the route tenant is validated through TenantId before any secret name is built. An invalid route answers the same 401 as
        // a bad signature (stricter than a distinguishable 400: it leaks nothing about tenant syntax).
        var bad = "sha256=" + new string('0', 64);

        foreach (var route in new[] { "_platform", "bad tenant!", "../x", new string('a', 65) })
        {
            Status(await ProductEndpoints.WebhookAsync(route, Delivery(bad), _service)).ShouldBe(StatusCodes.Status401Unauthorized);
        }

        _secrets.Requested.ShouldBeEmpty();
    }

    [Fact]
    public async Task HeaderTenant_IsIgnored()
    {
        // SEC-1625-11: the webhook is anonymous; a tenant header never selects the secret or the tenant
        var bad = "sha256=" + new string('0', 64);

        await ProductEndpoints.WebhookAsync(TenantA.Value, Delivery(bad, ("X-Tenant-ID", "tenant-b")), _service);

        _secrets.Requested.ShouldAllBe(r => r == ProductSyncWebhookService.SecretRef(TenantA));
    }
}
