using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Catalog.OpenMetadata;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Options;
using Autheris.Extensions.Tests.TestSupport;
using Autheris.Modules.OpenMetadata;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Modules.OpenMetadata.Tests;

/// <summary>EXT-16: the webhook path applies the full sync's database-collision rejection.</summary>
[Trait("Category", "Security")]
public sealed class OpenMetadataWebhookCollisionTests
{
    private const string Secret = "webhook-secret-123";

    private static OpenMetadataTable Table(string db) => new()
    {
        Id = Guid.NewGuid(),
        Name = "customers",
        FullyQualifiedName = $"svc.{db}.public.customers",
        Columns = [new OpenMetadataColumn { Name = "id", DataType = "INT" }]
    };

    [Fact]
    public async Task TableOfAnotherDatabaseWithTheSameIdentity_IsNotMergedByTheWebhook()
    {
        var db1 = Table("db1");
        var db2 = Table("db2");
        var client = new StubOpenMetadataClient { Tables = [db1, db2] };
        var metadataRepo = new InMemoryTableMetadataRepository();
        var epochRepo = new InMemoryPolicyEpochRepository();

        var options = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions { DefaultTenantId = "default-tenant", Enabled = true, WebhookSecret = Secret }
        };
        var service = new OpenMetadataSyncService(
            client, metadataRepo, new RecordingConsentRepository(), epochRepo,
            Options.Create(options), NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: new InMemoryClusterStateProvider());

        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var payload = $"{{\"id\":\"{Guid.NewGuid()}\",\"timestamp\":{nowMs},\"eventType\":\"entityUpdated\",\"entityType\":\"table\",\"entityFullyQualifiedName\":\"{db2.FullyQualifiedName}\"}}";

        var result = await service.HandleVerifiedAsync(payload);

        result.ShouldBe(OpenMetadataWebhookOutcome.Processed);
        metadataRepo.UpsertCalls.ShouldBe(0);
        epochRepo.IncrementCalls.ShouldBe(0);
    }

    [Fact]
    public async Task TableWebhookBurst_UsesCachedSiblingIndexWithinTtl_AndRefreshesAfterExpiry()
    {
        var db1Customers = Table("db1");
        var db1Orders = new OpenMetadataTable
        {
            Id = Guid.NewGuid(),
            Name = "orders",
            FullyQualifiedName = "svc.db1.public.orders",
            Columns = [new OpenMetadataColumn { Name = "id", DataType = "INT" }]
        };
        var db2Customers = Table("db2");

        var client = new CountingOpenMetadataClient { Tables = [db1Customers, db1Orders] };
        var metadataRepo = new InMemoryTableMetadataRepository();
        var epochRepo = new InMemoryPolicyEpochRepository();
        var clock = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-01T12:00:00Z"));

        var options = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions { DefaultTenantId = "default-tenant", Enabled = true, WebhookSecret = Secret }
        };
        var service = new OpenMetadataSyncService(
            client, metadataRepo, new RecordingConsentRepository(), epochRepo,
            Options.Create(options), NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: new InMemoryClusterStateProvider(clock),
            timeProvider: clock);

        string Payload(string fqn)
        {
            var ts = clock.GetUtcNow().ToUnixTimeMilliseconds();
            return $"{{\"id\":\"{Guid.NewGuid()}\",\"timestamp\":{ts},\"eventType\":\"entityUpdated\",\"entityType\":\"table\",\"entityFullyQualifiedName\":\"{fqn}\"}}";
        }

        // First burst of webhooks: sibling catalog is listed only once and reused within TTL.
        (await service.HandleVerifiedAsync(Payload(db1Customers.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        (await service.HandleVerifiedAsync(Payload(db1Orders.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        (await service.HandleVerifiedAsync(Payload(db1Customers.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        client.GetTablesCalls.ShouldBe(1);
        metadataRepo.UpsertCalls.ShouldBe(3);

        // Even within TTL, a newly arriving conflicting database table is rejected immediately against the cached index.
        client.Tables = [db1Customers, db1Orders, db2Customers];
        (await service.HandleVerifiedAsync(Payload(db2Customers.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        client.GetTablesCalls.ShouldBe(1);
        metadataRepo.UpsertCalls.ShouldBe(3);

        // Advancing past the 60s TTL refreshes the sibling index on the next table webhook.
        clock.Advance(TimeSpan.FromSeconds(61));
        (await service.HandleVerifiedAsync(Payload(db1Orders.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        client.GetTablesCalls.ShouldBe(2);
    }

    [Fact]
    public async Task ScopedServicesSharingMemoryCache_ReuseSiblingIndexAcrossWebhookRequests()
    {
        var db1Customers = Table("db1");
        var client = new CountingOpenMetadataClient { Tables = [db1Customers] };
        var metadataRepo = new InMemoryTableMetadataRepository();
        var epochRepo = new InMemoryPolicyEpochRepository();
        var clusterState = new InMemoryClusterStateProvider();
        var options = Options.Create(new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions { DefaultTenantId = "default-tenant", Enabled = true, WebhookSecret = Secret }
        });
        using var memoryCache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions
        {
            SizeLimit = 64 * 1024 * 1024
        });

        string Payload(string fqn) =>
            $"{{\"id\":\"{Guid.NewGuid()}\",\"timestamp\":{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()},\"eventType\":\"entityUpdated\",\"entityType\":\"table\",\"entityFullyQualifiedName\":\"{fqn}\"}}";

        var service1 = new OpenMetadataSyncService(
            client, metadataRepo, new RecordingConsentRepository(), epochRepo,
            options, NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: clusterState, memoryCache: memoryCache);
        var service2 = new OpenMetadataSyncService(
            client, metadataRepo, new RecordingConsentRepository(), epochRepo,
            options, NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: clusterState, memoryCache: memoryCache);

        (await service1.HandleVerifiedAsync(Payload(db1Customers.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);
        (await service2.HandleVerifiedAsync(Payload(db1Customers.FullyQualifiedName))).ShouldBe(OpenMetadataWebhookOutcome.Processed);

        client.GetTablesCalls.ShouldBe(1);
    }

    private sealed class CountingOpenMetadataClient : IOpenMetadataClient
    {
        private readonly StubOpenMetadataClient _inner = new();
        public int GetTablesCalls { get; private set; }

        public IReadOnlyList<OpenMetadataTable> Tables
        {
            get => _inner.Tables;
            set => _inner.Tables = value;
        }

        public Task<IReadOnlyList<OpenMetadataTable>> GetTablesAsync(string? service = null, CancellationToken ct = default)
        {
            GetTablesCalls++;
            return _inner.GetTablesAsync(service, ct);
        }

        public Task<OpenMetadataTable?> GetTableByFqnAsync(string fqn, CancellationToken ct = default) =>
            _inner.GetTableByFqnAsync(fqn, ct);

        public Task<IReadOnlyList<OpenMetadataPolicy>> GetPoliciesAsync(CancellationToken ct = default) =>
            _inner.GetPoliciesAsync(ct);

        public Task<IReadOnlyList<OpenMetadataRole>> GetRolesAsync(CancellationToken ct = default) =>
            _inner.GetRolesAsync(ct);

        public Task<IReadOnlyList<OpenMetadataTeam>> GetTeamsAsync(CancellationToken ct = default) =>
            _inner.GetTeamsAsync(ct);

        public Task<IReadOnlyList<OpenMetadataUser>> GetUsersAsync(CancellationToken ct = default) =>
            _inner.GetUsersAsync(ct);
    }

    private sealed class FakeTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
