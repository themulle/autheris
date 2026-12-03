using Autheris.Application.Catalog.OpenMetadata;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Extensions.Tests.TestSupport;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;

namespace Autheris.Modules.OpenMetadata.Tests;

[Trait("Category", "Security")]
public sealed class OpenMetadataWebhookCrossTenantTests
{
    private const string Secret = "webhook-cross-tenant-secret-123";

    private static OpenMetadataTable OmTable(string fqn = "svc_a.db_a.public.customers") => new()
    {
        Id = Guid.NewGuid(),
        Name = "customers",
        FullyQualifiedName = fqn,
        Service = new OpenMetadataEntityReference { Name = "svc_a" },
        Database = new OpenMetadataEntityReference { Name = "db_a" },
        DatabaseSchema = new OpenMetadataEntityReference { Name = "public" },
        Columns = [new OpenMetadataColumn { Name = "id", DataType = "INT" }, new OpenMetadataColumn { Name = "email", DataType = "VARCHAR" }]
    };

    private static string BuildPayload(string fqn) =>
        $"{{\"id\":\"{Guid.NewGuid()}\",\"timestamp\":{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()},\"eventType\":\"entityUpdated\",\"entityType\":\"table\",\"entityFullyQualifiedName\":\"{fqn}\"}}";

    [Fact]
    public async Task Webhook_TableOwnedByAnotherTenant_IsRejectedAndDoesNotUpsert()
    {
        var table = OmTable();
        var client = new StubOpenMetadataClient { Tables = [table] };

        var existingId = new TableIdentifier("shared_domain", "public", "customers");
        var existingMeta = new TableMetadata
        {
            Identifier = existingId,
            OwnerTenantId = "tenant-b",
            Table = new Table
            {
                SourceName = "shared_domain",
                SchemaName = "public",
                TableName = "customers",
                Description = "Tenant B original description",
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "INT" }]
        };

        var metadataRepo = new InMemoryTableMetadataRepository(existingMeta);
        var epochRepo = new InMemoryPolicyEpochRepository();

        var options = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions
            {
                Enabled = true,
                WebhookSecret = Secret,
                DefaultTenantId = "tenant-a",
                ServiceDatabaseToDomainMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "shared_domain"
                },
                ServiceDatabaseToTenantMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "tenant-a"
                }
            }
        };

        var service = new OpenMetadataSyncService(
            client,
            metadataRepo,
            new RecordingConsentRepository(),
            epochRepo,
            Options.Create(options),
            NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: new InMemoryClusterStateProvider());

        var outcome = await service.HandleVerifiedAsync(BuildPayload(table.FullyQualifiedName));

        outcome.ShouldBe(OpenMetadataWebhookOutcome.Rejected);
        metadataRepo.UpsertCalls.ShouldBe(0);
        epochRepo.IncrementCalls.ShouldBe(0);

        var stored = metadataRepo.Peek(existingId);
        stored.ShouldNotBeNull();
        stored.OwnerTenantId.ShouldBe("tenant-b");
        stored.Table.Description.ShouldBe("Tenant B original description");
        stored.Columns.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Webhook_TableOwnedBySameTenant_IsProcessedAndUpserts()
    {
        var table = OmTable();
        var client = new StubOpenMetadataClient { Tables = [table] };

        var existingId = new TableIdentifier("shared_domain", "public", "customers");
        var existingMeta = new TableMetadata
        {
            Identifier = existingId,
            OwnerTenantId = "tenant-a",
            Table = new Table
            {
                SourceName = "shared_domain",
                SchemaName = "public",
                TableName = "customers",
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "INT" }]
        };

        var metadataRepo = new InMemoryTableMetadataRepository(existingMeta);
        var epochRepo = new InMemoryPolicyEpochRepository();

        var options = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions
            {
                Enabled = true,
                WebhookSecret = Secret,
                DefaultTenantId = "tenant-a",
                ServiceDatabaseToDomainMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "shared_domain"
                },
                ServiceDatabaseToTenantMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "tenant-a"
                }
            }
        };

        var service = new OpenMetadataSyncService(
            client,
            metadataRepo,
            new RecordingConsentRepository(),
            epochRepo,
            Options.Create(options),
            NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: new InMemoryClusterStateProvider());

        var outcome = await service.HandleVerifiedAsync(BuildPayload(table.FullyQualifiedName));

        outcome.ShouldBe(OpenMetadataWebhookOutcome.Processed);
        metadataRepo.UpsertCalls.ShouldBe(1);
        epochRepo.IncrementCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Webhook_TableOwnedByTenantDifferingOnlyByCase_IsRejectedAndDoesNotUpsert()
    {
        var table = OmTable();
        var client = new StubOpenMetadataClient { Tables = [table] };

        var existingId = new TableIdentifier("shared_domain", "public", "customers");
        var existingMeta = new TableMetadata
        {
            Identifier = existingId,
            OwnerTenantId = "acme",
            Table = new Table
            {
                SourceName = "shared_domain",
                SchemaName = "public",
                TableName = "customers",
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "INT" }]
        };

        var metadataRepo = new InMemoryTableMetadataRepository(existingMeta);
        var epochRepo = new InMemoryPolicyEpochRepository();

        var options = new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacKeyId = "test-hmac-key" },
            OpenMetadata = new OpenMetadataOptions
            {
                Enabled = true,
                WebhookSecret = Secret,
                DefaultTenantId = "Acme",
                ServiceDatabaseToDomainMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "shared_domain"
                },
                ServiceDatabaseToTenantMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["svc_a.db_a"] = "Acme"
                }
            }
        };

        var service = new OpenMetadataSyncService(
            client,
            metadataRepo,
            new RecordingConsentRepository(),
            epochRepo,
            Options.Create(options),
            NullLogger<OpenMetadataSyncService>.Instance,
            clusterState: new InMemoryClusterStateProvider());

        var outcome = await service.HandleVerifiedAsync(BuildPayload(table.FullyQualifiedName));

        outcome.ShouldBe(OpenMetadataWebhookOutcome.Rejected);
        metadataRepo.UpsertCalls.ShouldBe(0);
        epochRepo.IncrementCalls.ShouldBe(0);
    }

    [Fact]
    public void SyncConsentKey_PreservesCaseDistinctionForOpaqueGranteeSids()
    {
        var table = new TableIdentifier("sales", "public", "orders");
        var tenant = new TenantId("Acme");

        var upperOpaque = OpenMetadataSyncService.SyncConsentKey.From(new Consent
        {
            Id = Guid.NewGuid(),
            TenantId = tenant,
            TableIdentifier = table,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("opaque-User-AbC"),
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow,
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        });

        var lowerOpaque = OpenMetadataSyncService.SyncConsentKey.From(new Consent
        {
            Id = Guid.NewGuid(),
            TenantId = tenant,
            TableIdentifier = table,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("opaque-user-abc"),
            Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow,
            ValidTo = DateTimeOffset.UtcNow.AddDays(1)
        });

        upperOpaque.ShouldNotBe(lowerOpaque);
    }
}
