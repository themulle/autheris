namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Issues #1717 and #1718: the opt-in sync flags <c>updateDisplayNames</c> and <c>deactivateOrphaned</c>.</summary>
public sealed class DbtSyncOptInTests
{
    private static GatewayOptions BuildOptions()
    {
        var sources = new SqlDataSourceOptions();
        sources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        return new GatewayOptions { Dbt = new DbtOptions { CreateMissingTables = true }, DataSources = sources };
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo, InMemoryAuditWriter Audit) CreateHarness(
        InMemoryAuditWriter? auditWriter,
        params TableMetadata[] seeded)
    {
        var repo = new InMemoryTableMetadataRepository(seeded);
        var audit = auditWriter ?? new InMemoryAuditWriter();
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            null,
            Options.Create(BuildOptions()),
            null,
            null,
            null,
            null,
            null,
            null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            new InMemoryAuditLogRepository(),
            audit);
        return (service, repo, audit);
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo, InMemoryAuditWriter Audit) CreateHarness(
        params TableMetadata[] seeded) => CreateHarness(null, seeded);

    private static TableMetadata Seed(
        string tableName,
        string? dbtUniqueId,
        string displayName,
        string domain = "warehouse",
        string? ownerTenantId = "warehouse")
    {
        var tableId = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, "erp", tableName),
            OwnerTenantId = ownerTenantId,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSql",
                SourceName = domain,
                SchemaName = "erp",
                TableName = tableName,
                DisplayName = displayName,
                Description = "existing",
                DbtUniqueId = dbtUniqueId,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "email", DataType = "varchar" }
            ]
        };
    }

    private static DbtGovernanceImportCaller Caller(
        bool isClusterAdmin = false,
        bool updateDisplayNames = false,
        bool deactivateOrphaned = false) =>
        new(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false),
            new TenantId("warehouse"),
            IsClusterAdmin: isClusterAdmin,
            UpdateDisplayNames: updateDisplayNames,
            DeactivateOrphaned: deactivateOrphaned);

    private static MemoryStream Manifest(params string[] sourceNames) =>
        new(JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            nodes = new Dictionary<string, object?>(),
            sources = sourceNames.ToDictionary(n => $"source.pkg.erp.{n}", n => (object?)Source(n))
        }));

    private static Dictionary<string, object?> Source(string name) => new()
    {
        ["name"] = name,
        ["database"] = "warehouse",
        ["schema"] = "erp",
        ["description"] = "from dbt",
        ["tags"] = Array.Empty<string>(),
        ["meta"] = new { },
        ["columns"] = new Dictionary<string, object>
        {
            ["email"] = new { name = "email", data_type = "varchar", tags = Array.Empty<string>(), meta = new { } }
        }
    };

    private static TableIdentifier Id(string table, string domain = "warehouse") => new(domain, "erp", table);

    // ------------------------------------------------------------------ updateDisplayNames (#1717)

    [Fact]
    public async Task UpdateDisplayNames_HandSetName_IsReplacedByNodeName()
    {
        var (service, repo, _) = CreateHarness(Seed("tabc100108", "source.pkg.erp.tabc100108", "abc100"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(updateDisplayNames: true));

        result.Success.ShouldBeTrue();
        repo.Peek(Id("tabc100108"))!.Table.DisplayName.ShouldBe("tabc100108");
        result.RenamedCount.ShouldBe(1);
        result.Renamed.ShouldHaveSingleItem().ShouldBe(new DbtSyncRenamedItem("warehouse.erp.tabc100108", "abc100", "tabc100108"));
    }

    [Fact]
    public async Task UpdateDisplayNames_EmptyName_IsFilledAndReported()
    {
        var (service, repo, _) = CreateHarness(Seed("orders", "source.pkg.erp.orders", string.Empty));

        var result = await service.IngestManifestStreamAsync(Manifest("orders"), Caller(updateDisplayNames: true));

        repo.Peek(Id("orders"))!.Table.DisplayName.ShouldBe("orders");
        result.Renamed.ShouldHaveSingleItem().ShouldBe(new DbtSyncRenamedItem("warehouse.erp.orders", string.Empty, "orders"));
    }

    [Fact]
    public async Task UpdateDisplayNames_NameAlreadyEqualsNode_IsNotReported()
    {
        var (service, repo, _) = CreateHarness(Seed("orders", "source.pkg.erp.orders", "orders"));

        var result = await service.IngestManifestStreamAsync(Manifest("orders"), Caller(updateDisplayNames: true));

        result.RenamedCount.ShouldBe(0);
        repo.Peek(Id("orders"))!.Table.DisplayName.ShouldBe("orders");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UpdateDisplayNames_EntryOwnedByOtherTenant_IsNotRenamed()
    {
        var (service, repo, _) = CreateHarness(Seed("tabc100108", "source.pkg.erp.tabc100108", "Company 108", ownerTenantId: "finance"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(updateDisplayNames: true));

        result.RenamedCount.ShouldBe(0);
        repo.Peek(Id("tabc100108"))!.Table.DisplayName.ShouldBe("Company 108");

        var adminResult = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(isClusterAdmin: true, updateDisplayNames: true));
        adminResult.RenamedCount.ShouldBe(1);
        repo.Peek(Id("tabc100108"))!.Table.DisplayName.ShouldBe("tabc100108");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UpdateDisplayNames_DryRun_ReportsWithoutWriting()
    {
        var (service, repo, _) = CreateHarness(Seed("tabc100108", "source.pkg.erp.tabc100108", "abc100"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(updateDisplayNames: true), dryRun: true);

        result.Renamed.ShouldHaveSingleItem().NewDisplayName.ShouldBe("tabc100108");
        repo.UpsertCalls.ShouldBe(0);
        repo.Peek(Id("tabc100108"))!.Table.DisplayName.ShouldBe("abc100");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WithoutFlags_HandSetNameKeptAndOrphanStaysActive()
    {
        var (service, repo, audit) = CreateHarness(
            Seed("tabc100108", "source.pkg.erp.tabc100108", "Company 108"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller());

        result.RenamedCount.ShouldBe(0);
        result.OrphanedCount.ShouldBe(1);
        result.DeactivatedCount.ShouldBe(0);
        result.Deactivated.ShouldBeEmpty();
        repo.Peek(Id("tabc100108"))!.Table.DisplayName.ShouldBe("Company 108");
        repo.Peek(Id("tabc100999"))!.Table.IsActive.ShouldBeTrue();
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.DbtOrphanDeactivated);
    }

    // ------------------------------------------------------------------ deactivateOrphaned (#1718)

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_Entry_IsNoLongerActiveOrListed()
    {
        var (service, repo, _) = CreateHarness(
            Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true));

        result.Success.ShouldBeTrue();
        result.OrphanedCount.ShouldBe(1);
        result.DeactivatedCount.ShouldBe(1);
        result.Deactivated.ShouldHaveSingleItem().ShouldBe(new DbtSyncOrphanedItem("warehouse.erp.tabc100999", "source.pkg.erp.tabc100999"));
        result.DeactivatedTruncated.ShouldBeFalse();

        ITableMetadataRepository reader = repo;
        (await reader.GetActiveTableIdentifierAsync(Id("tabc100999"))).ShouldBeNull();
        (await reader.GetActiveTableIdentifierAsync(Id("tabc100108"))).ShouldBe(Id("tabc100108"));
        var page = await reader.QueryTablesAsync(new CatalogTableQuery(IncludeInactive: false, Limit: CatalogTableQuery.MaxLimit));
        page.Items.Select(i => i.Identifier).ShouldBe([Id("tabc100108")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_OnlyIsActiveChanges_GovernanceRetained()
    {
        var orphan = Seed("tabc100999", "source.pkg.erp.tabc100999", "Company 999");
        var (service, repo, _) = CreateHarness(Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"), orphan);

        await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true));

        var stored = repo.Peek(Id("tabc100999"))!;
        stored.Table.ShouldBe(orphan.Table with { IsActive = false });
        stored.OwnerTenantId.ShouldBe(orphan.OwnerTenantId);
        stored.Columns.Select(c => c.Id).ShouldBe(orphan.Columns.Select(c => c.Id));
        repo.UpsertedTables.Where(t => t.Identifier == Id("tabc100999")).ShouldAllBe(t => !t.Table.IsActive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_EntryOfOtherTenant_IsNotDeactivated()
    {
        var (service, repo, audit) = CreateHarness(
            Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999", domain: "finance", ownerTenantId: "finance"),
            Seed("tabc100777", "source.pkg.erp.tabc100777", "tabc100777", ownerTenantId: "finance"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true));

        result.DeactivatedCount.ShouldBe(0);
        result.Deactivated.ShouldBeEmpty();
        repo.Peek(Id("tabc100999", "finance"))!.Table.IsActive.ShouldBeTrue();
        repo.Peek(Id("tabc100777"))!.Table.IsActive.ShouldBeTrue();
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.DbtOrphanDeactivated);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_DryRun_ReportsWithoutWritingOrAuditing()
    {
        var (service, repo, audit) = CreateHarness(
            Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999"));

        var result = await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true), dryRun: true);

        result.Deactivated.ShouldHaveSingleItem().Table.ShouldBe("warehouse.erp.tabc100999");
        result.DeactivatedCount.ShouldBe(1);
        repo.UpsertCalls.ShouldBe(0);
        repo.Peek(Id("tabc100999"))!.Table.IsActive.ShouldBeTrue();
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.DbtOrphanDeactivated);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_WritesOneAuditRecordPerEntry()
    {
        var (service, _, audit) = CreateHarness(
            Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"),
            Seed("tabc100998", "source.pkg.erp.tabc100998", "tabc100998"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999"));

        await service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true));

        var records = audit.Entries.Where(e => e.EventType == AuditEventTypes.DbtOrphanDeactivated).ToList();
        records.Select(e => e.TargetTable).Order().ShouldBe(["warehouse.erp.tabc100998", "warehouse.erp.tabc100999"]);
        records.ShouldAllBe(e => e.ActorSid == new Sid("S-1-5-21-TEST") && e.Decision == AuditDecisions.Allow && e.TenantId == new TenantId("warehouse"));
        records[0].DetailsJson!.ShouldContain("source.pkg.erp.tabc10099");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeactivateOrphaned_AuditFailure_LeavesEntryActive()
    {
        var (service, repo, _) = CreateHarness(
            new InMemoryAuditWriter(new InvalidOperationException("audit store down")),
            Seed("tabc100108", "source.pkg.erp.tabc100108", "tabc100108"),
            Seed("tabc100999", "source.pkg.erp.tabc100999", "tabc100999"));

        await Should.ThrowAsync<InvalidOperationException>(
            () => service.IngestManifestStreamAsync(Manifest("tabc100108"), Caller(deactivateOrphaned: true)));

        repo.Peek(Id("tabc100999"))!.Table.IsActive.ShouldBeTrue();
    }

    // ------------------------------------------------------------------ endpoint

    private static DefaultHttpContext HttpCtx(string query)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "u-admin"),
            new(ClaimTypes.Role, "ClusterAdmin"),
            new(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"),
            new("tenant_id", "warehouse")
        };
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")) };
        ctx.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        ctx.Request.QueryString = new QueryString(query);
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        ctx.Response.Body = new MemoryStream();
        ctx.Features.Set(new AuditContext());
        return ctx;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("?updateDisplayNames=maybe")]
    [InlineData("?updateDisplayNames=")]
    [InlineData("?updateDisplayNames=true&updateDisplayNames=false")]
    [InlineData("?deactivateOrphaned=1")]
    [InlineData("?deactivateOrphaned=")]
    [InlineData("?deactivateOrphaned=yes&dryRun=true")]
    public async Task Endpoint_OptInFlags_InvalidValue_Returns400AndServiceNotCalled(string query)
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx(query);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        recording.Calls.ShouldBe(0);
        ctx.Response.Body.Position = 0;
        new StreamReader(ctx.Response.Body).ReadToEnd().ShouldContain("\"code\":\"INVALID_QUERY\"");
    }

    [Fact]
    public async Task Endpoint_OptInFlags_ArePassedToTheSyncAndAudited()
    {
        var recording = new RecordingSyncService
        {
            NextResult = new DbtSyncResult(true, 1, 0, 0, [])
            {
                RenamedCount = 2,
                DeactivatedCount = 3
            }
        };
        var ctx = HttpCtx("?updateDisplayNames=true&deactivateOrphaned=True&dryRun=true");

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        recording.LastCaller!.UpdateDisplayNames.ShouldBeTrue();
        recording.LastCaller.DeactivateOrphaned.ShouldBeTrue();
        recording.LastDryRun.ShouldBeTrue();
        var details = ctx.Features.Get<AuditContext>()!.AdditionalDetails;
        details["update_display_names"].ShouldBe(true);
        details["deactivate_orphaned"].ShouldBe(true);
        details["renamed_count"].ShouldBe(2);
        details["deactivated_count"].ShouldBe(3);
    }

    [Fact]
    public async Task Endpoint_OptInFlags_DefaultToFalse()
    {
        var recording = new RecordingSyncService();
        var ctx = HttpCtx(string.Empty);

        var result = await DbtEndpoints.HandleSyncAsync(ctx, new ModuleRequestContext(), recording);
        await result.ExecuteAsync(ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        recording.LastCaller!.UpdateDisplayNames.ShouldBeFalse();
        recording.LastCaller.DeactivateOrphaned.ShouldBeFalse();
        var details = ctx.Features.Get<AuditContext>()!.AdditionalDetails;
        details["update_display_names"].ShouldBe(false);
        details["deactivate_orphaned"].ShouldBe(false);
    }

    private sealed class RecordingSyncService : IDbtMetadataIngestionService
    {
        public int Calls { get; private set; }
        public DbtGovernanceImportCaller? LastCaller { get; private set; }
        public bool LastDryRun { get; private set; }
        public DbtSyncResult NextResult { get; init; } = new(true, 0, 0, 0, []);

        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default)
        {
            Calls++;
            LastCaller = caller;
            LastDryRun = dryRun;
            return Task.FromResult(NextResult);
        }

        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
