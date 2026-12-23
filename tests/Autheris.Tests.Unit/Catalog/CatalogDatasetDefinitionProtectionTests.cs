namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Tests.Unit.Governance.Classification;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>A definition that would remove a classified or masked column is refused unless the request acknowledges it; the removal is audited.</summary>
[Trait("Category", "Security")]
public sealed class CatalogDatasetDefinitionProtectionTests
{
    private static readonly Guid TableGuid = Guid.NewGuid();
    private static readonly Guid MailId = Guid.NewGuid();
    private static readonly Guid CityId = Guid.NewGuid();

    private sealed class Repo(TableMetadata stored) : ITableMetadataRepository
    {
        public TableMetadata Stored { get; private set; } = stored;
        public int UpsertCalls { get; private set; }
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult<TableMetadata?>(Stored);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([Stored]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            UpsertCalls++;
            Stored = metadata;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class Audit : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }

    private static TableMetadata StoredTable() => new()
    {
        Identifier = new TableIdentifier("sales", "public", "customers"),
        Table = new Table { Id = TableGuid, SourceName = "sales", SchemaName = "public", TableName = "customers", DisplayName = "customers", SourceType = "PostgreSql" },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), TableId = TableGuid, ColumnName = "id", DataType = "int" },
            new TableColumn { Id = MailId, TableId = TableGuid, ColumnName = "contact_info", DataType = "varchar" },
            new TableColumn { Id = CityId, TableId = TableGuid, ColumnName = "city", DataType = "varchar" }
        ]
    };

    private static DefaultHttpContext Context(IClassificationRepository? classifications)
    {
        var context = new DefaultHttpContext();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "admin")], "TestAuth"));
        var services = new ServiceCollection();
        if (classifications is not null)
        {
            services.AddSingleton(classifications);
        }

        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    private static IOptions<GatewayOptions> Options() => Microsoft.Extensions.Options.Options.Create(new GatewayOptions
    {
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["sales"] = new() { Provider = "PostgreSql" } },
            Allowlist = ["sales"]
        }
    });

    private static CatalogDatasetDefinitionRequest Request(bool acknowledge, params string[] columns) =>
        new(1, "sales", "table", columns.Select(c => new CatalogDatasetDefinitionColumn(c, "varchar(20)")).ToList()) { AcknowledgeProtectionRemoval = acknowledge };

    private static IClassificationRepository LocalClassification(string code)
    {
        var store = new TestInMemoryClassificationStore();
        store.ColumnClassifications.Add(new ColumnClassification
        {
            Scope = ClassificationScopes.Local, TableColumnId = MailId.ToString(), Code = code, Source = "ADMIN"
        });
        return store;
    }

    [Fact]
    public async Task Put_RefusesToRemoveAColumnWithALocalClassification_AndChangesNothing()
    {
        var repo = new Repo(StoredTable());
        var audit = new Audit();

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            "sales.public.customers", Request(false, "id", "city", "mail_addr"), repo, audit, Options(), Context(LocalClassification("PII")), CancellationToken.None);

        var problem = result.ShouldBeOfType<ProblemHttpResult>();
        problem.StatusCode.ShouldBe(StatusCodes.Status409Conflict);
        problem.ProblemDetails.Detail!.ShouldContain("contact_info");
        repo.UpsertCalls.ShouldBe(0);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Put_RefusesToRemoveAColumnWithAMaskOverride()
    {
        var stored = StoredTable() with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["contact_info"] = new MaskingRule { TableColumnId = MailId, RuleType = "NULLIFY" } }
        };
        var repo = new Repo(stored);

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            "sales.public.customers", Request(false, "id", "city"), repo, new Audit(), Options(), Context(null), CancellationToken.None);

        result.ShouldBeOfType<ProblemHttpResult>().StatusCode.ShouldBe(StatusCodes.Status409Conflict);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Put_AllowsTheRemovalOfUnprotectedColumns_AndOfPublicOnes()
    {
        var repo = new Repo(StoredTable());

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            "sales.public.customers", Request(false, "id", "contact_info"), repo, new Audit(), Options(), Context(LocalClassification("PUBLIC")), CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status200OK);
        repo.UpsertCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Put_WithTheAcknowledgement_RemovesTheColumnAndRecordsTheRemovedProtection()
    {
        var repo = new Repo(StoredTable());
        var audit = new Audit();

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            "sales.public.customers", Request(true, "id", "city"), repo, audit, Options(), Context(LocalClassification("PII")), CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status200OK);
        repo.UpsertCalls.ShouldBe(1);
        using var details = JsonDocument.Parse(audit.Entries.Single().DetailsJson!);
        var removed = details.RootElement.GetProperty("removedProtections").EnumerateArray().Single();
        removed.GetProperty("Column").GetString().ShouldBe("contact_info");
        removed.GetProperty("Classifications").EnumerateArray().Select(e => e.GetString()).ShouldBe(["PII"]);
    }

    [Fact]
    public async Task Put_RequestsTheWriteWithTheDefinitionIntent()
    {
        var repo = new Repo(StoredTable());

        await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            "sales.public.customers", Request(false, "id", "contact_info", "city"), repo, new Audit(), Options(), Context(null), CancellationToken.None);

        repo.Stored.ReplaceColumns.ShouldBeTrue();
        repo.Stored.WriteIntent.Mode.ShouldBe(CatalogWriteMode.PreserveGovernance);
        repo.Stored.WriteIntent.IncomingOwnsRouting.ShouldBeTrue();
    }
}
