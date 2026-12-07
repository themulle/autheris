using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for the rank-aware column classification store (<c>IColumnClassificationStore</c>) on PostgreSQL and SQL Server.</summary>
public abstract class ColumnClassificationPrecedenceContract : IAsyncLifetime
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

    protected GovernanceTestStore Store { get; private set; } = null!;

    protected abstract Task<GovernanceTestStore> CreateStoreAsync();

    public async Task InitializeAsync() => Store = await CreateStoreAsync().ConfigureAwait(false);

    public async Task DisposeAsync()
    {
        if (Store is not null)
        {
            await Store.DisposeAsync().ConfigureAwait(false);
        }
    }

    private IColumnClassificationStore Columns => Store.Services.GetRequiredService<IColumnClassificationStore>();

    private IClassificationRepository Classifications => Store.Services.GetRequiredService<IClassificationRepository>();

    private IGovernanceDomainRepository Domains => Store.Services.GetRequiredService<IGovernanceDomainRepository>();

    private async Task<(string ColumnId, Guid TableId, TableIdentifier Table)> SeedColumnAsync(string column = "email")
    {
        var id = new TableIdentifier("crm", "public", "prec_" + Guid.NewGuid().ToString("N")[..10]);
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { Id = Guid.NewGuid(), SourceType = "sql", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = id.TableName, IsActive = true },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = column, DataType = "TEXT" }]
        });
        var meta = (await Store.TableMetadata.GetTableMetadataAsync(id))!;
        return (meta.Columns.Single().Id.ToString(), meta.Table.Id, id);
    }

    private ColumnClassificationWrite Write(
        string columnId,
        string source,
        string[]? add = null,
        string[]? remove = null,
        ProtectionEdit? protection = null,
        string? scope = null,
        bool tenantless = false,
        bool ownOnly = false) =>
        new(
            tenantless ? (TenantId?)null : Store.TenantA,
            scope ?? Store.TenantA.Value,
            columnId,
            source,
            source == ClassificationSource.Ingestion ? "system:test-sync" : "steward",
            null,
            add ?? [],
            remove ?? [],
            protection,
            ownOnly,
            DryRun: false,
            T0);

    private static ProtectionEdit Prot(ProtectionClass cls, string? mask = null) => new(cls, mask);

    private async Task ExecAsync(string sqlPg, string sqlSs)
    {
        if (Store.IsSqlServer)
        {
            await using var conn = new SqlConnection(Store.ConnectionString);
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sqlSs;
            await cmd.ExecuteNonQueryAsync();
        }
        else
        {
            await using var conn = new NpgsqlConnection(Store.ConnectionString);
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sqlPg;
            await cmd.ExecuteNonQueryAsync();
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Manual_ReplacesIngestionRow_AndRecordsPreviousSource()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        (await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, add: ["PII"], protection: Prot(ProtectionClass.Internal)))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);

        var result = await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII")));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        result.Before.Codes.ShouldContain(c => c.Code == "PII" && c.Source == ClassificationSource.Ingestion);
        result.Before.Protection!.Source.ShouldBe(ClassificationSource.Ingestion);
        result.After.Codes.ShouldContain(c => c.Code == "PII" && c.Source == ClassificationSource.Admin);
        result.After.Protection!.Source.ShouldBe(ClassificationSource.Admin);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Ingestion_NeverOverwritesManualRow()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Owner, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII")));
        var epoch = await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA);

        var skipped = await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, add: ["FINANCIAL"], remove: ["PII"], protection: Prot(ProtectionClass.Public), ownOnly: true));

        skipped.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        var rows = await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value);
        rows.Select(r => (r.Code, r.Source)).ShouldBe([("PII", ClassificationSource.Owner)], "all-or-nothing: neither the add nor the removal touched the column");
        skipped.After.Protection!.Class.ShouldBe(ProtectionClass.Confidential);
        (await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA)).ShouldBe(epoch, "a skipped write bumps nothing");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Proposal_SkippedOnManualColumn_AppliedOverIngestion()
    {
        if (!Store.IsAvailable) return;
        var (manualCol, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(manualCol, ClassificationSource.Admin, protection: Prot(ProtectionClass.Confidential)));
        var (ingestedCol, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(ingestedCol, ClassificationSource.Ingestion, protection: Prot(ProtectionClass.Internal)));

        (await Columns.ApplyAsync(Write(manualCol, ClassificationSource.Proposal, protection: Prot(ProtectionClass.Secret)))).Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        var applied = await Columns.ApplyAsync(Write(ingestedCol, ClassificationSource.Proposal, protection: Prot(ProtectionClass.Secret)));

        applied.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        applied.After.Protection!.Source.ShouldBe(ClassificationSource.Proposal);
        (await Columns.ApplyAsync(Write(ingestedCol, ClassificationSource.Ingestion, protection: Prot(ProtectionClass.Public)))).Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OwnSourceRemovalsOnly_LeavesRowsOfOtherSources()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, add: ["PII", "FINANCIAL"]));

        var removed = await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, remove: ["PII"], ownOnly: true));

        removed.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["FINANCIAL"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task UnknownSourceRow_BlocksIngestion()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await ExecAsync(
            "ALTER TABLE column_classifications DROP CONSTRAINT ck_column_classifications_source",
            "ALTER TABLE dbo.COLUMN_CLASSIFICATIONS DROP CONSTRAINT CK_COLUMN_CLASSIFICATIONS_SOURCE");
        await ExecAsync(
            $"INSERT INTO column_classifications (scope, table_column_id, code, source, assigned_by, assigned_at) VALUES ('{Store.TenantA.Value}', '{col}', 'PII', 'legacy-import', 'x', NOW())",
            $"INSERT INTO dbo.COLUMN_CLASSIFICATIONS (scope, table_column_id, code, source, assigned_by, assigned_at) VALUES (N'{Store.TenantA.Value}', N'{col}', N'PII', N'legacy-import', N'x', SYSDATETIMEOFFSET())");

        var result = await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, add: ["FINANCIAL"], remove: ["PII"], ownOnly: true));

        result.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence, "an unknown stored source ranks as manual");
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["PII"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task GlobalIngestion_BlockedByAnyTenantManualRow()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"]));

        var result = await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, add: ["FINANCIAL"], scope: ClassificationScopes.Global, tenantless: true));

        result.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        (await Classifications.GetColumnClassificationsAsync(col)).Select(r => r.Code).ShouldBe(["PII"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task DbtSync_DoesNotOverwriteStewardProtection()
    {
        if (!Store.IsAvailable) return;
        var (col, tableId, _) = await SeedColumnAsync();
        (await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, protection: new ProtectionEdit(ProtectionClass.Confidential, "PII")))).Outcome
            .ShouldBe(ColumnWriteOutcome.Applied);

        var result = await Columns.ApplyAsync(Write(col, ClassificationSource.Ingestion, protection: Prot(ProtectionClass.Public)));

        result.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        var (_, columns) = await Domains.GetProtectionAsync(Store.TenantA, tableId);
        columns["email"].ShouldBe(new ObjectProtection(ProtectionClass.Confidential, "PII", ClassificationSource.Admin));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ConcurrentIngestVsManual_ManualAlwaysWins()
    {
        if (!Store.IsAvailable) return;
        await RaceAsync(ClassificationSource.Ingestion, manualFirst: true);
        await RaceAsync(ClassificationSource.Ingestion, manualFirst: false);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ConcurrentProposalVsManual_ManualAlwaysWins()
    {
        if (!Store.IsAvailable) return;
        await RaceAsync(ClassificationSource.Proposal, manualFirst: true);
        await RaceAsync(ClassificationSource.Proposal, manualFirst: false);
    }

    private async Task RaceAsync(string automatedSource, bool manualFirst)
    {
        var (col, _, _) = await SeedColumnAsync();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<ColumnClassificationWriteResult> Run(ColumnClassificationWrite write)
        {
            await gate.Task.ConfigureAwait(false);
            return await Columns.ApplyAsync(write).ConfigureAwait(false);
        }

        var manual = Run(Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII")));
        var automated = Run(Write(col, automatedSource, add: ["PII"], protection: Prot(ProtectionClass.Internal)));
        var started = manualFirst ? new[] { manual, automated } : new[] { automated, manual };
        gate.SetResult();
        await Task.WhenAll(started);

        var rows = await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value);
        rows.Select(r => (r.Code, r.Source)).ShouldBe([("PII", ClassificationSource.Admin)]);
        var after = (await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, protection: Prot(ProtectionClass.Confidential, "PII")))).After;
        after.Protection!.Class.ShouldBe(ProtectionClass.Confidential);
        after.Protection.Source.ShouldBe(ClassificationSource.Admin);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ApplyThenMask_ReflectsNewProtectionImmediately()
    {
        if (!Store.IsAvailable) return;
        var (col, _, table) = await SeedColumnAsync();
        var snapshots = Store.Services.GetRequiredService<IProtectionSnapshotProvider>();
        var primed = await snapshots.GetAsync(Store.TenantA, table);
        primed.Columns.ContainsKey("email").ShouldBeFalse();

        (await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, protection: Prot(ProtectionClass.Secret, "PII_EMAIL")))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);

        var next = await snapshots.GetAsync(Store.TenantA, table);
        next.Columns["email"].ShouldBe(new ColumnProtection(ProtectionClass.Secret, "PII_EMAIL"));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task RolledBackWrite_LeavesNoEpochBump()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        var epochs = Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>();
        var epoch = await epochs.GetEpochAsync(Store.TenantA);
        var atomic = (IAtomicGovernanceDomainRepository)Store.Services.GetRequiredService<GovernanceDomainStore>();

        await Should.ThrowAsync<InvalidOperationException>(() => atomic.ExecuteInTransactionAsync(async ct =>
        {
            (await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential)), ct)).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
            throw new InvalidOperationException("abort the outer transaction");
        }));

        (await epochs.GetEpochAsync(Store.TenantA)).ShouldBe(epoch);
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).ShouldBeEmpty();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlColumnClassificationPrecedenceContractTests(GovernancePostgresFixture fixture) : ColumnClassificationPrecedenceContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "column_classification_precedence");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerColumnClassificationPrecedenceContractTests(GovernanceSqlServerFixture fixture) : ColumnClassificationPrecedenceContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "column_classification_precedence");
}
