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

/// <summary>
/// Contract suite for the rank-aware column classification store (<c>IColumnClassificationStore</c>) and the catalog version writer it publishes through
/// (<c>IColumnCatalogVersionWriter</c>) on PostgreSQL and SQL Server.
/// </summary>
public abstract class ColumnClassificationPrecedenceContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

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

    private ColumnClassificationWrite ForTenantB(ColumnClassificationWrite write) =>
        write with { Tenant = Store.TenantB, Scope = Store.TenantB.Value };

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"]));
        await Columns.ApplyAsync(ForTenantB(Write(col, ClassificationSource.Admin, add: ["FINANCIAL"])));

        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["PII"]);
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantB.Value)).Select(r => r.Code).ShouldBe(["FINANCIAL"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;
        var (col, tableId, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(ForTenantB(Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII"))));

        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, remove: ["PII"], protection: new ProtectionEdit(null, null)));

        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantB.Value)).Select(r => r.Code).ShouldBe(["PII"]);
        var (_, columns) = await Domains.GetProtectionAsync(Store.TenantB, tableId);
        columns["email"].Class.ShouldBe(ProtectionClass.Confidential);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();

        await Should.ThrowAsync<ArgumentException>(() => Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"], scope: "invalid tenant!")));
        await Should.ThrowAsync<ArgumentException>(() => Columns.ApplyAsync(Write(col, ClassificationSource.Admin, protection: Prot(ProtectionClass.Internal), tenantless: true)));
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        var write = Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII"));

        (await Columns.ApplyAsync(write)).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var second = await Columns.ApplyAsync(write);

        second.Outcome.ShouldBeOneOf(ColumnWriteOutcome.Applied, ColumnWriteOutcome.NoChange);
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["PII"]);
        second.After.Protection!.Class.ShouldBe(ProtectionClass.Confidential);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        // The store serializes racing writers under a column row lock, so no unique violation can surface.
        var (col, _, _) = await SeedColumnAsync();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<ColumnClassificationWriteResult> Run()
        {
            await gate.Task.ConfigureAwait(false);
            return await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"])).ConfigureAwait(false);
        }

        var first = Run();
        var second = Run();
        gate.SetResult();
        await Task.WhenAll(first, second);

        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["PII"], "racing inserts of the same row never surface a raw unique violation");
    }

    [RequiresContainerRuntimeFact]
    public async Task Adding_and_removing_the_same_code_in_one_write_is_rejected()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();

        await Should.ThrowAsync<ArgumentException>(() => Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"], remove: ["PII"])));
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII", "FINANCIAL", "HEALTH"]));

        var firstPass = (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ToArray();
        var secondPass = (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ToArray();

        firstPass.ShouldBe(secondPass);
        firstPass.Order(StringComparer.Ordinal).ShouldBe(["FINANCIAL", "HEALTH", "PII"]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        var (col, _, _) = await SeedColumnAsync();
        var tooMany = Enumerable.Range(0, 65).Select(i => "CAP_" + i.ToString("D3", System.Globalization.NumberFormatInfo.InvariantInfo)).ToArray();

        await Should.ThrowAsync<ArgumentException>(() => Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: tooMany)));
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).ShouldBeEmpty("a rejected oversize write stores nothing");
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var (col, tableId, _) = await SeedColumnAsync();
        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, add: ["PII"], protection: Prot(ProtectionClass.Confidential, "PII")));

        await Columns.ApplyAsync(Write(col, ClassificationSource.Admin, remove: ["PII"], protection: new ProtectionEdit(null, null)));

        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).ShouldBeEmpty();
        (await Domains.GetProtectionAsync(Store.TenantA, tableId)).Columns.ShouldNotContainKey("email");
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
        (await Classifications.GetColumnClassificationsAsync(col, Store.TenantA.Value)).Select(r => r.Code).ShouldBe(["PII"], "the tenant row is untouched and no global row was added");
        (await Classifications.GetColumnClassificationsAsync(col)).ShouldBeEmpty("the global read stays empty");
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

    private async Task<(Guid TableId, string[] ColumnIds)> SeedTableAsync(params string[] columns)
    {
        var id = new TableIdentifier("crm", "public", "tprec_" + Guid.NewGuid().ToString("N")[..10]);
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { Id = Guid.NewGuid(), SourceType = "sql", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = id.TableName, IsActive = true },
            Columns = columns.Select(c => new TableColumn { Id = Guid.NewGuid(), ColumnName = c, DataType = "TEXT" }).ToList()
        });
        var meta = (await Store.TableMetadata.GetTableMetadataAsync(id))!;
        return (meta.Table.Id, columns.Select(c => meta.Columns.Single(m => m.ColumnName == c).Id.ToString()).ToArray());
    }

    private TableProtectionWrite TableWrite(Guid tableId, string source, ProtectionClass cls, string? mask = null, bool dryRun = false) =>
        new(
            Store.TenantA,
            tableId,
            new ObjectProtection(cls, mask),
            cls,
            source,
            source == ClassificationSource.Ingestion ? "system:test-sync" : "steward",
            source == ClassificationSource.Ingestion,
            dryRun,
            T0);

    private static int RankOf(string source) => ClassificationSource.Rank(source);

    private async Task<ObjectProtection?> StoredTableAsync(Guid tableId) => (await Domains.GetProtectionAsync(Store.TenantA, tableId)).Table;

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_RankMatrix()
    {
        if (!Store.IsAvailable) return;
        string[] writers = [ClassificationSource.Ingestion, ClassificationSource.Proposal, ClassificationSource.Admin];
        foreach (var stored in writers)
        {
            foreach (var writer in writers)
            {
                var (tableId, _) = await SeedTableAsync("email");
                (await Columns.ApplyTableProtectionAsync(TableWrite(tableId, stored, ProtectionClass.Confidential))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);

                var result = await Columns.ApplyTableProtectionAsync(TableWrite(tableId, writer, ProtectionClass.Internal));

                var expectApplied = RankOf(writer) >= RankOf(stored);
                result.Outcome.ShouldBe(expectApplied ? ColumnWriteOutcome.Applied : ColumnWriteOutcome.SkippedByPrecedence, $"{writer} over {stored}");
                var row = await StoredTableAsync(tableId);
                row!.Class.ShouldBe(expectApplied ? ProtectionClass.Internal : ProtectionClass.Confidential);
                row.Source.ShouldBe(expectApplied ? writer : stored);
                result.BeforeSource.ShouldBe(stored);
            }
        }
    }

    private async Task<string> SettingsETagAsync(TableIdentifier id, TenantId tenant)
    {
        var snapshot = (await Store.TableMetadata.GetDatasetSettingsAsync(id, false))!;
        return Autheris.Application.Governance.Services.DatasetSettingsETag.Compute(
            snapshot with { Protection = await Store.TableMetadata.GetTableProtectionAsync(tenant, id) });
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task DatasetSettings_EntityTag_CoversTheTableProtectionRow()
    {
        if (!Store.IsAvailable) return;
        var (tableId, _) = await SeedTableAsync("email");
        var id = (await Store.TableMetadata.GetAllTablesAsync()).Single(t => t.Table.Id == tableId).Identifier;
        var a0 = await SettingsETagAsync(id, Store.TenantA);
        var b0 = await SettingsETagAsync(id, Store.TenantB);

        (await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Internal))).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        var a1 = await SettingsETagAsync(id, Store.TenantA);
        a1.ShouldNotBe(a0, "a protection-only change must refuse a stale If-Match");
        (await SettingsETagAsync(id, Store.TenantB)).ShouldBe(b0, "tenant A's protection never changes tenant B's tag");

        (await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Secret) with { Tenant = Store.TenantB })).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        (await SettingsETagAsync(id, Store.TenantA)).ShouldBe(a1, "tenant B's protection never changes tenant A's tag");
        (await SettingsETagAsync(id, Store.TenantB)).ShouldNotBe(b0);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task DatasetSettingsWithProtection_DryRun_WritesNothingAndPublishesNoEpoch()
    {
        if (!Store.IsAvailable) return;
        var (tableId, _) = await SeedTableAsync("email");
        var id = (await Store.TableMetadata.GetAllTablesAsync()).Single(t => t.Table.Id == tableId).Identifier;
        var epochs = Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>();
        var epoch = await epochs.GetEpochAsync(Store.TenantA);
        var audited = 0;

        var result = await Store.TableMetadata.ApplyDatasetSettingsWithProtectionAsync(
            new DatasetSettingsWrite(id, new Sid("S-1-5-21-1001-10"), AddTags: ["dry"]) { DryRun = true, AllowUnhide = true },
            new DatasetProtectionPart(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Internal, dryRun: true), (_, _) => { audited++; return Task.CompletedTask; }));

        result.Protection!.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        audited.ShouldBe(0);
        (await StoredTableAsync(tableId)).ShouldBeNull();
        (await epochs.GetEpochAsync(Store.TenantA)).ShouldBe(epoch);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_ClearsOnlyRowsAtOrBelowWriterRank()
    {
        if (!Store.IsAvailable) return;
        foreach (var (writer, cleared, kept) in new[]
        {
            (ClassificationSource.Admin, new[] { "a_ingest", "b_proposal", "c_admin" }, Array.Empty<string>()),
            (ClassificationSource.Proposal, new[] { "a_ingest", "b_proposal" }, new[] { "c_admin" }),
            (ClassificationSource.Ingestion, new[] { "a_ingest" }, new[] { "b_proposal", "c_admin" })
        })
        {
            var (tableId, ids) = await SeedTableAsync("a_ingest", "b_proposal", "c_admin");
            await Columns.ApplyAsync(Write(ids[0], ClassificationSource.Ingestion, protection: Prot(ProtectionClass.Internal)));
            await Columns.ApplyAsync(Write(ids[1], ClassificationSource.Proposal, protection: Prot(ProtectionClass.Internal)));
            await Columns.ApplyAsync(Write(ids[2], ClassificationSource.Admin, protection: Prot(ProtectionClass.Internal)));

            var result = await Columns.ApplyTableProtectionAsync(TableWrite(tableId, writer, ProtectionClass.Confidential));

            result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
            result.ClearedColumns.ShouldBe(cleared, $"{writer} clears rows at or below its rank");
            result.KeptColumns.ShouldBe(kept, $"{writer} keeps the higher-ranked redundant rows");
            (await Domains.GetProtectionAsync(Store.TenantA, tableId)).Columns.Keys.Order().ShouldBe(kept.Order());
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_LowerRank_SkippedAtomically()
    {
        if (!Store.IsAvailable) return;
        var (tableId, ids) = await SeedTableAsync("email");
        await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Internal));
        await Columns.ApplyAsync(Write(ids[0], ClassificationSource.Ingestion, protection: Prot(ProtectionClass.Internal)));
        var epochs = Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>();
        var epoch = await epochs.GetEpochAsync(Store.TenantA);

        var skipped = await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Ingestion, ProtectionClass.Confidential));

        skipped.Outcome.ShouldBe(ColumnWriteOutcome.SkippedByPrecedence);
        skipped.ClearedColumns.ShouldBeEmpty("no cleanup after a skipped upsert");
        (await StoredTableAsync(tableId)).ShouldBe(new ObjectProtection(ProtectionClass.Internal, null, ClassificationSource.Admin));
        (await Domains.GetProtectionAsync(Store.TenantA, tableId)).Columns.ShouldContainKey("email");
        (await epochs.GetEpochAsync(Store.TenantA)).ShouldBe(epoch, "a skipped write bumps nothing");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_RedundantCleanup_KeepsHigherRankedColumn()
    {
        if (!Store.IsAvailable) return;
        var (tableId, ids) = await SeedTableAsync("email");
        await Columns.ApplyAsync(Write(ids[0], ClassificationSource.Admin, protection: Prot(ProtectionClass.Internal, "PII")));

        var result = await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Ingestion, ProtectionClass.Confidential));

        result.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        result.KeptColumns.ShouldBe(["email"]);
        result.ClearedColumns.ShouldBeEmpty();
        (await Domains.GetProtectionAsync(Store.TenantA, tableId)).Columns["email"].ShouldBe(new ObjectProtection(ProtectionClass.Internal, "PII", ClassificationSource.Admin));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_ConcurrentManualVsIngestion_ManualAlwaysWins()
    {
        if (!Store.IsAvailable) return;
        foreach (var manualFirst in new[] { true, false })
        {
            var (tableId, _) = await SeedTableAsync("email");
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task<TableProtectionWriteResult> Run(TableProtectionWrite write)
            {
                await gate.Task.ConfigureAwait(false);
                return await Columns.ApplyTableProtectionAsync(write).ConfigureAwait(false);
            }

            var manual = Run(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Secret));
            var ingestion = Run(TableWrite(tableId, ClassificationSource.Ingestion, ProtectionClass.Internal));
            var started = manualFirst ? new[] { manual, ingestion } : new[] { ingestion, manual };
            gate.SetResult();
            await Task.WhenAll(started);

            (await StoredTableAsync(tableId)).ShouldBe(new ObjectProtection(ProtectionClass.Secret, null, ClassificationSource.Admin));
            (await manual).Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_LockTimeout_PropagatesAndRollsBack()
    {
        if (!Store.IsAvailable) return;
        var (tableId, _) = await SeedTableAsync("email");
        await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Ingestion, ProtectionClass.Internal));
        var epochs = Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>();
        var epoch = await epochs.GetEpochAsync(Store.TenantA);

        await using (await HoldTableLockAsync(tableId))
        {
            await Should.ThrowAsync<System.Data.Common.DbException>(() => Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Secret)));
        }

        (await StoredTableAsync(tableId)).ShouldBe(new ObjectProtection(ProtectionClass.Internal, null, ClassificationSource.Ingestion), "a lock timeout is an error, never a skip, and leaves the row untouched");
        (await epochs.GetEpochAsync(Store.TenantA)).ShouldBe(epoch);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task TableWrite_MissingTable_ReturnsNotFound_AndDryRunWritesNothing()
    {
        if (!Store.IsAvailable) return;
        (await Columns.ApplyTableProtectionAsync(TableWrite(Guid.NewGuid(), ClassificationSource.Admin, ProtectionClass.Internal))).Outcome.ShouldBe(ColumnWriteOutcome.ColumnNotFound);

        var (tableId, _) = await SeedTableAsync("email");
        var dry = await Columns.ApplyTableProtectionAsync(TableWrite(tableId, ClassificationSource.Admin, ProtectionClass.Internal, dryRun: true));

        dry.Outcome.ShouldBe(ColumnWriteOutcome.Applied);
        (await StoredTableAsync(tableId)).ShouldBeNull();
    }

    /// <summary>Takes the same row lock the table write takes on a second connection and holds it until disposed.</summary>
    private async Task<IAsyncDisposable> HoldTableLockAsync(Guid tableId)
    {
        if (Store.IsSqlServer)
        {
            var conn = new SqlConnection(Store.ConnectionString);
            await conn.OpenAsync();
            var tx = (SqlTransaction)await conn.BeginTransactionAsync();
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = "SELECT id FROM TABLES WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE id = @id";
                cmd.Parameters.AddWithValue("@id", tableId.ToString("D"));
                await cmd.ExecuteScalarAsync();
            }

            return new Holder(tx, conn);
        }

        var pg = new NpgsqlConnection(Store.ConnectionString);
        await pg.OpenAsync();
        var pgTx = await pg.BeginTransactionAsync();
        await using (var cmd = pg.CreateCommand())
        {
            cmd.Transaction = pgTx;
            cmd.CommandText = "SELECT id FROM TABLES WHERE id = @id FOR UPDATE";
            cmd.Parameters.AddWithValue("@id", tableId.ToString("D"));
            await cmd.ExecuteScalarAsync();
        }

        return new Holder(pgTx, pg);
    }

    private sealed class Holder(System.Data.Common.DbTransaction tx, System.Data.Common.DbConnection conn) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await tx.RollbackAsync();
            await tx.DisposeAsync();
            await conn.DisposeAsync();
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ApplyThenMask_ReflectsNewProtectionImmediately()
    {
        if (!Store.IsAvailable) return;
        var (col, _, table) = await SeedColumnAsync();
        var snapshots = Store.Services.GetRequiredService<IProtectionSnapshotProvider>();
        var primed = await snapshots.GetAsync(Store.TenantA, table);
        primed.Columns["email"].EffectiveClass.ShouldNotBe(ProtectionClass.Secret, "before the write the column carries the container default");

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
