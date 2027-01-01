using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>The review of proposals on the real services of both engines: a decision and its catalog write are stored together or not at all.</summary>
public abstract partial class MetadataProposalStoreContract
{
    private const string Admin = "S-1-5-21-2000";

    private IMetadataProposalDecisionService Review => Store.Services.GetRequiredService<IMetadataProposalDecisionService>();

    private static ClaimsPrincipal Principal(string sid = Admin, params string[] roles) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, sid), new Claim("user_sid", sid), .. (roles.Length == 0 ? ["GovernanceAdmin"] : roles).Select(r => new Claim(ClaimTypes.Role, r))], "TestAuth"));

    private async Task<TableIdentifier> SeedTableAsync(string? name = null, int? minGroupSize = null)
    {
        var id = new TableIdentifier("erp", "Dbo", name ?? "T_" + Guid.NewGuid().ToString("N"));
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceType = "SqlServer", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = "Old title", Description = "Old text", IsActive = true, MinGroupSize = minGroupSize },
            Columns = [new TableColumn { ColumnName = "Id", DataType = "int" }, new TableColumn { ColumnName = "Name", DataType = "nvarchar(50)", Description = "Old column text" }]
        });
        return id;
    }

    private async Task<string> ProposeAsync(TableIdentifier table, string kind, string? current, string proposed, string? column = null)
    {
        var now = DateTimeOffset.UtcNow;
        var key = DataContractKeys.TableKey(table);
        var proposal = new MetadataProposal(Guid.NewGuid().ToString("D"), null, key, column, kind, current, proposed, MetadataStateHash.Compute(key, column, kind, current), MetadataProposalStatus.Pending, "S-1-5-21-1000", now, now.AddDays(14));
        (await Store.MetadataProposals.AddMissingAsync([proposal])).ShouldBe(1);
        return proposal.Id;
    }

    private async Task<MetadataProposalStatus> StatusOfAsync(string id) => (await Store.MetadataProposals.FindAsync(id))!.Status;

    private async Task<TableMetadata> ReadAsync(TableIdentifier id)
    {
        Store.InvalidateMetadataCache();
        return (await Store.TableMetadata.GetTableMetadataAsync(id))!;
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task An_approved_text_is_in_the_catalog_with_its_origin_and_an_audit_entry()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        var version = await Store.TableMetadata.GetCatalogVersionAsync();
        var title = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Old title", "Crane position");
        var granularity = await ProposeAsync(table, MetadataProposalKinds.TableGranularity, null, "One row per measurement");
        var terms = await ProposeAsync(table, MetadataProposalKinds.ColumnSearchTerms, null, "[\"Kran\"]", "name");

        foreach (var id in new[] { title, granularity, terms })
        {
            (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
            (await StatusOfAsync(id)).ShouldBe(MetadataProposalStatus.Approved);
        }

        var stored = await ReadAsync(table);
        (stored.Identifier.Schema, stored.Table.DisplayName, stored.Table.Description, ReviewedCatalogTexts.GranularityOf(stored.Table)).ShouldBe(("Dbo", "Crane position", "Old text", "One row per measurement"));
        ReviewedCatalogTexts.Origins(stored.Table.SourceMeta)[ReviewedText.DisplayName].ShouldBe(title);
        stored.Columns.Select(c => c.ColumnName).ShouldBe(["Id", "Name"]);
        CatalogSearchTerms.OfColumn(stored.Columns[1]).ShouldBe(["Kran"]);
        stored.Columns[1].Description.ShouldBe("Old column text");
        (await Store.TableMetadata.GetCatalogVersionAsync()).ShouldNotBe(version);
        var audit = (await Store.AuditLogs.QueryAuditLogsAsync(targetTable: DataContractKeys.TableKey(table))).Where(a => a.EventType == AuditEventTypes.MetadataProposalDecided).ToList();
        audit.Count.ShouldBe(3);
        audit.ShouldAllBe(a => !a.DetailsJson!.Contains("Crane") && !a.DetailsJson.Contains("Kran"));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_changed_catalog_value_is_a_conflict_and_an_equal_one_completes_the_approval()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        var stale = await ProposeAsync(table, MetadataProposalKinds.TableDescription, "Older text", "Proposed");
        var inPlace = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Something", "Old title");

        (await Review.DecideAsync(Principal(), stale, true, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
        (await Review.DecideAsync(Principal(), inPlace, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);

        (await StatusOfAsync(stale)).ShouldBe(MetadataProposalStatus.Pending);
        (await StatusOfAsync(inPlace)).ShouldBe(MetadataProposalStatus.Approved);
        (await ReadAsync(table)).Table.Description.ShouldBe("Old text");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Two_deciders_of_one_text_give_one_approval_and_one_clear_conflict()
    {
        if (!Store.IsAvailable) return;

        for (var round = 0; round < 5; round++)
        {
            var table = await SeedTableAsync();
            var id = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Old title", "New title");

            var results = await Task.WhenAll(Enumerable.Range(0, 2).Select(i => Task.Run(() => Review.DecideAsync(Principal($"S-1-5-21-{3000 + i}"), id, true, null))));

            results.Select(r => r.Status).ShouldBe([MetadataDecisionStatus.Decided, MetadataDecisionStatus.AlreadyDecided], ignoreOrder: true);
            (await ReadAsync(table)).Table.DisplayName.ShouldBe("New title");
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Controls_and_contracts_go_through_the_direct_edit_and_its_authority()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync(minGroupSize: 20);
        var parent = await SeedTableAsync();
        var staleGroup = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "50", "4");
        (await Review.DecideAsync(Principal(), staleGroup, true, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
        var group = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "20", "5");
        (await Review.DecideAsync(Principal(), staleGroup, true, null)).Status.ShouldBe(MetadataDecisionStatus.Expired, "the later import replaced it");
        (await Review.DecideAsync(Principal(), group, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await ReadAsync(table)).EffectiveMinGroupSize.ShouldBe(5);

        var protection = (await Store.Services.GetRequiredService<Autheris.Application.Common.Interfaces.IProtectionSnapshotProvider>().GetAsync(table)).DeclaredTableClass.ToCanonicalName();
        var lowered = await ProposeAsync(table, MetadataProposalKinds.TableProtectionClass, protection, "PUBLIC");
        (await Review.DecideAsync(Principal(), lowered, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await Store.Services.GetRequiredService<Autheris.Application.Common.Interfaces.IProtectionSnapshotProvider>().GetAsync(table)).DeclaredTableClass.ShouldBe(ProtectionClass.Public);

        // A global mask is edited by a gateway administrator only, so a governance administrator cannot approve replacing it.
        var column = (await ReadAsync(table)).Columns.Single(c => c.ColumnName == "Name").Id.ToString();
        await Store.Services.GetRequiredService<Autheris.Application.Common.Interfaces.IClassificationRepository>().UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
        {
            Scope = ClassificationScopes.Global, TableColumnId = column, MaskFunction = MaskFunction.Nullify, ParamsJson = "{\"rule_type\":\"NULLIFY\"}", CatalogText = CatalogTextVisibility.Hidden, UpdatedBy = "test", UpdatedAt = DateTimeOffset.UtcNow
        });
        var mask = await ProposeAsync(table, MetadataProposalKinds.ColumnMaskingRule, "NULLIFY", "HASH", "name");
        (await ReadAsync(table)).ColumnMaskingRules["Name"].RuleType.ShouldBe("NULLIFY");
        (await Review.DecideAsync(Principal(), mask, true, null)).Status.ShouldBe(MetadataDecisionStatus.Forbidden);
        (await StatusOfAsync(mask)).ShouldBe(MetadataProposalStatus.Pending);

        var relation = await ProposeAsync(table, MetadataProposalKinds.TableRelation, null, $$"""{"name":"parent","parent":"{{parent}}","child":"{{table}}","parentColumns":["id"],"childColumns":["id"]}""");
        (await Review.DecideAsync(Principal(), relation, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await Store.TableRelations.GetRelationsForTableAsync(parent)).Single().ChildTableIdentifier.ShouldBe(table);
        var sameName = await ProposeAsync(table, MetadataProposalKinds.TableRelation, null, $$"""{"name":"parent","parent":"{{parent}}","child":"{{table}}","parentColumns":["id"],"childColumns":["name"]}""");
        (await Review.DecideAsync(Principal(), sameName, true, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
        (await Store.TableRelations.GetRelationsForTableAsync(parent)).Single().JoinKeysChild.Single().ShouldBe("Id");

        var key = DataContractKeys.TableKey(table);
        await Store.DataContracts.UpsertAsync(new StoredContract("odcs-" + Guid.NewGuid().ToString("N"), key, "erp", "Dbo", table.TableName, "1.0.0", DataContractStatus.Active, ContractEnforcement.Block, [new StoredAssertion("not-empty", AssertionType.RowCount, null, null, AssertionSeverity.Critical)], "S-1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "orders"), 0);
        var enforcement = await ProposeAsync(table, MetadataProposalKinds.ContractEnforcement, "BLOCK", "WARN");
        var rule = (await Store.DataContracts.FindByTableKeyAsync(key))!.Assertions.Single();
        var looser = rule with { Severity = AssertionSeverity.Info, RuleJson = "{\"threshold\":\"mustBe=0\"}" };
        var severity = await ProposeAsync(table, MetadataProposalKinds.AssertionPrefix + "not-empty", AssertionDefinition.Serialize(rule), AssertionDefinition.Serialize(looser));
        (await Review.ListAsync(Principal(), new MetadataProposalFilter(SourceDocument: "orders", ChangeKind: MetadataProposalKinds.ContractEnforcement), null, 10)).Items.Select(i => i.Proposal.Id).ShouldBe([enforcement]);
        (await Review.DecideAsync(Principal(), enforcement, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await Review.DecideAsync(Principal(), severity, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        var contract = (await Store.DataContracts.FindByTableKeyAsync(key))!;
        (contract.Enforcement, contract.Assertions.Single()).ShouldBe((ContractEnforcement.Warn, looser));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_bulk_approval_writes_the_previewed_set_and_reports_the_conflicts()
    {
        if (!Store.IsAvailable) return;

        var run = new MetadataImportRun(Guid.NewGuid().ToString("D"), "odcs", null, null, Hash, 1, "S-1-5-21-1000");
        await Store.MetadataProposals.RecordRunAsync(run);
        var tables = new List<TableIdentifier>();
        var proposals = new List<MetadataProposal>();
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < 12; i++)
        {
            var table = await SeedTableAsync();
            tables.Add(table);
            var current = i == 3 ? "Changed since" : "Old title";
            proposals.Add(new MetadataProposal(Guid.NewGuid().ToString("D"), run.Id, DataContractKeys.TableKey(table), null, MetadataProposalKinds.TableDisplayName, current, $"Title {i}", MetadataStateHash.Compute(i.ToString()), MetadataProposalStatus.Pending, "S-1-5-21-1000", now, now.AddDays(14)));
        }

        (await Store.MetadataProposals.AddMissingAsync(proposals)).ShouldBe(12);
        (await Store.MetadataProposals.AddMissingAsync([.. proposals.Select(p => p with { Id = Guid.NewGuid().ToString("D") })])).ShouldBe(0);
        var filter = new MetadataProposalFilter(RunId: run.Id);
        var preview = await Review.PreviewAsync(Principal(), filter, true);
        preview.Selected.ShouldBe(12);

        var result = await Review.DecideManyAsync(Principal(), filter, true, preview.SelectionHash!, "first import");

        (result.Status, result.Decided, result.ConflictCounts[MetadataDecisionStatus.StateChanged]).ShouldBe((MetadataBulkStatus.Decided, 11, 1));
        result.Conflicts.Single().ProposalId.ShouldBe(proposals[3].Id);
        (await ReadAsync(tables[0])).Table.DisplayName.ShouldBe("Title 0");
        (await ReadAsync(tables[3])).Table.DisplayName.ShouldBe("Old title");
        var rest = await Review.PreviewAsync(Principal(), filter, false);
        rest.Selected.ShouldBe(1);
        (await Review.DecideManyAsync(Principal(), filter, false, rest.SelectionHash!, "outdated")).Decided.ShouldBe(1);
        (await StatusOfAsync(proposals[3].Id)).ShouldBe(MetadataProposalStatus.Rejected);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_bulk_decision_covers_more_tables_than_one_statement_takes()
    {
        if (!Store.IsAvailable) return;

        // One proposal per table: a part of the set names more tables than SQL Server accepts parameters for.
        const int count = 1100;
        var prefix = "B" + Guid.NewGuid().ToString("N") + "_";
        var tables = Enumerable.Range(0, count).Select(i => new TableIdentifier("erp", "Dbo", $"{prefix}{i:0000}")).ToList();
        await Store.TableMetadata.UpsertTableMetadataBatchAsync([.. tables.Select(id => new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceType = "SqlServer", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = "Old title", IsActive = true },
            Columns = [new TableColumn { ColumnName = "Id", DataType = "int" }]
        })]);
        var run = new MetadataImportRun(Guid.NewGuid().ToString("D"), "odcs", null, null, Hash, 1, "S-1-5-21-1000");
        await Store.MetadataProposals.RecordRunAsync(run);
        var now = DateTimeOffset.UtcNow;
        List<MetadataProposal> Propose(string kind) => [.. tables.Select(DataContractKeys.TableKey).Select(key => new MetadataProposal(
            Guid.NewGuid().ToString("D"), run.Id, key, null, kind, null, "One row per day", MetadataStateHash.Compute(key, kind), MetadataProposalStatus.Pending, "S-1-5-21-1000", now, now.AddDays(14)))];
        (await Store.MetadataProposals.AddMissingAsync(Propose(MetadataProposalKinds.TableGranularity))).ShouldBe(count);
        (await Store.MetadataProposals.AddMissingAsync(Propose(MetadataProposalKinds.TableDescription))).ShouldBe(count);

        foreach (var (kind, approve) in new[] { (MetadataProposalKinds.TableGranularity, true), (MetadataProposalKinds.TableDescription, false) })
        {
            var filter = new MetadataProposalFilter(RunId: run.Id, ChangeKind: kind);
            var preview = await Review.PreviewAsync(Principal(), filter, approve);

            var result = await Review.DecideManyAsync(Principal(), filter, approve, preview.SelectionHash!, "reviewed");

            (result.Failure, result.Status, result.Decided).ShouldBe((null, MetadataBulkStatus.Decided, count));
        }

        foreach (var id in new[] { tables[0], tables[count - 1] })
        {
            var stored = (await ReadAsync(id)).Table;
            (ReviewedCatalogTexts.GranularityOf(stored), stored.Description).ShouldBe(("One row per day", null));
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_decision_that_waits_too_long_for_another_one_is_busy_and_writes_nothing()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync(minGroupSize: 20);
        var id = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "20", "5");
        var other = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Old title", "New title");
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = Store.MetadataProposals.TryRecordDecisionAsync(id, MetadataProposalStatus.Rejected, "S-1-5-21-3000", DateTimeOffset.UtcNow, "no", null, async _ =>
        {
            held.SetResult();
            await release.Task;
            return false;
        });
        await held.Task;

        // Lists and previews go on while the proposal is held; a blocking read would run into the limit.
        var limit = TimeSpan.FromSeconds(8);
        (await Review.ListAsync(Principal(), new MetadataProposalFilter(table.ToString()), null, 10).WaitAsync(limit)).Items.ShouldContain(i => i.Proposal.Id == other);
        (await Review.PreviewAsync(Principal(), new MetadataProposalFilter(table.ToString()), true).WaitAsync(limit)).Selected.ShouldBe(1);

        (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Busy);
        (await ReadAsync(table)).EffectiveMinGroupSize.ShouldBe(20);

        release.SetResult();
        (await first).ShouldBe(MetadataTransitionOutcome.Refused);
        (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided, "the proposal is free again");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_global_classification_is_replaced_by_a_gateway_administrator_only()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        await Store.TableMetadata.UpsertTableMetadataAsync((await ReadAsync(table)) with
        {
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["Name"] = [new ColumnClassification { Scope = ClassificationScopes.Global, TableColumnId = string.Empty, Code = "PII_SPECIAL", Source = ClassificationSource.Ingestion, AssignedBy = "system:dbt" }]
            }
        });
        (await ReadAsync(table)).ColumnClassifications["Name"].Single().Code.ShouldBe("PII_SPECIAL");
        var id = await ProposeAsync(table, MetadataProposalKinds.ColumnClassification, "PII_SPECIAL", "PII", "name");

        (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Forbidden);
        (await StatusOfAsync(id)).ShouldBe(MetadataProposalStatus.Pending);
        (await ReadAsync(table)).ColumnClassifications["Name"].Single().Code.ShouldBe("PII_SPECIAL");

        (await Review.DecideAsync(Principal(Admin, "GovernanceAdmin", "GatewayAdmin"), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);

        (await StatusOfAsync(id)).ShouldBe(MetadataProposalStatus.Approved);
        (await ReadAsync(table)).ColumnClassifications["Name"].Single().Code.ShouldBe("PII");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_proposal_whose_value_is_in_force_is_not_rejected()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync(minGroupSize: 5);
        var control = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "20", "5");
        var text = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Older", "Old title");

        foreach (var id in new[] { control, text })
        {
            (await Review.DecideAsync(Principal(), id, false, "no")).Status.ShouldBe(MetadataDecisionStatus.AlreadyInForce);
            (await StatusOfAsync(id)).ShouldBe(MetadataProposalStatus.Pending);
            (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_bulk_approval_writes_only_the_latest_proposal_of_a_text_also_across_parts()
    {
        if (!Store.IsAvailable) return;

        // More proposals than one part takes, on one wide table.
        var id = new TableIdentifier("erp", "Dbo", "W_" + Guid.NewGuid().ToString("N"));
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceType = "SqlServer", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = "X", IsActive = true },
            Columns = [.. Enumerable.Range(0, 510).Select(i => new TableColumn { ColumnName = $"c{i}", DataType = "int" })]
        });
        var (key, now) = (DataContractKeys.TableKey(id), DateTimeOffset.UtcNow);
        MetadataProposal Make(string kind, string? column, string? current, string proposed, int minutes) => new(
            Guid.NewGuid().ToString("D"), null, key, column, kind, current, proposed, MetadataStateHash.Compute(key, column, kind, current), MetadataProposalStatus.Pending, "S-1-5-21-1000", now.AddMinutes(minutes), now.AddDays(14));
        await Store.MetadataProposals.AddMissingAsync([.. Enumerable.Range(0, 510).SelectMany(i => new[] { MetadataProposalKinds.ColumnDescription, MetadataProposalKinds.ColumnDisplayName }.Select(k => Make(k, $"c{i}", null, "text", -10)))]);

        // The older proposal expects exactly the text the newer one writes. Stored one by one, so that neither replaces the other.
        var older = Make(MetadataProposalKinds.TableDisplayName, null, "B", "C", -5);
        var newer = Make(MetadataProposalKinds.TableDisplayName, null, "X", "B", -4);
        await Store.MetadataProposals.AddAsync(older);
        await Store.MetadataProposals.AddAsync(newer);
        var filter = new MetadataProposalFilter(id.ToString());
        var preview = await Review.PreviewAsync(Principal(), filter, true);

        var result = await Review.DecideManyAsync(Principal(), filter, true, preview.SelectionHash!, null);

        (result.Failure, result.Selected, result.Decided).ShouldBe((null, 1022, 1021));
        result.Conflicts.Single().ShouldBe(new MetadataProposalConflict(older.Id, MetadataDecisionStatus.StateChanged));
        (await ReadAsync(id)).Table.DisplayName.ShouldBe("B");
        (await StatusOfAsync(older.Id)).ShouldBe(MetadataProposalStatus.Pending);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_bulk_approval_after_several_imports_writes_the_text_of_the_last_one()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        var (key, now) = (DataContractKeys.TableKey(table), DateTimeOffset.UtcNow);
        var minutes = -10;
        foreach (var text in new[] { "First", "Second", "First" })
        {
            var at = now.AddMinutes(minutes++);
            (await Store.MetadataProposals.AddMissingAsync([new MetadataProposal(Guid.NewGuid().ToString("D"), null, key, null, MetadataProposalKinds.TableDisplayName, "Old title", text, MetadataStateHash.Compute(key, "Old title"), MetadataProposalStatus.Pending, "S-1-5-21-1000", at, at.AddDays(14))])).ShouldBe(1);
        }

        var filter = new MetadataProposalFilter(table.ToString());
        var preview = await Review.PreviewAsync(Principal(), filter, true);
        (await Review.DecideManyAsync(Principal(), filter, true, preview.SelectionHash!, null)).Decided.ShouldBe(1);

        preview.Selected.ShouldBe(1);
        (await ReadAsync(table)).Table.DisplayName.ShouldBe("First");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task An_approval_keeps_a_result_that_arrives_while_it_writes_the_contract()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        var (key, now) = (DataContractKeys.TableKey(table), DateTimeOffset.UtcNow);
        var id = "odcs-" + Guid.NewGuid().ToString("N");
        await Store.DataContracts.UpsertAsync(new StoredContract(id, key, "erp", "Dbo", table.TableName, "1.0.0", DataContractStatus.Active, ContractEnforcement.Block, [new StoredAssertion("not-empty", AssertionType.RowCount, null, null, AssertionSeverity.Critical)], "S-1", now, now, "orders"), 0);
        Task<ContractResultOutcome> ReportAsync(bool passed, string run, int minutes) => Store.DataContracts.RecordResultAsync(new ContractAssertionResult(id, "not-empty", passed, passed ? null : "EMPTY", "ci", run, "S-1", now.AddMinutes(minutes), now.AddDays(1)));
        await ReportAsync(true, "r1", 0);
        var applier = ActivatorUtilities.CreateInstance<MetadataProposalApplier>(Store.Services, new ReportingStore(Store.DataContracts, () => ReportAsync(false, "r2", 5)));
        var proposal = new MetadataProposal("p", null, key, null, MetadataProposalKinds.ContractEnforcement, "BLOCK", "WARN", Hash, MetadataProposalStatus.Pending, "S-1-5-21-1000", now, now.AddDays(1));

        (await applier.ApplyAsync(proposal, new MetadataDecider(Principal(), SecurityPrincipalContext.FromPrincipal(Principal()), now))).ShouldBe(MetadataDecisionStatus.Decided);

        var stored = (await Store.DataContracts.FindByTableKeyAsync(key))!;
        (stored.Enforcement, stored.Assertions.Single().State, stored.Assertions.Single().ReasonCode).ShouldBe((ContractEnforcement.Warn, AssertionState.Fail, "EMPTY"));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_new_table_is_stored_without_a_record_of_approvals()
    {
        if (!Store.IsAvailable) return;

        var meta = new Dictionary<string, string> { [ReviewedCatalogTexts.MarkerKey] = """{"DisplayName":"x","Description":"x"}""", ["Autheris.Source_Texts"] = """{"Description":"y"}""", ["team"] = "a" };
        TableMetadata New(string name) => new()
        {
            Identifier = new TableIdentifier("erp", "Dbo", name),
            Table = new Table { SourceType = "SqlServer", SourceName = "erp", SchemaName = "Dbo", TableName = name, DisplayName = "Title", IsActive = true, SourceMeta = meta },
            Columns = [new TableColumn { ColumnName = "Id", DataType = "int", Meta = meta }]
        };
        var inserted = New("T_" + Guid.NewGuid().ToString("N"));
        var upserted = New("T_" + Guid.NewGuid().ToString("N"));
        (await Store.TableMetadata.InsertTableMetadataIfAbsentAsync(inserted)).ShouldNotBeNull();
        await Store.TableMetadata.UpsertTableMetadataAsync(upserted);

        foreach (var id in new[] { inserted.Identifier, upserted.Identifier })
        {
            var stored = await ReadAsync(id);
            foreach (var storedMeta in new[] { stored.Table.SourceMeta!, stored.Columns.Single().Meta })
            {
                storedMeta.ShouldBe(new Dictionary<string, string> { ["team"] = "a" }, $"of {id}");
            }
        }
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task A_dbt_sync_over_approved_texts_keeps_them_and_shows_its_own()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedTableAsync();
        var title = await ProposeAsync(table, MetadataProposalKinds.TableDisplayName, "Old title", "Approved title");
        var columnText = await ProposeAsync(table, MetadataProposalKinds.ColumnDescription, "Old column text", "Approved column text", "name");
        var terms = await ProposeAsync(table, MetadataProposalKinds.ColumnSearchTerms, null, "[\"approved term\"]", "name");
        foreach (var id in new[] { title, columnText, terms })
        {
            (await Review.DecideAsync(Principal(), id, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        }

        var first = await SyncDbtAsync(table, new { display_name = "dbt title" }, "dbt text", "dbt column text", new { search_terms = new[] { "dbt term" } });

        first.RemovedColumnMetaKeys.ShouldBeEmpty("the records of the review are not keys of the manifest");
        var stored = await ReadAsync(table);
        (stored.Table.DisplayName, stored.Table.Description, stored.Columns[1].Description).ShouldBe(("Approved title", "dbt text", "Approved column text"));
        CatalogSearchTerms.OfColumn(stored.Columns[1]).ShouldBe(["approved term"]);
        var differing = (await Review.ListAsync(Principal(), new MetadataProposalFilter(table.ToString(), Status: MetadataProposalStatus.Approved) { SourceDiffers = true }, null, 10)).Items;
        differing.ToDictionary(i => i.Proposal.Id, i => i.Text!.SourceText).ShouldBe(
            new Dictionary<string, string?> { [title] = "dbt title", [columnText] = "dbt column text", [terms] = "[\"dbt term\"]" }, ignoreOrder: true);

        await SyncDbtAsync(table, new { }, null, null, new { });

        stored = await ReadAsync(table);
        (stored.Table.DisplayName, stored.Columns[1].Description).ShouldBe(("Approved title", "Approved column text"));
        CatalogSearchTerms.OfColumn(stored.Columns[1]).ShouldBe(["approved term"]);
        (await Review.ListAsync(Principal(), new MetadataProposalFilter(table.ToString(), Status: MetadataProposalStatus.Approved) { SourceDiffers = true }, null, 10)).Items.ShouldBeEmpty();
    }

    private async Task<DbtSyncResult> SyncDbtAsync(TableIdentifier table, object tableMeta, string? description, string? columnDescription, object columnMeta)
    {
        var service = new Autheris.Modules.Dbt.DbtMetadataIngestionService(
            new Autheris.Tests.Common.Fakes.InMemoryDbtProposalRepository(), Store.TableMetadata, new Autheris.Tests.Common.Fakes.InMemoryLineageGraphStore(), null,
            Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions()), null, null, null, null, null, null,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Modules.Dbt.DbtMetadataIngestionService>.Instance, Store.AuditLogs, Autheris.Tests.Common.Fakes.FakeSourceColumnProbe.Unavailable, new Autheris.Tests.Common.Fakes.InMemoryAuditWriter());
        object Column(string name, string? text, object meta) => new { name, data_type = "int", description = text, tags = Array.Empty<string>(), meta };
        using var manifest = new System.IO.MemoryStream(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new
        {
            metadata = new { dbt_version = "1.8.0" },
            sources = new Dictionary<string, object>(),
            nodes = new Dictionary<string, object>
            {
                ["model.pkg." + table.TableName] = new
                {
                    resource_type = "model", name = table.TableName, database = table.Domain, schema = table.Schema, description, tags = Array.Empty<string>(), meta = tableMeta,
                    columns = new Dictionary<string, object> { ["Id"] = Column("Id", null, new { }), ["Name"] = Column("Name", columnDescription, columnMeta) }
                }
            }
        }));
        var result = await service.IngestManifestStreamAsync(
            manifest, new Autheris.Modules.Dbt.DbtGovernanceImportCaller(new Autheris.Application.VirtualFilters.VirtualFilterActor(new Sid("S-1-5-21-9000"), IsSync: false)));
        result.Success.ShouldBeTrue(string.Join("; ", result.Warnings));
        return result;
    }

    /// <summary>The contract store of the test; <paramref name="report"/> runs after each read of a contract, before its caller writes it.</summary>
    private sealed class ReportingStore(IDataContractStore inner, Func<Task> report) : IDataContractStore
    {
        public async Task<StoredContract?> FindByTableKeyAsync(string tableKey, CancellationToken ct = default)
        {
            var contract = await inner.FindByTableKeyAsync(tableKey, ct);
            await report();
            return contract;
        }

        public Task<ContractWriteResult> UpsertAsync(StoredContract contract, long? expectedRowVersion, CancellationToken ct = default) => inner.UpsertAsync(contract, expectedRowVersion, ct);

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => throw new NotSupportedException();

        public Task<ContractStoreSnapshot> LoadAllAsync(CancellationToken ct = default) => throw new NotSupportedException();

        public Task<StoredContract?> FindByIdAsync(string id, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<ContractResultOutcome> RecordResultAsync(ContractAssertionResult result, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<ContractEvaluation>> ListEvaluationsAsync(string contractId, string? assertionId, int limit, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<int> PurgeEvaluationsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
