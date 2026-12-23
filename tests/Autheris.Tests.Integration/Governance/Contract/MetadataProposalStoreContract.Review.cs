using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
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
        var group = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "20", "5");
        var staleGroup = await ProposeAsync(table, MetadataProposalKinds.TableMinGroupSize, "50", "4");
        (await Review.DecideAsync(Principal(), staleGroup, true, null)).Status.ShouldBe(MetadataDecisionStatus.StateChanged);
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
        var severity = await ProposeAsync(table, MetadataProposalKinds.AssertionPrefix + "not-empty", "CRITICAL", "INFO");
        (await Review.ListAsync(Principal(), new MetadataProposalFilter(SourceDocument: "orders", ChangeKind: MetadataProposalKinds.ContractEnforcement), null, 10)).Items.Select(i => i.Proposal.Id).ShouldBe([enforcement]);
        (await Review.DecideAsync(Principal(), enforcement, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        (await Review.DecideAsync(Principal(), severity, true, null)).Status.ShouldBe(MetadataDecisionStatus.Decided);
        var contract = (await Store.DataContracts.FindByTableKeyAsync(key))!;
        (contract.Enforcement, contract.Assertions.Single().Severity).ShouldBe((ContractEnforcement.Warn, AssertionSeverity.Info));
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
}
