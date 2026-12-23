using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IGovernanceDomainRepository</c> and <c>IGovernanceEpochStore</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class GovernanceDomainContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 22, 10, 0, 0, TimeSpan.Zero);
    private static readonly Sid Alice = new("S-1-5-21-1001");
    private static readonly Sid Bob = new("S-1-5-21-1002");

    private IGovernanceDomainRepository Repo => Store.GovernanceDomains;
    private IGovernanceEpochStore EpochStore => Store.Services.GetRequiredService<IGovernanceEpochStore>();

    private static GovernanceDomain NewDomain(
        string name,
        ProtectionClass? defaultClass = ProtectionClass.Confidential,
        CatalogVisibilityMode visibility = CatalogVisibilityMode.OnRequest,
        Guid? id = null) =>
        new(id ?? Guid.NewGuid(), name, "desc", "owner@example.com", Alice, defaultClass, visibility, IsSystemUnassigned: false, Version: 0, T0, T0);

    private async Task<GovernanceDomain> CreateDomainAsync(
        string name,
        ProtectionClass? defaultClass = ProtectionClass.Confidential,
        CatalogVisibilityMode visibility = CatalogVisibilityMode.OnRequest)
    {
        var result = await Repo.UpsertAsync(NewDomain(name, defaultClass, visibility), expectedVersion: 0, Alice);
        result.Status.ShouldBe(GovernanceDomainWriteStatus.Created);
        return result.Domain!;
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: keyed reads return only the addressed domain, table protection and container.
        if (!Store.IsAvailable) return;
        var aDomain = await CreateDomainAsync("finance-a");
        var bDomain = await CreateDomainAsync("finance-b");
        var tableId = await Store.SeedCatalogTableAsync();
        var otherTableId = await Store.SeedCatalogTableAsync();
        await Repo.AssignTablesAsync(aDomain.Id, [tableId], Alice);
        await Repo.SetTableProtectionAsync(tableId, new ObjectProtection(ProtectionClass.Secret, "PII_SSN"), null, Alice);

        (await Repo.GetAsync(aDomain.Id))!.Name.ShouldBe("finance-a");
        (await Repo.GetAsync(bDomain.Id))!.Name.ShouldBe("finance-b");
        (await Repo.GetAsync(Guid.NewGuid())).ShouldBeNull();
        (await Repo.ListAsync()).Select(d => d.Name).Order().ShouldBe(["finance-a", "finance-b"]);

        var (otherTableProt, otherColProt) = await Repo.GetProtectionAsync(otherTableId);
        otherTableProt.ShouldBeNull();
        otherColProt.ShouldBeEmpty();
        (await Repo.GetContainerForTableAsync(otherTableId)).ShouldBe(ContainerDefaults.Unassigned);
        (await Repo.GetContainerForTableAsync(tableId)).Container.Id.ShouldBe(aDomain.Id);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: writes addressing an unknown domain id leave the stored domain untouched.
        if (!Store.IsAvailable) return;
        var aDomain = await CreateDomainAsync("shared-name");
        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.AssignTablesAsync(aDomain.Id, [tableId], Alice);
        var unknownId = Guid.NewGuid();

        (await Repo.UpsertAsync(aDomain with { Id = unknownId, Description = "hijacked" }, expectedVersion: 1, Bob))
            .Status.ShouldBe(GovernanceDomainWriteStatus.NotFound);
        (await Repo.DeleteAsync(unknownId, expectedVersion: 1)).ShouldBeFalse();
        await Should.ThrowAsync<KeyNotFoundException>(() => Repo.AssignTablesAsync(unknownId, [tableId], Bob));

        var stillA = await Repo.GetAsync(aDomain.Id);
        stillA.ShouldNotBeNull();
        stillA.Description.ShouldBe("desc");
        stillA.Version.ShouldBe(1);
        (await Repo.GetContainerForTableAsync(tableId)).Container.Id.ShouldBe(aDomain.Id);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; a missing or malformed domain is refused instead.
        if (!Store.IsAvailable) return;

        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(null!, 0, Alice));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(NewDomain("bad-contact") with { Contact = "javascript:alert(1)" }, 0, Alice));
        (await Repo.ListAsync()).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var u1 = await Repo.EnsureUnassignedAsync();
        var u2 = await Repo.EnsureUnassignedAsync();
        u1.Id.ShouldBe(Guid.Empty);
        u2.Id.ShouldBe(Guid.Empty);
        u2.Version.ShouldBe(1);

        var domain = await CreateDomainAsync("hr");
        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.AssignTablesAsync(domain.Id, [tableId, tableId], Alice);
        await Repo.AssignTablesAsync(domain.Id, [tableId], Bob);
        (await Repo.GetContainerForTableAsync(tableId)).Container.Id.ShouldBe(domain.Id);

        var prot = new ObjectProtection(ProtectionClass.Confidential, "PII_HR");
        await Repo.SetTableProtectionAsync(tableId, prot, null, Alice);
        await Repo.SetTableProtectionAsync(tableId, prot, null, Bob);
        var (loadedTable, _) = await Repo.GetProtectionAsync(tableId);
        loadedTable.ShouldBe(prot with { Source = ClassificationSource.Admin }, "a write without a source is stored as an administrator decision");

        var updated = await Repo.UpsertAsync(domain with { Description = "v2" }, expectedVersion: 1, Alice);
        updated.Status.ShouldBe(GovernanceDomainWriteStatus.Updated);
        updated.Domain!.Version.ShouldBe(2);
        (await Repo.UpsertAsync(domain with { Description = "stale" }, expectedVersion: 1, Alice))
            .Status.ShouldBe(GovernanceDomainWriteStatus.Conflict);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var calls = Enumerable.Range(0, 4).Select(_ =>
            Repo.UpsertAsync(NewDomain("race-domain"), expectedVersion: 0, Alice));
        var results = await Task.WhenAll(calls);
        results.Count(r => r.Status == GovernanceDomainWriteStatus.Created).ShouldBe(1);
        results.Count(r => r.Status == GovernanceDomainWriteStatus.Conflict).ShouldBe(3);

        var second = await CreateDomainAsync("other-domain");
        (await Repo.UpsertAsync(second with { Name = "race-domain" }, expectedVersion: 1, Alice))
            .Status.ShouldBe(GovernanceDomainWriteStatus.Conflict);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        foreach (var name in new[] { "charlie", "alpha", "bravo" })
        {
            await CreateDomainAsync(name);
        }

        var page1 = await Repo.ListAsync(limit: 2, offset: 0);
        var page2 = await Repo.ListAsync(limit: 2, offset: 2);
        page1.Select(d => d.Name).ShouldBe(["alpha", "bravo"]);
        page2.Select(d => d.Name).ShouldBe(["charlie"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        await CreateDomainAsync("only-domain");
        (await Repo.ListAsync(limit: int.MaxValue, offset: 0)).Count.ShouldBe(1);

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Repo.ListAsync(limit: 0, offset: 0));
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Repo.ListAsync(limit: -1, offset: 0));
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Repo.ListAsync(limit: 10, offset: -1));

        var tooManyTables = Enumerable.Range(0, IGovernanceDomainRepository.MaxBatchAssignCount + 1).Select(_ => Guid.NewGuid()).ToArray();
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => Repo.AssignTablesAsync(Guid.Empty, tooManyTables, Alice));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        var domain = await CreateDomainAsync("temp-domain");
        var tableId = await Store.SeedCatalogTableAsync();
        await Repo.AssignTablesAsync(domain.Id, [tableId], Alice);

        (await Repo.DeleteAsync(domain.Id, expectedVersion: 99)).ShouldBeFalse();
        (await Repo.DeleteAsync(domain.Id, expectedVersion: 1)).ShouldBeTrue();

        (await Repo.GetAsync(domain.Id)).ShouldBeNull();
        (await Repo.ListAsync()).ShouldBeEmpty();
        (await Repo.GetContainerForTableAsync(tableId)).ShouldBe(ContainerDefaults.Unassigned);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Protection_overrides_roundtrip_and_reject_public_mask_category()
    {
        if (!Store.IsAvailable) return;
        var table = new TableIdentifier("crm", "public", "prot_" + Guid.NewGuid().ToString("N")[..10]);
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = table,
            Table = new Table { Id = Guid.NewGuid(), SourceType = "sql", SourceName = table.Domain, SchemaName = table.Schema, TableName = table.TableName, DisplayName = table.TableName, IsActive = true },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "ssn", DataType = "TEXT" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "email", DataType = "TEXT" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "bad", DataType = "TEXT" }
            ]
        });
        var meta = (await Store.TableMetadata.GetTableMetadataAsync(table))!;
        var tableId = meta.Table.Id;
        string ColumnId(string name) => meta.Columns.Single(c => c.ColumnName == name).Id.ToString();
        var columns = Store.Services.GetRequiredService<Autheris.Application.Governance.Classification.IColumnClassificationStore>();
        Task Protect(string column, ObjectProtection protection) => columns.ApplyAsync(new Autheris.Application.Governance.Classification.ColumnClassificationWrite(
            ClassificationScopes.Local, ColumnId(column), ClassificationSource.Admin, Alice.Value, null, [], [],
            new Autheris.Application.Governance.Classification.ProtectionEdit(protection.Class, protection.MaskCategory),
            OwnSourceRemovalsOnly: false, DryRun: false, T0));

        await Repo.SetTableProtectionAsync(tableId, new ObjectProtection(ProtectionClass.Internal, "PII_GENERAL"), null, Alice);
        await Protect("ssn", new ObjectProtection(ProtectionClass.Secret, "PII_SSN"));
        await Protect("email", new ObjectProtection(ProtectionClass.Internal));

        await Should.ThrowAsync<ArgumentException>(() => Protect("bad", new ObjectProtection(ProtectionClass.Confidential, "PUBLIC")));

        await Repo.SetTableProtectionAsync(tableId, new ObjectProtection(ProtectionClass.Confidential, "PII_GENERAL"), ["ssn", "email"], Bob);

        var (tbl, cols) = await Repo.GetProtectionAsync(tableId);
        (tbl!.Class, tbl.MaskCategory).ShouldBe((ProtectionClass.Confidential, "PII_GENERAL"));
        (cols["ssn"].Class, cols["ssn"].MaskCategory).ShouldBe(((ProtectionClass?)null, "PII_SSN"));
        cols.ContainsKey("email").ShouldBeFalse();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Missing_assignment_falls_back_to_unassigned_and_system_domain_is_protected()
    {
        if (!Store.IsAvailable) return;
        var unassignedTable = await Store.SeedCatalogTableAsync();

        var withoutRow = await Repo.GetContainerForTableAsync(unassignedTable);
        withoutRow.ShouldBe(ContainerDefaults.Unassigned);
        withoutRow.IsValid.ShouldBeFalse();

        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Repo.EnsureUnassignedAsync()));
        var withRow = await Repo.GetContainerForTableAsync(unassignedTable);
        withRow.IsValid.ShouldBeTrue();
        withRow.Container.ShouldBe(new ContainerRef(ContainerKind.Domain, Guid.Empty));
        withRow.DefaultClass.ShouldBe(ProtectionClass.Confidential);
        withRow.Visibility.ShouldBe(CatalogVisibilityMode.OnRequest);

        var unassigned = await Repo.GetAsync(Guid.Empty);
        unassigned.ShouldNotBeNull();
        await Should.ThrowAsync<InvalidOperationException>(() => Repo.UpsertAsync(unassigned with { OwnerGroupSid = Alice }, 1, Alice));
        await Should.ThrowAsync<InvalidOperationException>(() => Repo.DeleteAsync(Guid.Empty, 1));
        await Should.ThrowAsync<ArgumentException>(() => Repo.UpsertAsync(NewDomain("bad-contact") with { Contact = "javascript:alert(1)" }, 0, Alice));

        var epochAfterEnsure = await EpochStore.GetEpochAsync();
        epochAfterEnsure.ShouldBeGreaterThan(0);
        var bumpedEpoch = await EpochStore.BumpEpochAsync();
        bumpedEpoch.ShouldBeGreaterThan(epochAfterEnsure);
        (await EpochStore.GetEpochAsync()).ShouldBe(bumpedEpoch);
    }

    private static Consent OwnerGrant(TableIdentifier table, Sid group) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.Group,
        GranteeSid = group,
        ValidFrom = DateTimeOffset.UtcNow.AddMinutes(-10),
        ValidTo = new DateTimeOffset(9999, 12, 31, 23, 59, 59, TimeSpan.Zero),
        GrantSource = ConsentGrantSource.Owner,
        GrantKind = PermissionGrantKind.Data,
        ColumnSetMode = ColumnSetMode.Explicit,
        ColumnRules = []
    };

    private async Task<(Guid Id, TableIdentifier Table)> SeedDomainTableAsync(Guid domainId)
    {
        var id = await Store.SeedCatalogTableAsync();
        await Repo.AssignTablesAsync(domainId, [id], Alice);
        return (id, new TableIdentifier("contract", "dbo", "t_" + id.ToString("N")));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OwnerGrantMismatches_FindTablesWhoseOwnerGrantsDifferFromTheStoredOwner()
    {
        if (!Store.IsAvailable) return;
        var domain = await CreateDomainAsync("owner-grants");
        var ok = await SeedDomainTableAsync(domain.Id);
        var stale = await SeedDomainTableAsync(domain.Id);
        var missing = await SeedDomainTableAsync(domain.Id);
        var onPurpose = await SeedDomainTableAsync(domain.Id);
        var superseded = await SeedDomainTableAsync(domain.Id);
        await Store.Consents.CreateConsentAsync(OwnerGrant(ok.Table, Alice));
        await Store.Consents.CreateConsentAsync(OwnerGrant(stale.Table, Bob));
        var purposeGrant = await Store.Consents.CreateConsentAsync(OwnerGrant(onPurpose.Table, Alice));
        await Store.Consents.RevokeSystemConsentByIdAsync(purposeGrant.Id, Bob, "PURPOSE_LIMITATION");
        var supersededGrant = await Store.Consents.CreateConsentAsync(OwnerGrant(superseded.Table, Alice));
        await Store.Consents.RevokeSystemConsentByIdAsync(supersededGrant.Id, Bob, "OWNER_GRANT_SUPERSEDED");

        var all = new List<OwnerGrantCandidate>();
        Guid? after = null;
        while (true)
        {
            var page = await Repo.ListOwnerGrantMismatchedTablesAsync(after, 2);
            all.AddRange(page);
            if (page.Count < 2) break;
            after = page[^1].TableId;
        }

        var mine = all.Where(c => c.DomainId == domain.Id).Select(c => c.TableId).ToHashSet();
        mine.ShouldBe([stale.Id, missing.Id, superseded.Id], ignoreOrder: true);
        all.Single(c => c.TableId == stale.Id).Identifier.ShouldBe(stale.Table);

        // A domain without owner: any active owner grant is a mismatch, a table without grants is not.
        var ownerless = await Repo.UpsertAsync(domain with { OwnerGroupSid = null }, domain.Version, Alice);
        ownerless.Succeeded.ShouldBeTrue();
        var afterClear = (await Repo.ListOwnerGrantMismatchedTablesAsync(null, 100)).Where(c => c.DomainId == domain.Id).Select(c => c.TableId).ToHashSet();
        afterClear.ShouldBe([ok.Id, stale.Id], ignoreOrder: true);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ConsentPage_ReturnsTheRevokeReasonOfAnOwnerGrant()
    {
        if (!Store.IsAvailable) return;
        var domain = await CreateDomainAsync("owner-grant-reason");
        var table = await SeedDomainTableAsync(domain.Id);
        var grant = await Store.Consents.CreateConsentAsync(OwnerGrant(table.Table, Alice));
        await Store.Consents.RevokeSystemConsentByIdAsync(grant.Id, Bob, "OWNER_GRANT_SUPERSEDED");

        var page = await Store.Consents.GetConsentPageAsync(new Autheris.Application.Governance.Paging.ConsentPageQuery(Table: table.Table, IncludeInactive: true));

        page.Items.Single(c => c.Id == grant.Id).RevokeReason.ShouldBe("OWNER_GRANT_SUPERSEDED");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OwnerGrantMismatches_FindOwnerGrantsOnTablesWithoutADomain()
    {
        if (!Store.IsAvailable) return;
        var id = await Store.SeedCatalogTableAsync();
        var table = new TableIdentifier("contract", "dbo", "t_" + id.ToString("N"));
        var grant = await Store.Consents.CreateConsentAsync(OwnerGrant(table, Alice));

        var found = (await Repo.ListOwnerGrantMismatchedTablesAsync(null, 500)).SingleOrDefault(c => c.TableId == id);
        found.ShouldNotBeNull();
        found.DomainId.ShouldBe(Guid.Empty);

        await Store.Consents.RevokeSystemConsentByIdAsync(grant.Id, Bob, "DOMAIN_DELETED");
        (await Repo.ListOwnerGrantMismatchedTablesAsync(null, 500)).ShouldNotContain(c => c.TableId == id);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OwnerGrantMismatches_ReflectAnOwnerChangeAtOnce()
    {
        if (!Store.IsAvailable) return;
        var domain = await CreateDomainAsync("owner-change-visible");
        var table = await SeedDomainTableAsync(domain.Id);
        await Store.Consents.CreateConsentAsync(OwnerGrant(table.Table, Alice));
        (await Repo.ListOwnerGrantMismatchedTablesAsync(null, 500)).ShouldNotContain(c => c.TableId == table.Id);

        (await Repo.UpsertAsync(domain with { OwnerGroupSid = Bob }, domain.Version, Alice)).Succeeded.ShouldBeTrue();

        (await Repo.ListOwnerGrantMismatchedTablesAsync(null, 500)).ShouldContain(c => c.TableId == table.Id && c.DomainId == domain.Id);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlGovernanceDomainContractTests(GovernancePostgresFixture fixture) : GovernanceDomainContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "governance_domain_contract");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerGovernanceDomainContractTests(GovernanceSqlServerFixture fixture) : GovernanceDomainContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "governance_domain_contract");
}
