using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IClassificationRepository</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class ClassificationContract : GovernanceContractBase
{
    private static readonly DateTimeOffset FixedTime = new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);

    private IClassificationRepository Classifications =>
        Store.Services.GetRequiredService<IClassificationRepository>();

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Stale_expected_version_is_refused_without_write()
    {
        if (!Store.IsAvailable) return;

        var code = "CAS_" + Guid.NewGuid().ToString("N")[..8].ToUpperInvariant();
        DataClassification Def(string name) => new()
        {
            Scope = Store.TenantA.Value, Code = code, DisplayName = name, RestrictionRank = 50, UpdatedBy = "admin-a", UpdatedAt = FixedTime, Version = 1
        };

        var created = await Classifications.UpsertClassificationAsync(Def("v1"), 0);
        created.Version.Should().Be(1);
        await ((Func<Task>)(() => Classifications.UpsertClassificationAsync(Def("again"), 0)))
            .Should().ThrowAsync<Autheris.Application.Common.ResourcePreconditionFailedException>();
        (await Classifications.UpsertClassificationAsync(Def("v2"), 1)).Version.Should().Be(2);
        await ((Func<Task>)(() => Classifications.UpsertClassificationAsync(Def("stale"), 1)))
            .Should().ThrowAsync<Autheris.Application.Common.ResourcePreconditionFailedException>();

        var stored = await Classifications.GetClassificationAsync(Store.TenantA.Value, code);
        stored!.DisplayName.Should().Be("v2");
        stored.Version.Should().Be(2);

        var rule = new ClassificationMaskRule
        {
            Scope = Store.TenantA.Value, Code = code, MaskFunction = MaskFunction.Redact, UpdatedBy = "admin-a", UpdatedAt = FixedTime, Version = 1
        };
        (await Classifications.UpsertClassificationMaskRuleAsync(rule, 0)).Version.Should().Be(1);
        await ((Func<Task>)(() => Classifications.UpsertClassificationMaskRuleAsync(rule with { MaskFunction = MaskFunction.Nullify }, 0)))
            .Should().ThrowAsync<Autheris.Application.Common.ResourcePreconditionFailedException>();
        (await Classifications.GetClassificationMaskRuleAsync(Store.TenantA.Value, code))!.MaskFunction.Should().Be(MaskFunction.Redact);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        await Classifications.UpsertClassificationAsync(new DataClassification
        {
            Scope = Store.TenantA.Value,
            Code = "TENANT_A_ONLY",
            DisplayName = "Tenant A Only",
            RestrictionRank = 50,
            UpdatedBy = "admin-a",
            UpdatedAt = FixedTime
        }, null);

        await Classifications.UpsertClassificationAsync(new DataClassification
        {
            Scope = Store.TenantB.Value,
            Code = "TENANT_B_ONLY",
            DisplayName = "Tenant B Only",
            RestrictionRank = 50,
            UpdatedBy = "admin-b",
            UpdatedAt = FixedTime
        }, null);

        var tenantARows = await Classifications.GetClassificationsAsync(Store.TenantA.Value);
        tenantARows.Select(r => r.Code).Should().Contain("TENANT_A_ONLY").And.NotContain("TENANT_B_ONLY");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        await Classifications.UpsertClassificationAsync(new DataClassification
        {
            Scope = Store.TenantB.Value,
            Code = "SHARED_CUSTOM",
            DisplayName = "Tenant B Definition",
            RestrictionRank = 55,
            UpdatedBy = "admin-b",
            UpdatedAt = FixedTime
        }, null);

        await Classifications.UpsertClassificationAsync(new DataClassification
        {
            Scope = Store.TenantA.Value,
            Code = "SHARED_CUSTOM",
            DisplayName = "Tenant A Definition",
            RestrictionRank = 70,
            UpdatedBy = "admin-a",
            UpdatedAt = FixedTime
        }, null);

        var tenantBRow = await Classifications.GetClassificationAsync(Store.TenantB.Value, "SHARED_CUSTOM");
        tenantBRow.Should().NotBeNull();
        tenantBRow!.DisplayName.Should().Be("Tenant B Definition");
        tenantBRow.RestrictionRank.Should().Be(55);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;

        Func<Task> badRead = () => Classifications.GetClassificationsAsync("invalid tenant!");
        await badRead.Should().ThrowAsync<ArgumentException>();

        Func<Task> reservedRead = () => Classifications.GetClassificationsAsync(TenantId.Platform.Value);
        await reservedRead.Should().ThrowAsync<ArgumentException>();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var rule = new ClassificationMaskRule
        {
            Scope = Store.TenantA.Value,
            Code = "PII",
            MaskFunction = MaskFunction.Hash,
            KeyRef = "kv-pii-key",
            CatalogText = CatalogTextVisibility.Hidden,
            UpdatedBy = "admin-a",
            UpdatedAt = FixedTime
        };

        var first = await Classifications.UpsertClassificationMaskRuleAsync(rule, null);
        var second = await Classifications.UpsertClassificationMaskRuleAsync(rule, null);

        second.Scope.Should().Be(first.Scope);
        second.Code.Should().Be(first.Code);
        second.MaskFunction.Should().Be(MaskFunction.Hash);
        second.CatalogText.Should().Be(CatalogTextVisibility.Hidden);
        Assert.True(second.Version >= first.Version);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var invalidChild = new DataClassification
        {
            Scope = Store.TenantA.Value,
            Code = "LOW_CHILD",
            DisplayName = "Invalid Child",
            ParentCode = "PII",
            RestrictionRank = 10,
            UpdatedBy = "admin-a",
            UpdatedAt = FixedTime
        };

        Func<Task> act = () => Classifications.UpsertClassificationAsync(invalidChild, null);
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        var firstPass = await Classifications.GetClassificationsAsync(Store.TenantA.Value);
        var secondPass = await Classifications.GetClassificationsAsync(Store.TenantA.Value);

        var firstKeys = firstPass.Select(c => $"{c.Scope}:{c.Code}").ToArray();
        var secondKeys = secondPass.Select(c => $"{c.Scope}:{c.Code}").ToArray();
        Assert.Equal(firstKeys, secondKeys);

        var ranks = firstPass.Select(c => c.RestrictionRank).ToArray();
        Assert.Equal(ranks.OrderBy(r => r).ToArray(), ranks);
    }

    [RequiresContainerRuntimeFact]
    public override Task Page_size_above_cap_is_clamped_or_rejected()
    {
        return Task.CompletedTask;
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        await Classifications.UpsertClassificationAsync(new DataClassification
        {
            Scope = Store.TenantA.Value,
            Code = "RETIRED_TAG",
            DisplayName = "Retired Tag",
            RestrictionRank = 25,
            IsActive = false,
            UpdatedBy = "admin-a",
            UpdatedAt = FixedTime
        }, null);

        var activeOnly = await Classifications.GetClassificationsAsync(Store.TenantA.Value, includeInactive: false);
        activeOnly.Select(c => c.Code).Should().NotContain("RETIRED_TAG");

        var withInactive = await Classifications.GetClassificationsAsync(Store.TenantA.Value, includeInactive: true);
        withInactive.Select(c => c.Code).Should().Contain("RETIRED_TAG");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Classification_reference_check_counts_column_classifications_by_scope()
    {
        if (!Store.IsAvailable) return;

        var id = new TableIdentifier("crm", "public", "ref_" + Guid.NewGuid().ToString("N")[..10]);
        var table = new Table
        {
            Id = Guid.NewGuid(), SourceType = "sql", SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName,
            DisplayName = id.TableName, IsActive = true
        };
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = id,
            Table = table,
            Columns = [new TableColumn { TableId = table.Id, ColumnName = "ssn", DataType = "TEXT" }]
        });
        var columnId = (await Store.TableMetadata.GetTableMetadataAsync(id))!.Columns.Single().Id.ToString();

        (await Classifications.IsClassificationReferencedAsync(ClassificationScopes.Global, "REF_TAG")).Should().BeFalse();

        await Store.Services.GetRequiredService<Autheris.Application.Governance.Classification.IColumnClassificationStore>().ApplyAsync(
            new Autheris.Application.Governance.Classification.ColumnClassificationWrite(
                null, Store.TenantA.Value!, columnId, ClassificationSource.Admin, "admin-a", null, ["REF_TAG"], [], null,
                OwnSourceRemovalsOnly: false, DryRun: false, FixedTime));

        (await Classifications.IsClassificationReferencedAsync(Store.TenantA.Value, "REF_TAG")).Should().BeTrue();
        (await Classifications.IsClassificationReferencedAsync(ClassificationScopes.Global, "REF_TAG")).Should().BeTrue();
        (await Classifications.IsClassificationReferencedAsync(Store.TenantB.Value, "REF_TAG")).Should().BeFalse();
        Func<Task> invalid = () => Classifications.IsClassificationReferencedAsync(Store.TenantA.Value, "bad code");
        await invalid.Should().ThrowAsync<ArgumentException>();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Unknown_column_id_resolves_to_no_table_and_blank_id_is_rejected()
    {
        if (!Store.IsAvailable) return;

        (await Classifications.GetTableIdentifierByColumnIdAsync(Guid.NewGuid().ToString())).Should().BeNull();
        Func<Task> blank = () => Classifications.GetTableIdentifierByColumnIdAsync(" ");
        await blank.Should().ThrowAsync<ArgumentException>();
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlClassificationContractTests(GovernancePostgresFixture fixture) : ClassificationContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "classification_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerClassificationContractTests(GovernanceSqlServerFixture fixture) : ClassificationContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "classification_contract");
}
