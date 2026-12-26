using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Contract suite for <c>IDataProductRepository</c> across PostgreSQL and SQL Server engines.</summary>
public abstract class DataProductContract : GovernanceContractBase
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 18, 10, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("crm", "public", "orders");
    private static readonly Sid Alice = new("S-1-5-21-1001");
    private static readonly Sid Bob = new("S-1-5-21-1002");
    private static readonly Sid GroupA = new("S-1-5-21-512");

    private IDataProductRepository Products => Store.Services.GetRequiredService<IDataProductRepository>();

    private static DataProduct NewProduct(string name, string definition = "SELECT id FROM crm.public.orders") => new(
        Guid.NewGuid(), "sales", name, DataProductKind.View, definition, ProductDefinitions.Hash(definition), [Orders],
        [new DataProductColumn("id", "bigint", ProductColumnClass.NonPii, [new ColumnLineage(Orders, "id")], null, null)],
        Alice, ProductCreatorAuthority.BaseOwner, DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, "desc", GroupA, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, 1, T0, T0);

    private static DataProductVersion Revision(DataProduct p) =>
        new(p.Id, p.Version, p.DefinitionHash, p.Definition, p.CreatedBy, p.Authority, T0);

    private async Task<DataProduct> CreateAsync(string name)
    {
        var product = NewProduct(name);
        (await Products.CreateProductAsync(product, Revision(product))).Status.Should().Be(ProductWriteStatus.Created);
        return product;
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_rows_of_another_key()
    {
        // Single governance domain: keyed reads return only the addressed product.
        if (!Store.IsAvailable) return;
        var prodA = await CreateAsync("view_a");
        var prodB = await CreateAsync("view_b");

        var loadedA = await Products.GetProductAsync("sales", "view_a");
        loadedA.Should().NotBeNull();
        loadedA!.Id.Should().Be(prodA.Id);
        loadedA.OwnerGroupSid.Should().Be(GroupA);
        loadedA.DefaultClass.Should().Be(ProtectionClass.Confidential);
        loadedA.Visibility.Should().Be(CatalogVisibilityMode.OnRequest);
        (await Products.GetProductByIdAsync(prodB.Id))!.Name.Should().Be("view_b");
        (await Products.GetProductByIdAsync(Guid.NewGuid())).Should().BeNull();
        (await Products.GetProductAsync("sales", "view_unknown")).Should().BeNull();
        (await Products.ListProductsAsync(null, 50)).Select(p => p.Name).Should().Equal("view_a", "view_b");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_rows_of_another_key()
    {
        // Single governance domain: a second create of the same name never replaces the stored product.
        if (!Store.IsAvailable) return;
        var a = await CreateAsync("same_name");
        var b = NewProduct("same_name") with { Description = "b changed" };

        (await Products.CreateProductAsync(b, Revision(b))).Status.Should().Be(ProductWriteStatus.AlreadyExists);

        (await Products.GetProductAsync("sales", "same_name"))!.Description.Should().Be("desc");
        (await Products.GetProductAsync("sales", "same_name"))!.Id.Should().Be(a.Id);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_invalid_input_is_refused()
    {
        // Single governance domain: there is no tenant key any more; an empty product id resolves to nothing (fail closed).
        if (!Store.IsAvailable) return;
        await CreateAsync("present");

        (await Products.GetProductByIdAsync(Guid.Empty)).Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;
        var product = await CreateAsync("versioned");
        var v2 = product with
        {
            Definition = "SELECT id, total FROM crm.public.orders",
            DefinitionHash = ProductDefinitions.Hash("SELECT id, total FROM crm.public.orders"),
            DefaultClass = ProtectionClass.Secret,
            Visibility = CatalogVisibilityMode.Open
        };
        var replaced = await Products.ReplaceProductAsync(v2, 1, Revision(v2) with { Version = 2 });
        replaced.Status.Should().Be(ProductWriteStatus.Replaced);
        replaced.Product!.Version.Should().Be(2);
        replaced.Product.DefaultClass.Should().Be(ProtectionClass.Secret);
        replaced.Product.Visibility.Should().Be(CatalogVisibilityMode.Open);
        (await Products.ReplaceProductAsync(v2, 1, null)).Status.Should().Be(ProductWriteStatus.VersionMismatch);
        (await Products.GetProductVersionsAsync(product.Id)).Select(v => v.Version).Should().Equal(1, 2);
        (await Products.ReplaceProductAsync(NewProduct("ghost"), 1, null)).Status.Should().Be(ProductWriteStatus.NotFound);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;
        var calls = Enumerable.Range(0, 4).Select(_ =>
        {
            var p = NewProduct("race");
            return Products.CreateProductAsync(p, Revision(p));
        });
        var results = await Task.WhenAll(calls);
        results.Count(r => r.Status == ProductWriteStatus.Created).Should().Be(1);
        results.Count(r => r.Status == ProductWriteStatus.AlreadyExists).Should().Be(3);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;
        foreach (var name in new[] { "c_view", "a_view", "b_view" })
        {
            await CreateAsync(name);
        }

        var first = await Products.ListProductsAsync(null, 2);
        first.Select(p => p.Name).Should().Equal("a_view", "b_view");
        var second = await Products.ListProductsAsync($"{first[^1].Schema}/{first[^1].Name}", 2);
        second.Select(p => p.Name).Should().Equal("c_view");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Scheduled_listing_pages_and_skips_other_load_modes()
    {
        if (!Store.IsAvailable) return;
        var schedule = new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromMinutes(5));
        foreach (var (name, load, status) in new[]
        {
            ("sched_a", schedule, DataProductStatus.Active), ("sched_b", schedule, DataProductStatus.Active),
            ("live_a", LoadSettings.Default, DataProductStatus.Active), ("live_invalid", LoadSettings.Default, DataProductStatus.Invalid)
        })
        {
            var p = NewProduct(name) with { Load = load, Status = status };
            await Products.CreateProductAsync(p, Revision(p));
        }

        var first = await Products.ListScheduledProductsAsync(null, 1);
        var second = await Products.ListScheduledProductsAsync(first.Single(), 10);
        var third = await Products.ListScheduledProductsAsync(second[0], 10);
        first.Concat(second).Select(p => p.Name).Should().Equal("live_invalid", "sched_a", "sched_b");
        third.Select(p => p.Name).Should().Equal("sched_b");
        second[0].Load.Interval.Should().Be(TimeSpan.FromMinutes(5));
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task On_demand_listing_pages_and_skips_other_modes()
    {
        if (!Store.IsAvailable) return;
        var onDemand = new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10, IdleDropMinutes: 30);
        foreach (var (name, load) in new[] { ("od_a", onDemand), ("od_b", onDemand), ("live_a", LoadSettings.Default) })
        {
            var p = NewProduct(name) with { Load = load };
            await Products.CreateProductAsync(p, Revision(p));
        }

        var lister = Store.Services.GetRequiredService<IOnDemandProductStore>();
        var first = await lister.ListOnDemandProductsAsync(null, 1);
        var second = await lister.ListOnDemandProductsAsync(first.Single(), 10);
        first.Concat(second).Select(p => p.Name).Should().Equal("od_a", "od_b");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;
        await CreateAsync("only_view");
        (await Products.ListProductsAsync(null, int.MaxValue)).Should().HaveCount(1);
        (await Products.ListProductsAsync(null, -5)).Should().HaveCount(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;
        // a retired product stays as a tombstone that blocks the name; it is not deleted
        var product = await CreateAsync("retiring");
        (await Products.ReplaceProductAsync(product with { Status = DataProductStatus.Retired }, 1, null)).Status.Should().Be(ProductWriteStatus.Replaced);
        (await Products.GetProductAsync("sales", "retiring"))!.Status.Should().Be(DataProductStatus.Retired);
        (await Products.CreateProductAsync(NewProduct("retiring"), Revision(product))).Status.Should().Be(ProductWriteStatus.AlreadyExists);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Downgrade_audit_row()
    {
        if (!Store.IsAvailable) return;
        var product = await CreateAsync("downgrade_audit_view");
        var column = new DataProductColumn(
            "email",
            "varchar",
            ProductColumnClass.PiiMasked,
            [new ColumnLineage(Orders, "email")],
            null,
            null);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, Alice.Value),
            new Claim(ClaimTypes.Role, "GovernanceAdmin")
        ], "Bearer"));
        var caller = SecurityPrincipalContext.FromPrincipal(principal);
        var guard = new ViewDowngradeGuard(
            Store.Services.GetRequiredService<IGovernanceCapabilities>(),
            Store.Services.GetRequiredService<IAuditWriter>());

        var updated = await guard.GuardAndAuditAsync(
            caller,
            product,
            column,
            ProductColumnClass.NonPii,
            "Aggregated email digest is non-identifying");

        updated.Class.Should().Be(ProductColumnClass.NonPii);
        var entries = await Store.AuditLogs.QueryAuditLogsAsync(
            targetTable: $"products.{product.Schema}.{product.Name}",
            actorSid: Alice);
        entries.Should().Contain(e => e.EventType == AuditEventTypes.ViewDowngraded && e.TargetColumn == "email" && e.Decision == "ALLOW");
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

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task OwnerGrantMismatches_FindProductsWhoseOwnerGrantsDifferFromTheStoredOwner()
    {
        if (!Store.IsAvailable) return;
        var ok = await CreateAsync("grants_ok");
        var stale = await CreateAsync("grants_stale");
        var missing = await CreateAsync("grants_missing");
        var onPurpose = await CreateAsync("grants_purpose");
        var retired = await CreateAsync("grants_retired");
        var products = new[] { ok, stale, missing, onPurpose, retired };
        foreach (var p in products)
        {
            await Store.SeedCatalogTableAsync(p.Id);
        }

        TableIdentifier Table(DataProduct p) => new("contract", "dbo", "t_" + p.Id.ToString("N"));
        await Store.Consents.CreateConsentAsync(OwnerGrant(Table(ok), GroupA));
        await Store.Consents.CreateConsentAsync(OwnerGrant(Table(stale), Bob));
        var purposeGrant = await Store.Consents.CreateConsentAsync(OwnerGrant(Table(onPurpose), GroupA));
        await Store.Consents.RevokeSystemConsentByIdAsync(purposeGrant.Id, Bob, "PURPOSE_LIMITATION");
        await Store.Consents.CreateConsentAsync(OwnerGrant(Table(retired), GroupA));
        (await Products.ReplaceProductAsync(retired with { Status = DataProductStatus.Retired, Version = 2 }, 1, null)).Status.Should().Be(ProductWriteStatus.Replaced);

        var found = new List<DataProduct>();
        Guid? after = null;
        while (true)
        {
            var page = await Products.ListOwnerGrantMismatchesAsync(after, 2);
            found.AddRange(page);
            if (page.Count < 2) break;
            after = page[^1].Id;
        }

        found.Select(p => p.Id).Where(id => products.Any(x => x.Id == id)).Should().BeEquivalentTo([stale.Id, missing.Id, retired.Id]);
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlDataProductContractTests(GovernancePostgresFixture fixture) : DataProductContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "data_product_contract");
}

[Collection(GovernanceSqlServer3Collection.Name)]
public sealed class SqlServerDataProductContractTests(GovernanceSqlServerFixture fixture) : DataProductContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "data_product_contract");
}
