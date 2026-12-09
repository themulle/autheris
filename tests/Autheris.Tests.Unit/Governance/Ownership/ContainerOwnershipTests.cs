namespace Autheris.Tests.Unit.Governance.Ownership;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Security;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Identity;
using Autheris.Application.Products;
using Autheris.Tests.Unit.Products;
using Autheris.Domain.Identity;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ContainerOwnershipTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly Sid OwnerGroup = new("S-1-5-21-1-2-3-500");
    private static readonly Sid Member = new("S-1-5-21-1-2-3-1001");

    private sealed class StubDomains : IGovernanceDomainRepository
    {
        public ContainerDefaults Container { get; set; } = ContainerDefaults.Unassigned;
        public bool Throw { get; set; }
        public TenantId? SeenTenant { get; private set; }

        public int SingleCalls { get; private set; }
        public int BatchCalls { get; private set; }

        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            SingleCalls++;
            SeenTenant = tenant;
            return Throw ? throw new InvalidOperationException("store down") : Task.FromResult(Container);
        }

        public Task<IReadOnlyDictionary<Guid, ContainerDefaults>> GetContainersForTablesAsync(
            TenantId tenant, IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default)
        {
            BatchCalls++;
            SeenTenant = tenant;
            if (Throw)
            {
                throw new InvalidOperationException("store down");
            }

            IReadOnlyDictionary<Guid, ContainerDefaults> result = tableIds.ToDictionary(id => id, _ => Container);
            return Task.FromResult(result);
        }

        public GovernanceDomain? Domain { get; set; }

        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(Domain is { } d && d.Id == domainId && d.Tenant == tenant ? d : null);
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(
            TenantId tenant, Guid tableId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task SetTableProtectionAsync(
            TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private static TableMetadata Meta(string? ownerTenant = "tenant-a", bool active = true) => new()
    {
        Identifier = Orders,
        OwnerTenantId = ownerTenant,
        Table = new Table { TableName = "orders", SchemaName = "public", IsActive = active }
    };

    private static ContainerDefaults Assigned(Sid? owner) =>
        new(new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), owner, ProtectionClass.Internal, CatalogVisibilityMode.OnRequest);

    private static IScimGroupStore GroupsOf(params string[] groupSids)
    {
        var store = Substitute.For<IScimGroupStore>();
        store.GetEffectiveGroupSidsForUserAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(new EffectiveScimGroupsResult(new HashSet<string>(groupSids), false));
        return store;
    }

    private static IIdentityRealmRegistry Realms(params string[] realmIds)
    {
        var registry = Substitute.For<IIdentityRealmRegistry>();
        registry.GetAllRealms().Returns(realmIds.Select(id => new IdentityRealm(id, IdentityRealmKind.EntraWorkforce, TenantBindingSpecification.Fixed(Tenant))).ToList());
        return registry;
    }

    private static ContainerOwnership Create(StubDomains domains, TableMetadata? meta, IScimGroupStore? groups = null, IIdentityRealmRegistry? realms = null) =>
        new(meta is null ? new InMemoryTableMetadataRepository() : new InMemoryTableMetadataRepository(meta), domains, groups, realms ?? Realms("realm-1"));

    [Fact]
    public async Task Unassigned_table_has_no_owner()
    {
        var domains = new StubDomains();
        var sut = Create(domains, Meta(), GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Unknown_table_has_no_owner()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = Create(domains, meta: null, GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
    }

    [Fact]
    public async Task Container_without_owner_group_has_no_owner()
    {
        var domains = new StubDomains { Container = Assigned(null) };
        var sut = Create(domains, Meta(), GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Resolution_failure_is_not_owner()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup), Throw = true };
        var sut = Create(domains, Meta(), GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Degraded_groups_are_not_owner()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var store = Substitute.For<IScimGroupStore>();
        store.GetEffectiveGroupSidsForUserAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(new EffectiveScimGroupsResult(new HashSet<string> { OwnerGroup.Value }, MaxDepthExceeded: true));
        var sut = Create(domains, Meta(), store);

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
    }

    [Fact]
    public async Task Group_store_failure_is_not_owner()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var store = Substitute.For<IScimGroupStore>();
        store.GetEffectiveGroupSidsForUserAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns<EffectiveScimGroupsResult>(_ => throw new InvalidOperationException("down"));
        var sut = Create(domains, Meta(), store);

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
    }

    [Fact]
    public async Task Member_of_owner_group_is_owner_and_non_member_is_not()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };

        (await Create(domains, Meta(), GroupsOf(OwnerGroup.Value)).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeTrue();
        (await Create(domains, Meta(), GroupsOf("S-1-5-21-9-9-9-1")).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await Create(domains, Meta(), groups: null).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
    }

    [Fact]
    public async Task Owner_group_itself_is_owner_and_blank_sid_is_not()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = Create(domains, Meta(), groups: null);

        (await sut.IsAuthorizedApproverForTableAsync(Orders, OwnerGroup)).ShouldBeTrue();
        (await sut.IsAuthorizedApproverForTableAsync(Orders, default)).ShouldBeFalse();
    }

    [Fact]
    public async Task Owner_listing_maps_to_the_owner_group_sid()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = Create(domains, Meta(), GroupsOf());

        var owners = await sut.GetDataOwnersForTableAsync(Orders);
        owners.Count.ShouldBe(1);
        owners[0].AdSid.ShouldBe(OwnerGroup);
        (await ((IContainerOwnership)sut).GetAuthorizedApproverSidsForTableAsync(Orders, DateTimeOffset.UtcNow)).ShouldContain(OwnerGroup.Value);
    }

    [Fact]
    public async Task Tenant_comes_from_the_target_table()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = Create(domains, Meta(ownerTenant: "tenant-b"), GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeTrue();
        domains.SeenTenant.ShouldBe(new TenantId("tenant-b"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Table_without_an_owner_tenant_has_no_owner_when_no_catalog_owner_is_configured(string? ownerTenant)
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = Create(domains, Meta(ownerTenant: ownerTenant), GroupsOf(OwnerGroup.Value));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await sut.IsAuthorizedApproverForTableAsync(Orders, OwnerGroup)).ShouldBeFalse();
        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
        domains.SeenTenant.ShouldBeNull("no container is read without an owner tenant or a configured catalog owner");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Table_without_an_owner_tenant_belongs_to_the_configured_catalog_owner_tenant(string? ownerTenant)
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = new ContainerOwnership(
            new InMemoryTableMetadataRepository(Meta(ownerTenant: ownerTenant)), domains, GroupsOf(OwnerGroup.Value), Realms("realm-1"),
            catalogOwnerTenant: new TenantId("catalog-owner"));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeTrue();
        domains.SeenTenant.ShouldBe(new TenantId("catalog-owner"));
    }

    [Fact]
    public async Task Table_with_an_owner_tenant_never_uses_the_catalog_owner_tenant()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = new ContainerOwnership(
            new InMemoryTableMetadataRepository(Meta(ownerTenant: "tenant-b")), domains, GroupsOf(OwnerGroup.Value), Realms("realm-1"),
            catalogOwnerTenant: new TenantId("catalog-owner"));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeTrue();
        domains.SeenTenant.ShouldBe(new TenantId("tenant-b"));
    }

    [Theory]
    [InlineData("bad tenant/../x")]
    [InlineData("_reserved")]
    public async Task Table_with_an_invalid_owner_tenant_has_no_owner_and_never_falls_back(string ownerTenant)
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = new ContainerOwnership(
            new InMemoryTableMetadataRepository(Meta(ownerTenant: ownerTenant)), domains, GroupsOf(OwnerGroup.Value), Realms("realm-1"),
            catalogOwnerTenant: new TenantId("catalog-owner"));

        (await sut.IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await sut.IsAuthorizedApproverForTableAsync(Orders, OwnerGroup)).ShouldBeFalse();
        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
        domains.SeenTenant.ShouldBeNull("no container is read for a table without a valid owner tenant");
    }

    [Fact]
    public async Task Unqualified_identifier_resolves_groups_only_in_the_single_configured_realm()
    {
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var store = GroupsOf(OwnerGroup.Value);

        (await Create(domains, Meta(), store, Realms("realm-1")).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeTrue();
        await store.Received().GetEffectiveGroupSidsForUserAsync(Tenant, "realm-1", Member.Value, Arg.Any<int>(), Arg.Any<CancellationToken>());

        // Several realms (or none): an unqualified identifier is ambiguous and is never a member; no default realm is assumed.
        var ambiguous = GroupsOf(OwnerGroup.Value);
        (await Create(domains, Meta(), ambiguous, Realms("realm-1", "realm-2")).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        (await Create(domains, Meta(), ambiguous, Realms()).IsAuthorizedApproverForTableAsync(Orders, Member)).ShouldBeFalse();
        await ambiguous.DidNotReceiveWithAnyArgs().GetEffectiveGroupSidsForUserAsync(default, default!, default!, default, default);

        // A realm-qualified identifier names its realm.
        var qualified = GroupsOf(OwnerGroup.Value);
        (await Create(domains, Meta(), qualified, Realms("realm-1", "realm-2")).IsAuthorizedApproverForTableAsync(Orders, new Sid("realm-2|" + Member.Value))).ShouldBeTrue();
        await qualified.Received().GetEffectiveGroupSidsForUserAsync(Tenant, "realm-2", Member.Value, Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Batch_reads_resolve_tables_containers_and_groups_once()
    {
        var other = new TableIdentifier("sales", "public", "returns");
        var third = new TableIdentifier("sales", "public", "unknown");
        var metas = new InMemoryTableMetadataRepository(Meta(), new TableMetadata
        {
            Identifier = other,
            OwnerTenantId = "tenant-a",
            Table = new Table { TableName = "returns", SchemaName = "public", IsActive = true }
        });
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var store = GroupsOf(OwnerGroup.Value);
        var sut = new ContainerOwnership(metas, domains, store, Realms("realm-1"));

        var owned = await ((IContainerOwnership)sut).GetOwnedOrDelegatedTablesAsync(Member, [Orders, other, third], DateTimeOffset.UtcNow);
        var owners = await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders, other, third]);

        owned.ShouldBe([Orders, other], ignoreOrder: true);
        owners[Orders].ShouldHaveSingleItem().AdSid.ShouldBe(OwnerGroup);
        owners[third].ShouldBeEmpty();
        domains.BatchCalls.ShouldBe(2, "one set-based container read per batch call");
        domains.SingleCalls.ShouldBe(0, "no per-table container read");
        await store.Received(1).GetEffectiveGroupSidsForUserAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Batch_reads_use_the_structural_catalog_batch_without_the_overlay()
    {
        // Issue #1009 (4A): ownership needs only the table entity and its owner tenant; the overlay-applying batch read costs several
        // statements per table and made the catalog page grow with its page size.
        var metas = Substitute.For<ITableMetadataRepository>();
        metas.GetStructuralTableMetadataBatchAsync(Arg.Any<IReadOnlyList<TableIdentifier>>(), Arg.Any<CancellationToken>())
            .Returns(call => Task.FromResult<IReadOnlyList<TableMetadata?>>(
                call.Arg<IReadOnlyList<TableIdentifier>>().Select(t => t == Orders ? Meta() : null).ToList()));
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = new ContainerOwnership(metas, domains, GroupsOf(OwnerGroup.Value), Realms("realm-1"));
        var unknown = new TableIdentifier("sales", "public", "unknown");

        var owners = await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders, unknown]);
        var owned = await ((IContainerOwnership)sut).GetOwnedOrDelegatedTablesAsync(Member, [Orders, unknown], DateTimeOffset.UtcNow);

        owners[Orders].ShouldHaveSingleItem().AdSid.ShouldBe(OwnerGroup);
        owners[unknown].ShouldBeEmpty();
        owned.ShouldBe([Orders]);
        await metas.Received(2).GetStructuralTableMetadataBatchAsync(Arg.Any<IReadOnlyList<TableIdentifier>>(), Arg.Any<CancellationToken>());
        await metas.DidNotReceiveWithAnyArgs().GetTableMetadataBatchAsync(default!, default);
        await metas.DidNotReceiveWithAnyArgs().GetTableMetadataAsync(default!, default);
    }

    [Fact]
    public async Task Structural_batch_read_failure_is_not_owner()
    {
        var metas = Substitute.For<ITableMetadataRepository>();
        metas.GetStructuralTableMetadataBatchAsync(Arg.Any<IReadOnlyList<TableIdentifier>>(), Arg.Any<CancellationToken>())
            .Returns<IReadOnlyList<TableMetadata?>>(_ => throw new InvalidOperationException("catalog down"));
        var domains = new StubDomains { Container = Assigned(OwnerGroup) };
        var sut = new ContainerOwnership(metas, domains, GroupsOf(OwnerGroup.Value), Realms("realm-1"));

        (await ((IContainerOwnership)sut).GetOwnedOrDelegatedTablesAsync(OwnerGroup, [Orders], DateTimeOffset.UtcNow)).ShouldBeEmpty();
        (await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders]))[Orders].ShouldBeEmpty();
        domains.BatchCalls.ShouldBe(0);
    }

    private static readonly Sid ProductGroup = new("S-1-5-21-1-2-3-777");

    private static async Task<(ContainerOwnership Sut, TableMetadata Meta)> ProductSetupAsync(
        Sid? productOwner, IScimGroupStore? groups, StubDomains domains)
    {
        var productId = Guid.NewGuid();
        var product = new DataProduct(
            productId, Tenant, "sales", "orders_view", DataProductKind.View, "SELECT 1", "h",
            [Orders], [], Member, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, productOwner);
        var repo = new InMemoryDataProductRepository();
        await repo.CreateProductAsync(product, new DataProductVersion(productId, 1, "h", "SELECT 1", Member, product.Authority, DateTimeOffset.UnixEpoch));
        var meta = new TableMetadata
        {
            Identifier = Orders,
            OwnerTenantId = Tenant.Value,
            Table = new Table { Id = productId, TableName = "orders", SchemaName = "public", IsActive = true, SourceName = ProductSource.Name }
        };
        var sut = new ContainerOwnership(new InMemoryTableMetadataRepository(meta), domains, groups, Realms("realm-1"), products: repo);
        return (sut, meta);
    }

    [Fact]
    public async Task Product_without_domain_shows_its_owner_group_sid_as_id()
    {
        var (sut, _) = await ProductSetupAsync(ProductGroup, GroupsOf(), new StubDomains());

        var owners = await sut.GetDataOwnersForTableAsync(Orders);

        owners.Count.ShouldBe(1);
        owners[0].AdSid.ShouldBe(ProductGroup);
        (await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders]))[Orders][0].AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task Product_in_domain_with_other_owner_group_shows_the_product_group()
    {
        var (sut, _) = await ProductSetupAsync(ProductGroup, GroupsOf(), new StubDomains { Container = Assigned(OwnerGroup) });

        (await sut.GetDataOwnersForTableAsync(Orders)).Single().AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task Product_owner_group_known_to_scim_shows_its_name()
    {
        var groups = GroupsOf();
        groups.GetGroupDisplayNameBySidAsync(Tenant, ProductGroup, Arg.Any<CancellationToken>()).Returns("  Sales Team ");
        var (sut, _) = await ProductSetupAsync(ProductGroup, groups, new StubDomains());

        var owner = (await sut.GetDataOwnersForTableAsync(Orders)).Single();

        owner.DisplayName.ShouldBe("Sales Team");
        owner.AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task Product_owner_group_unknown_to_scim_has_empty_name_and_id()
    {
        var (sut, _) = await ProductSetupAsync(ProductGroup, GroupsOf(), new StubDomains());

        var owner = (await sut.GetDataOwnersForTableAsync(Orders)).Single();

        owner.DisplayName.ShouldBeEmpty();
        owner.AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task Product_owners_match_the_approver_resolution_source()
    {
        var (sut, _) = await ProductSetupAsync(ProductGroup, GroupsOf(), new StubDomains { Container = Assigned(OwnerGroup) });

        var owners = await sut.GetDataOwnersForTableAsync(Orders);
        var approvers = await ((IContainerOwnership)sut).GetAuthorizedApproverSidsForTableAsync(Orders, DateTimeOffset.UtcNow);

        approvers.ShouldContain(owners.Single().AdSid.Value);
        approvers.ShouldNotContain(OwnerGroup.Value);
    }

    [Fact]
    public async Task Domain_owner_without_contact_shows_group_name_and_domain_contact_stays_unchanged()
    {
        var groups = GroupsOf();
        groups.GetGroupDisplayNameBySidAsync(Tenant, OwnerGroup, Arg.Any<CancellationToken>()).Returns("Finance");
        var sut = Create(new StubDomains { Container = Assigned(OwnerGroup) }, Meta(), groups);

        (await sut.GetDataOwnersForTableAsync(Orders)).Single().DisplayName.ShouldBe("Finance");
    }

    [Fact]
    public async Task ProductOwner_DisplayName_NeverContainsSid()
    {
        var (unknown, _) = await ProductSetupAsync(ProductGroup, GroupsOf(), new StubDomains());
        var throwing = GroupsOf();
        throwing.GetGroupDisplayNameBySidAsync(Arg.Any<TenantId>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns<string?>(_ => throw new InvalidOperationException("down"));
        var (failing, _) = await ProductSetupAsync(ProductGroup, throwing, new StubDomains());
        var (noStore, _) = await ProductSetupAsync(ProductGroup, null, new StubDomains());

        foreach (var sut in new[] { unknown, failing, noStore })
        {
            var name = (await sut.GetDataOwnersForTableAsync(Orders)).Single().DisplayName;
            name.ShouldNotContain(ProductGroup.Value);
            name.ShouldBeEmpty();
        }
    }

    [Fact]
    public async Task GroupNameLookupFailure_YieldsEmptyDisplayNameWithId()
    {
        var groups = GroupsOf();
        groups.GetGroupDisplayNameBySidAsync(Arg.Any<TenantId>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns<string?>(_ => throw new InvalidOperationException("scim down"));
        var (sut, _) = await ProductSetupAsync(ProductGroup, groups, new StubDomains());

        var owner = (await sut.GetDataOwnersForTableAsync(Orders)).Single();

        owner.DisplayName.ShouldBeEmpty();
        owner.AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task GroupNameLookup_UsesOwnerTenant()
    {
        var groups = GroupsOf();
        var (sut, _) = await ProductSetupAsync(ProductGroup, groups, new StubDomains());

        await sut.GetDataOwnersForTableAsync(Orders, new TenantId("tenant-a"));

        await groups.Received(1).GetGroupDisplayNameBySidAsync(Tenant, ProductGroup, Arg.Any<CancellationToken>());
        await groups.DidNotReceive().GetGroupDisplayNameBySidAsync(Arg.Is<TenantId>(t => t != Tenant), Arg.Any<Sid>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ProductWithoutOwnerGroup_DoesNotFallBackToDomainOwner()
    {
        var (sut, _) = await ProductSetupAsync(null, GroupsOf(), new StubDomains { Container = Assigned(OwnerGroup) });

        (await sut.GetDataOwnersForTableAsync(Orders)).ShouldBeEmpty();
        (await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders]))[Orders].ShouldBeEmpty();
    }

    private static async Task<ContainerOwnership> ProductOverDomainTableAsync(Sid productOwner, StubDomains domains, IScimGroupStore? groups = null)
    {
        var productId = Guid.NewGuid();
        var baseTable = new TableIdentifier("sales", "public", "order_lines");
        var product = new DataProduct(
            productId, Tenant, "sales", "orders_view", DataProductKind.View, "SELECT 1", "h",
            [baseTable], [], Member, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, productOwner);
        var repo = new InMemoryDataProductRepository();
        await repo.CreateProductAsync(product, new DataProductVersion(productId, 1, "h", "SELECT 1", Member, product.Authority, DateTimeOffset.UnixEpoch));
        var productMeta = new TableMetadata
        {
            Identifier = Orders,
            OwnerTenantId = Tenant.Value,
            Table = new Table { Id = productId, TableName = "orders", SchemaName = "public", IsActive = true, SourceName = ProductSource.Name }
        };
        var baseMeta = new TableMetadata
        {
            Identifier = baseTable,
            OwnerTenantId = Tenant.Value,
            Table = new Table { Id = Guid.NewGuid(), TableName = "order_lines", SchemaName = "public", IsActive = true }
        };
        return new ContainerOwnership(new InMemoryTableMetadataRepository(productMeta, baseMeta), domains, groups ?? GroupsOf(), Realms("realm-1"), products: repo);
    }

    private static (StubDomains Domains, GovernanceDomain Domain) DomainOwnedBy(Sid owner, string contact)
    {
        var container = Assigned(owner);
        var domain = new GovernanceDomain(
            container.Container.Id, Tenant, "sales", null, contact, owner, ProtectionClass.Internal, CatalogVisibilityMode.OnRequest, false, 1,
            DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);
        return (new StubDomains { Container = container, Domain = domain }, domain);
    }

    [Fact]
    public async Task Product_owner_shows_the_contact_of_its_base_table_domain_owned_by_the_same_group()
    {
        var (domains, _) = DomainOwnedBy(ProductGroup, "Sales Analytics Team");
        var sut = await ProductOverDomainTableAsync(ProductGroup, domains);

        var owner = (await sut.GetDataOwnersForTableAsync(Orders)).Single();

        owner.DisplayName.ShouldBe("Sales Analytics Team");
        owner.AdSid.ShouldBe(ProductGroup);
        (await ((IContainerOwnership)sut).GetDataOwnersForTablesAsync([Orders]))[Orders].Single().DisplayName.ShouldBe("Sales Analytics Team");
    }

    [Fact]
    public async Task Product_owner_name_never_uses_contact_of_a_domain_owned_by_another_group()
    {
        var (domains, _) = DomainOwnedBy(OwnerGroup, "Other Team <other@example.com>");
        var groups = GroupsOf();
        var sut = await ProductOverDomainTableAsync(ProductGroup, domains, groups);

        var owner = (await sut.GetDataOwnersForTableAsync(Orders)).Single();

        owner.DisplayName.ShouldBeEmpty();
        owner.Email.ShouldBeEmpty();
        owner.AdSid.ShouldBe(ProductGroup);
    }

    [Fact]
    public async Task Product_owner_without_matching_domain_contact_still_shows_the_scim_group_name()
    {
        var (domains, _) = DomainOwnedBy(OwnerGroup, "Other Team");
        var groups = GroupsOf();
        groups.GetGroupDisplayNameBySidAsync(Tenant, ProductGroup, Arg.Any<CancellationToken>()).Returns("Sales Team");
        var sut = await ProductOverDomainTableAsync(ProductGroup, domains, groups);

        (await sut.GetDataOwnersForTableAsync(Orders)).Single().DisplayName.ShouldBe("Sales Team");
    }
}
