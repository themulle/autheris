using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Grants;

public sealed partial class OwnerGrantSynchronizerTests
{
    private (
        GovernanceDomainService Service,
        FakeGovernanceDomainRepository Domains,
        InMemoryTableMetadataRepository Tables,
        FakeOwnerConsentRepository Consents,
        InMemoryAuditWriter Audit,
        InMemoryDataProductRepository Products,
        ContainerOwnerGrantReconciler Reconciler) BuildReconcileHarness()
    {
        var time = new FakeTimeProvider(T0);
        var tables = new InMemoryTableMetadataRepository();
        var domains = new FakeGovernanceDomainRepository(time, tables);
        var consents = new FakeOwnerConsentRepository(time);
        var audit = new InMemoryAuditWriter();
        var products = new InMemoryDataProductRepository();
        var caps = new GovernanceCapabilities(domainRepository: domains);
        var service = new GovernanceDomainService(domains, tables, consents, audit, caps, timeProvider: time, products: products);
        var reconciler = new ContainerOwnerGrantReconciler(
            new OwnerGrantSynchronizer(consents, tables, timeProvider: time),
            domains,
            tables,
            new TableContainerResolver(domains, products),
            products,
            audit,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ContainerOwnerGrantReconciler>.Instance,
            timeProvider: time);
        return (service, domains, tables, consents, audit, products, reconciler);
    }

    private static async Task<Guid> CreateDomainWithTablesAsync(
        GovernanceDomainService service, InMemoryTableMetadataRepository tables, SecurityPrincipalContext gov, Sid owner, int tableCount)
    {
        var created = await service.CreateDomainAsync(gov, new CreateGovernanceDomainInput("Finance", OwnerGroupSid: owner.Value));
        var ids = new List<Guid>();
        for (var i = 0; i < tableCount; i++)
        {
            var id = Guid.NewGuid();
            RegisterTable(tables, id, "erp", "dbo", $"t{i:D5}", ("id", null));
            ids.Add(id);
        }

        foreach (var chunk in ids.Chunk(IGovernanceDomainRepository.MaxBatchAssignCount))
        {
            (await service.AssignTablesAsync(gov, created.Value!.Id, chunk.ToList())).Status.ShouldBe(DomainServiceStatus.Ok);
        }

        return created.Value!.Id;
    }

    [Fact]
    public async Task OwnerGroupCall_WithUnchangedOwner_FinishesAnInterruptedTransfer()
    {
        var (service, domains, tables, consents, _, _, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 3);
        consents.Active.Count.ShouldBe(3);

        // The new owner was committed, then the request ended before any grant moved.
        var stored = (await domains.GetAsync(domainId))!;
        await domains.UpsertAsync(stored with { OwnerGroupSid = GroupB }, stored.Version, GovAdminSid);

        var retry = await service.AssignOwnerGroupAsync(gov, domainId, GroupB.Value);

        retry.Status.ShouldBe(DomainServiceStatus.Ok);
        consents.Active.Count.ShouldBe(3);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupB);
        consents.All.Where(c => c.GranteeSid == GroupA).ShouldAllBe(c => c.IsRevoked);
    }

    [Fact]
    public async Task OwnerChange_IsNotCutShortByTheRequestCancellation()
    {
        var (service, domains, tables, consents, _, _, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 3);
        using var cts = new CancellationTokenSource();
        domains.AfterUpsert = _ => cts.Cancel();

        var changed = await service.AssignOwnerGroupAsync(gov, domainId, GroupB.Value, ct: cts.Token);

        changed.Status.ShouldBe(DomainServiceStatus.Ok);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupB);
        consents.Active.Count.ShouldBe(3);
    }

    [Fact]
    public async Task OwnerChange_ReachesEveryTableOfALargeDomain()
    {
        var (service, _, tables, consents, _, _, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 5_100);
        consents.Active.Count.ShouldBe(5_100);

        var changed = await service.AssignOwnerGroupAsync(gov, domainId, GroupB.Value);

        changed.Status.ShouldBe(DomainServiceStatus.Ok);
        consents.Active.Count.ShouldBe(5_100);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupB);
    }

    [Fact]
    public async Task FailedOwnerGrantMove_IsReportedAndRepairedByTheReconcile()
    {
        var (service, _, tables, consents, audit, _, reconciler) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 4);
        consents.FailNextRevokes = 1;

        await Should.ThrowAsync<InvalidOperationException>(() => service.AssignOwnerGroupAsync(gov, domainId, GroupB.Value));

        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.OwnerGrantReconciliationFailed);
        consents.Active.Any(c => c.GranteeSid == GroupA).ShouldBeTrue();

        var sweep = await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        sweep.Failed.ShouldBe(0);
        consents.Active.Count.ShouldBe(4);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupB);
        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.OwnerGrantsReconciled);
    }

    [Fact]
    public async Task TableAssignment_UsesTheOwnerStoredAfterTheAssignment()
    {
        var (service, domains, tables, consents, _, _, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 1);
        var added = Guid.NewGuid();
        RegisterTable(tables, added, "erp", "dbo", "added", ("id", null));

        // A transfer commits between the assignment and the grant sync of the assigning request.
        domains.AfterAssignTables = () =>
        {
            domains.AfterAssignTables = null;
            var stored = domains.GetAsync(domainId).GetAwaiter().GetResult()!;
            domains.UpsertAsync(stored with { OwnerGroupSid = GroupB }, stored.Version, GovAdminSid).GetAwaiter().GetResult();
        };

        await service.AssignTablesAsync(gov, domainId, [added]);

        var grantsOfAdded = consents.Active.Where(c => c.TableId == added).ToList();
        grantsOfAdded.Count.ShouldBe(1);
        grantsOfAdded[0].GranteeSid.ShouldBe(GroupB);
    }

    [Fact]
    public async Task Reconcile_DoesNotCreateAgainAGrantThatWasRevokedOnPurpose()
    {
        var (service, _, tables, consents, _, _, reconciler) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 2);
        await consents.RevokeSystemConsentByIdAsync(consents.Active[0].Id, GovAdminSid, "PURPOSE_LIMITATION");

        await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        consents.Active.Count.ShouldBe(1);
    }

    [Fact]
    public async Task ProductBackedTable_KeepsTheProductOwner_WhenTheDomainChanges()
    {
        var (service, _, tables, consents, _, products, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var productTable = Guid.NewGuid();
        var identifier = ProductSource.ObjectOf("sales", "orders_view");
        RegisterTable(tables, productTable, identifier.Domain, identifier.Schema, identifier.TableName, ("id", null));
        var product = NewProduct(productTable, GroupC);
        await products.CreateProductAsync(product, new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, GovAdminSid, product.Authority, T0));
        await new OwnerGrantSynchronizer(consents, tables, timeProvider: new FakeTimeProvider(T0))
            .SyncProductOwnerChangeAsync(product, null, GroupC, GovAdminSid);
        var domain = await service.CreateDomainAsync(gov, new CreateGovernanceDomainInput("Sales", OwnerGroupSid: GroupA.Value));

        await service.AssignTablesAsync(gov, domain.Value!.Id, [productTable]);
        await service.AssignOwnerGroupAsync(gov, domain.Value!.Id, GroupB.Value);
        await service.DeleteDomainAsync(gov, domain.Value!.Id, (await service.GetDomainAsync(gov, domain.Value!.Id)).Value!.Version);

        consents.Active.Single().GranteeSid.ShouldBe(GroupC);
        consents.All.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Reconcile_RepairsDomainOwnerGrantsOnAProduct()
    {
        var (_, _, tables, consents, audit, products, reconciler) = BuildReconcileHarness();
        var productTable = Guid.NewGuid();
        var identifier = ProductSource.ObjectOf("sales", "orders_view");
        RegisterTable(tables, productTable, identifier.Domain, identifier.Schema, identifier.TableName, ("id", null));
        var product = NewProduct(productTable, GroupC);
        await products.CreateProductAsync(product, new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, GovAdminSid, product.Authority, T0));
        var synchronizer = new OwnerGrantSynchronizer(consents, tables, timeProvider: new FakeTimeProvider(T0));
        await synchronizer.SyncProductOwnerChangeAsync(product, null, GroupC, GovAdminSid);

        // A domain owner grant that an earlier release created on the product.
        await consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableId = productTable,
            TableIdentifier = identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.Group,
            GranteeSid = GroupA,
            CreatedBySid = GovAdminSid,
            ValidFrom = T0,
            ValidTo = OwnerGrantSynchronizer.OwnerGrantValidTo,
            GrantSource = ConsentGrantSource.Owner,
            GrantKind = PermissionGrantKind.Data,
            ColumnSetMode = ColumnSetMode.Explicit,
            ColumnRules = []
        });

        await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        consents.Active.Single().GranteeSid.ShouldBe(GroupC);
        consents.All.Single(c => c.GranteeSid == GroupA).RevokeReason.ShouldNotBeNullOrEmpty();
        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.OwnerGrantsReconciled);
    }

    [Fact]
    public async Task Reconcile_RepairsAProductWhoseOwnerGrantIsMissing()
    {
        var (_, _, tables, consents, _, products, reconciler) = BuildReconcileHarness();
        var productTable = Guid.NewGuid();
        var identifier = ProductSource.ObjectOf("sales", "orders_view");
        RegisterTable(tables, productTable, identifier.Domain, identifier.Schema, identifier.TableName, ("id", null));
        var product = NewProduct(productTable, GroupC);
        await products.CreateProductAsync(product, new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, GovAdminSid, product.Authority, T0));

        await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        consents.Active.Single().GranteeSid.ShouldBe(GroupC);
    }

    [Fact]
    public void DomainOwner_CannotBeAGroupOfTheAssigningCaller()
    {
        var caller = MakeCaller(GovAdminSid, "GovernanceAdmin", new HashSet<Sid> { GroupA });

        OwnerGroupNaming.IsRefused(caller, GroupA).ShouldBeTrue();
        OwnerGroupNaming.IsRefused(caller, GroupB).ShouldBeFalse();
        OwnerGroupNaming.IsRefused(caller with { GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Degraded }, GroupB).ShouldBeTrue();
    }

    [Fact]
    public async Task DomainOwner_MayBeAGroupOfTheGovernanceCaller()
    {
        var (service, _, _, _, _, _, _) = BuildReconcileHarness();
        var member = MakeCaller(GovAdminSid, "GovernanceAdmin", new HashSet<Sid> { GroupA });

        var created = await service.CreateDomainAsync(member, new CreateGovernanceDomainInput("Own", OwnerGroupSid: GroupA.Value));
        created.Status.ShouldBe(DomainServiceStatus.Created);

        var degraded = member with { GroupResolutionStatus = Autheris.Domain.Identity.GroupResolutionStatus.Degraded };
        (await service.AssignOwnerGroupAsync(degraded, created.Value!.Id, GroupB.Value)).Status.ShouldBe(DomainServiceStatus.Ok);
    }

    [Fact]
    public async Task FailedDomainDelete_KeepsTheOwnerGrants()
    {
        var (service, domains, tables, consents, _, _, _) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupA, 2);
        var version = (await domains.GetAsync(domainId))!.Version;
        domains.BeforeDelete = () =>
        {
            domains.BeforeDelete = null;
            var stored = domains.GetAsync(domainId).GetAwaiter().GetResult()!;
            domains.UpsertAsync(stored with { Description = "changed" }, stored.Version, GovAdminSid).GetAwaiter().GetResult();
        };

        var deleted = await service.DeleteDomainAsync(gov, domainId, version);

        deleted.Status.ShouldBe(DomainServiceStatus.VersionMismatch);
        consents.Active.Count.ShouldBe(2);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupA);
    }

    [Fact]
    public async Task Sweep_ReadsTheOwnerAgainForEveryTable_AndAppliesAConcurrentTransfer()
    {
        var (service, domains, tables, consents, _, _, reconciler) = BuildReconcileHarness();
        var gov = MakeCaller(GovAdminSid, "GovernanceAdmin");
        var domainId = await CreateDomainWithTablesAsync(service, tables, gov, GroupC, 2);
        var stored = (await domains.GetAsync(domainId))!;
        await domains.UpsertAsync(stored with { OwnerGroupSid = GroupA }, stored.Version, GovAdminSid);

        // The sweep converges the first table to A; a transfer to B commits right after that grant is created.
        consents.AfterCreate = _ =>
        {
            consents.AfterCreate = null;
            var current = domains.GetAsync(domainId).GetAwaiter().GetResult()!;
            domains.UpsertAsync(current with { OwnerGroupSid = GroupB }, current.Version, GovAdminSid).GetAwaiter().GetResult();
        };

        await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        consents.Active.Count.ShouldBe(2);
        consents.Active.ShouldAllBe(c => c.GranteeSid == GroupB);
    }

    [Fact]
    public async Task IdleSweep_CostsOneSetBasedQueryPerContainerKind()
    {
        var time = new FakeTimeProvider(T0);
        var tables = new InMemoryTableMetadataRepository();
        var domains = NSubstitute.Substitute.For<IGovernanceDomainRepository>();
        var productRepo = NSubstitute.Substitute.For<IDataProductRepository>();
        domains.ListOwnerGrantMismatchedTablesAsync(Arg.Any<Guid?>(), Arg.Any<int>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<OwnerGrantCandidate>>([]));
        productRepo.ListOwnerGrantMismatchesAsync(Arg.Any<Guid?>(), Arg.Any<int>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<DataProduct>>([]));
        var reconciler = new ContainerOwnerGrantReconciler(
            new OwnerGrantSynchronizer(new FakeOwnerConsentRepository(time), tables, timeProvider: time),
            domains, tables, new TableContainerResolver(domains, productRepo), productRepo, new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ContainerOwnerGrantReconciler>.Instance, timeProvider: time);

        var sweep = await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, CancellationToken.None);

        sweep.ChangedGrants.ShouldBe(0);
        await domains.Received(1).ListOwnerGrantMismatchedTablesAsync(Arg.Any<Guid?>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
        await productRepo.Received(1).ListOwnerGrantMismatchesAsync(Arg.Any<Guid?>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
        domains.ReceivedCalls().Count().ShouldBe(1);
        productRepo.ReceivedCalls().Count().ShouldBe(1);
    }

    private static DataProduct NewProduct(Guid id, Sid owner) => new(
        id, "sales", "orders_view", DataProductKind.View,
        "SELECT id FROM erp.dbo.orders", ProductDefinitions.Hash("SELECT id FROM erp.dbo.orders"),
        [new TableIdentifier("erp", "dbo", "orders")],
        [new DataProductColumn("id", "int", ProductColumnClass.NonPii, [], null, null)],
        GovAdminSid, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
        null, LoadSettings.Default, ProductLimits.Default, null, owner, Visibility: CatalogVisibilityMode.OnRequest,
        CreatedAt: T0, UpdatedAt: T0);
}
