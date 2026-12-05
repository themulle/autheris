using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Grants;

/// <summary>Table-scoped, revoke-only owner grant reconcile (stale grants of earlier owners).</summary>
public sealed partial class OwnerGrantSynchronizerTests
{
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid GroupC = new("S-1-5-21-1001-2002-3003-514");
    private static readonly TableIdentifier SalesView = ProductSource.ObjectOf(TenantA, "sales", "customer_view");

    private static Consent OwnerConsent(
        Sid? grantee,
        TableIdentifier? table = null,
        TenantId? tenant = null,
        ConsentEffect effect = ConsentEffect.Allow,
        ConsentGrantSource source = ConsentGrantSource.Owner,
        PermissionGrantKind kind = PermissionGrantKind.Data,
        GranteeType granteeType = GranteeType.Group,
        string? pattern = null,
        bool revoked = false,
        DateTimeOffset? validTo = null) =>
        new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = table ?? SalesView,
            TenantId = tenant ?? TenantA,
            Effect = effect,
            GranteeType = granteeType,
            GranteeSid = grantee,
            ValidFrom = T0.AddDays(-1),
            ValidTo = validTo ?? OwnerGrantSynchronizer.OwnerGrantValidTo,
            GrantSource = source,
            GrantKind = kind,
            ObjectPattern = pattern,
            IsRevoked = revoked,
            ColumnRules = []
        };

    private static (OwnerGrantSynchronizer Sync, FakeOwnerConsentRepository Consents) BuildSyncHarness()
    {
        var time = new FakeTimeProvider(T0);
        var consents = new FakeOwnerConsentRepository(time);
        return (new OwnerGrantSynchronizer(consents, timeProvider: time), consents);
    }

    private static bool IsActive(FakeOwnerConsentRepository consents, Consent c) =>
        !consents.All.Single(x => x.Id == c.Id).IsRevoked;

    [Trait("Category", "Security")]
    public sealed class OwnerGrantReconcileSecurityTests
    {
        private const string Reason = "OWNER_GRANT_SUPERSEDED";

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_StaleOwnerGrant_IsRevokedWithReasonAndActor()
        {
            var (sync, consents) = BuildSyncHarness();
            var stale = OwnerConsent(GroupC);
            consents.Seed(stale);

            var revoked = await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason);

            revoked.ShouldBe(1);
            var after = consents.All.Single();
            after.IsRevoked.ShouldBeTrue();
            after.RevokeReason.ShouldBe(Reason);
            after.RevokedBySid.ShouldBe(GovAdminSid);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_CurrentOwnerActiveGrant_IsKept()
        {
            var (sync, consents) = BuildSyncHarness();
            var current = OwnerConsent(GroupA);
            consents.Seed(current);

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);

            IsActive(consents, current).ShouldBeTrue();
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_AdminRevokedCurrentOwnerGrant_IsNotRecreated()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupA, revoked: true));

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);

            consents.Active.ShouldBeEmpty();
            consents.CreateCalls.ShouldBe(0);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_NeverCallsCreateConsent()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupC));

            await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason);
            await sync.ReconcileProductOwnerGrantsAsync(TenantA, ProductFor(GroupA, DataProductStatus.Active), GovAdminSid);

            consents.CreateCalls.ShouldBe(0);
            consents.All.Count.ShouldBe(1);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_NullCurrentOwner_RevokesAllOwnerGrants()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupA));
            consents.Seed(OwnerConsent(GroupC));

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, null, GovAdminSid, "OWNERSHIP_REMOVED")).ShouldBe(2);

            consents.Active.ShouldBeEmpty();
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_SidComparison_IsCaseInsensitive()
        {
            var (sync, consents) = BuildSyncHarness();
            var current = OwnerConsent(new Sid(GroupA.Value.ToLowerInvariant()));
            consents.Seed(current);

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, new Sid(GroupA.Value.ToUpperInvariant()), GovAdminSid, Reason)).ShouldBe(0);

            IsActive(consents, current).ShouldBeTrue();
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_UserManualDenyUnmaskPatternGrants_AreNeverRevoked()
        {
            var (sync, consents) = BuildSyncHarness();
            var untouched = new[]
            {
                OwnerConsent(OtherUserSid, granteeType: GranteeType.User),
                OwnerConsent(GroupC, source: ConsentGrantSource.ConsentRequest),
                OwnerConsent(GroupC, effect: ConsentEffect.Deny),
                OwnerConsent(GroupC, kind: PermissionGrantKind.Unmask),
                OwnerConsent(GroupC, pattern: "sales.*"),
                OwnerConsent(null),
                OwnerConsent(new Sid(" "))
            };
            foreach (var c in untouched)
            {
                consents.Seed(c);
            }

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);

            untouched.ShouldAllBe(c => IsActive(consents, c));
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_OtherTableAndOtherTenantGrants_AreNeverRevoked()
        {
            var (sync, consents) = BuildSyncHarness();
            var otherTable = OwnerConsent(GroupC, table: ProductSource.ObjectOf(TenantA, "sales", "other_view"));
            var otherTenant = OwnerConsent(GroupC, tenant: TenantB);
            consents.Seed(otherTable);
            consents.Seed(otherTenant);

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);

            IsActive(consents, otherTable).ShouldBeTrue();
            IsActive(consents, otherTenant).ShouldBeTrue();
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_PageQueryFailure_Propagates()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupC));
            consents.FailNextPages = 1;

            await Should.ThrowAsync<InvalidOperationException>(() =>
                sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason));

            consents.Active.Count.ShouldBe(1);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_RevokeFailure_Propagates()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupC));
            consents.FailNextRevokes = 1;

            await Should.ThrowAsync<InvalidOperationException>(() =>
                sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason));
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_ScanBudgetExhausted_Throws()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.ForceNextAfterId = Guid.NewGuid();

            await Should.ThrowAsync<InvalidOperationException>(() =>
                sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason));

            consents.PageCalls.ShouldBe(OwnerGrantSynchronizer.MaxReconcilePages);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_MultiPage_RevokesAcrossPages()
        {
            var (sync, consents) = BuildSyncHarness();
            const int stale = ConsentPageQuery_MaxPageSize + 5;
            for (var i = 0; i < stale; i++)
            {
                consents.Seed(OwnerConsent(GroupC));
            }

            var keep = OwnerConsent(GroupA);
            consents.Seed(keep);

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(stale);

            consents.PageCalls.ShouldBe(2);
            consents.Active.Single().Id.ShouldBe(keep.Id);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_SecondRun_IsNoOp()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.Seed(OwnerConsent(GroupC));

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(1);
            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_RevokeReturnsFalse_NotCounted()
        {
            var (sync, consents) = BuildSyncHarness();
            consents.RevokeReturnsFalse = true;
            consents.Seed(OwnerConsent(GroupC));

            (await sync.RevokeStaleOwnerGrantsAsync(TenantA, SalesView, GroupA, GovAdminSid, Reason)).ShouldBe(0);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Reconcile_StaleGrantOfEarlierOwner_IsRevokedOnOwnerChange()
        {
            var (svc, _, _, consents, _) = BuildProductHarness();
            await CreateOwnedViewAsync(svc, GroupA);
            var stale = OwnerConsent(GroupC);
            consents.Seed(stale);

            await svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB);

            ActiveOwnerGrantees(consents).ShouldBe([GroupB.Value]);
        }

        private const int ConsentPageQuery_MaxPageSize = 500;

        private static DataProduct ProductFor(Sid owner, DataProductStatus status)
        {
            var (svc, products, _, _, _) = BuildProductHarness();
            var created = CreateOwnedViewAsync(svc, owner).GetAwaiter().GetResult();
            return created with { Status = status };
        }
    }

    [Trait("Category", "Security")]
    public sealed class DataProductOwnerGrantReconcileSecurityTests
    {
        private static readonly ProductCaller Nobody = new(OtherUserSid, TenantA, IsDataProductAdmin: false);

        private static async Task<(DataProductService Svc, FakeOwnerConsentRepository Consents, RecordingGovernanceWriteInvalidator Invalidator, Consent Stale)>
            RetiredProductWithStaleGrantAsync(IAuditWriter? audit = null, ILogger<DataProductService>? logger = null, ProductCaller? creator = null)
        {
            var invalidator = new RecordingGovernanceWriteInvalidator();
            var (svc, _, _, consents, _) = BuildProductHarness(invalidator, audit, logger);
            await CreateOwnedViewAsync(svc, GroupA);
            await svc.RetireAsync(creator ?? Admin, "sales", "customer_view");
            ActiveOwnerGrantees(consents).ShouldBeEmpty();
            var stale = OwnerConsent(GroupA);
            consents.Seed(stale);
            return (svc, consents, invalidator, stale);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Retire_AlreadyRetired_AuthorizedCaller_RevokesStaleGrantInvalidatesCacheThenConflict()
        {
            var (svc, consents, invalidator, stale) = await RetiredProductWithStaleGrantAsync();
            var invalidationsBefore = invalidator.WideCalls.Count;

            var ex = await Should.ThrowAsync<ProductException>(() => svc.RetireAsync(Admin, "sales", "customer_view"));

            ex.Failure.ShouldBe(ProductFailure.Conflict);
            ex.Code.ShouldBe(ProductErrorCodes.Retired);
            IsActive(consents, stale).ShouldBeFalse();
            consents.All.Single(c => c.Id == stale.Id).RevokeReason.ShouldBe(OwnerGrantSynchronizer.ProductRetiredReason);
            invalidator.WideCalls.Count.ShouldBe(invalidationsBefore + 1);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Retire_AlreadyRetired_UnauthorizedCaller_ConflictWithoutSideEffect()
        {
            var (svc, consents, invalidator, stale) = await RetiredProductWithStaleGrantAsync();
            var invalidationsBefore = invalidator.WideCalls.Count;
            var pagesBefore = consents.PageCalls;

            var ex = await Should.ThrowAsync<ProductException>(() => svc.RetireAsync(Nobody, "sales", "customer_view"));

            ex.Failure.ShouldBe(ProductFailure.Conflict);
            ex.Code.ShouldBe(ProductErrorCodes.Retired);
            IsActive(consents, stale).ShouldBeTrue();
            consents.PageCalls.ShouldBe(pagesBefore);
            invalidator.WideCalls.Count.ShouldBe(invalidationsBefore);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Retire_AlreadyRetired_ManagedByGitNonSyncCaller_ConflictWithoutSideEffect()
        {
            var sync = new ProductCaller(GovAdminSid, TenantA, IsDataProductAdmin: true, ViaSyncPath: true);
            var invalidator = new RecordingGovernanceWriteInvalidator();
            var (svc, _, _, consents, _) = BuildProductHarness(invalidator);
            await svc.PutAsync(new ProductPutRequest(
                sync, "sales", "customer_view", DataProductKind.View,
                "SELECT id, email FROM crm.public.customers", OwnerGroupSid: GroupA));
            (await svc.GetAsync(Admin, "sales", "customer_view")).ManagedBy.ShouldNotBeNull();
            await svc.RetireAsync(sync, "sales", "customer_view");
            var stale = OwnerConsent(GroupA);
            consents.Seed(stale);
            var invalidationsBefore = invalidator.WideCalls.Count;

            var ex = await Should.ThrowAsync<ProductException>(() => svc.RetireAsync(Admin, "sales", "customer_view"));

            ex.Code.ShouldBe(ProductErrorCodes.Retired);
            IsActive(consents, stale).ShouldBeTrue();
            invalidator.WideCalls.Count.ShouldBe(invalidationsBefore);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Retire_AlreadyRetired_ReconcileThrows_PropagatesAndReportsFailClosed()
        {
            var audit = new InMemoryAuditWriter();
            var (svc, consents, _, stale) = await RetiredProductWithStaleGrantAsync(audit);
            consents.FailNextPages = 1;

            var ex = await Should.ThrowAsync<InvalidOperationException>(() => svc.RetireAsync(Admin, "sales", "customer_view"));

            ex.Message.ShouldBe("consent store down");
            IsActive(consents, stale).ShouldBeTrue();
            audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.ProductOwnerGrantReconciliationFailed);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task Retire_AlreadyRetired_PartialRevokeThenFailure_StillInvalidatesCache()
        {
            var (svc, consents, invalidator, _) = await RetiredProductWithStaleGrantAsync();
            consents.Seed(OwnerConsent(GroupB));
            consents.Seed(OwnerConsent(GroupC));
            // First revoke succeeds, then the store goes down for the second one.
            consents.FailRevokesAfter = 1;
            var invalidationsBefore = invalidator.WideCalls.Count;

            await Should.ThrowAsync<InvalidOperationException>(() => svc.RetireAsync(Admin, "sales", "customer_view"));

            invalidator.WideCalls.Count.ShouldBe(invalidationsBefore + 1);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task SetOwnerGroup_UnchangedOwner_RevokesStaleGrantsOfEarlierOwners()
        {
            var invalidator = new RecordingGovernanceWriteInvalidator();
            var (svc, _, _, consents, _) = BuildProductHarness(invalidator);
            await CreateOwnedViewAsync(svc, GroupA);
            var stale = OwnerConsent(GroupC);
            consents.Seed(stale);
            var invalidationsBefore = invalidator.WideCalls.Count;

            await svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupA);

            ActiveOwnerGrantees(consents).ShouldBe([GroupA.Value]);
            IsActive(consents, stale).ShouldBeFalse();
            invalidator.WideCalls.Count.ShouldBeGreaterThan(invalidationsBefore);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task SetOwnerGroup_ReconcileFailure_TriggersCompensationAndCriticalAudit()
        {
            var logger = new CapturingLogger<DataProductService>();
            var audit = new InMemoryAuditWriter();
            var (svc, products, _, consents, _) = BuildProductHarness(auditWriter: audit, logger: logger);
            await CreateOwnedViewAsync(svc, GroupA);
            consents.FailNextPages = 1;
            products.FailReverts = true;

            await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupA));

            logger.Count(LogLevel.Critical).ShouldBe(1);
            audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.ProductOwnerGrantReconciliationFailed);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task SetOwnerGroup_UnchangedOwner_PageFailure_Propagates()
        {
            var (svc, _, _, consents, _) = BuildProductHarness();
            await CreateOwnedViewAsync(svc, GroupA);
            consents.FailNextPages = 1;

            await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupA));

            (await svc.GetAsync(Admin, "sales", "customer_view")).OwnerGroupSid.ShouldBe(GroupA);
        }

        [Fact]
        [Trait("Category", "Security")]
        public async Task SyncObjectOwner_FailedEarlierChange_SweepRemovesLeftoverGrant()
        {
            var (svc, _, _, consents, _) = BuildProductHarness();
            await CreateOwnedViewAsync(svc, GroupA);
            // Failed A->B change that also failed its rollback leaves a stale grant of A while the owner is now B.
            consents.FailNextRevokes = 1;
            await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));
            consents.Seed(OwnerConsent(GroupC));

            await svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB);

            ActiveOwnerGrantees(consents).ShouldBe([GroupB.Value]);
        }
    }
}
