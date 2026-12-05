using Autheris.Application.Audit;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Grants;

/// <summary>Owner-grant compensation of data product retire and owner change (rollback order, retry, always-invalidate, residual-risk reporting).</summary>
public sealed partial class OwnerGrantSynchronizerTests
{
    private static ProductCaller Admin => new(GovAdminSid, TenantA, IsDataProductAdmin: true);

    private static Task<DataProduct> CreateOwnedViewAsync(DataProductService svc, Sid owner) =>
        svc.PutAsync(new ProductPutRequest(
            Admin, "sales", "customer_view", DataProductKind.View,
            "SELECT id, email FROM crm.public.customers",
            OwnerGroupSid: owner));

    private static string[] ActiveOwnerGrantees(FakeOwnerConsentRepository consents) =>
        consents.Active.Where(c => c.GrantSource == ConsentGrantSource.Owner).Select(c => c.GranteeSid!.Value.Value).Order().ToArray();

    [Fact]
    public async Task DataProduct_OwnerChange_RevokeFailure_RevertsOwner_KeepsOldGrant_AndInvalidates()
    {
        var invalidator = new RecordingGovernanceWriteInvalidator();
        var (svc, _, _, consents, _) = BuildProductHarness(invalidator);
        await CreateOwnedViewAsync(svc, GroupA);
        var invalidationsBefore = invalidator.WideCalls.Count;

        consents.FailNextRevokes = 1;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        (await svc.GetAsync(Admin, "sales", "customer_view")).OwnerGroupSid.ShouldBe(GroupA);
        ActiveOwnerGrantees(consents).ShouldBe([GroupA.Value]);
        invalidator.WideCalls.Count.ShouldBeGreaterThan(invalidationsBefore);
    }

    [Fact]
    public async Task DataProduct_OwnerChange_RetryAfterRevokeFailure_RevokesStaleOwnerGrant()
    {
        var (svc, _, _, consents, _) = BuildProductHarness();
        await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextRevokes = 1;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));
        var moved = await svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB);

        moved.OwnerGroupSid.ShouldBe(GroupB);
        ActiveOwnerGrantees(consents).ShouldBe([GroupB.Value]);
    }

    [Fact]
    public async Task DataProduct_OwnerChange_NewGrantCreateFailure_RevertsAndOnlyOldOwnerHoldsGrant()
    {
        var (svc, _, _, consents, _) = BuildProductHarness();
        await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextCreates = 1;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        (await svc.GetAsync(Admin, "sales", "customer_view")).OwnerGroupSid.ShouldBe(GroupA);
        ActiveOwnerGrantees(consents).ShouldBe([GroupA.Value]);
    }

    [Fact]
    public async Task DataProduct_Retire_RevokeFailure_RevertsToActive_AndRetryRevokesGrant()
    {
        var (svc, _, _, consents, _) = BuildProductHarness();
        await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextRevokes = 1;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.RetireAsync(Admin, "sales", "customer_view"));

        (await svc.GetAsync(Admin, "sales", "customer_view")).Status.ShouldBe(DataProductStatus.Active);
        ActiveOwnerGrantees(consents).ShouldBe([GroupA.Value]);

        var retired = await svc.RetireAsync(Admin, "sales", "customer_view");
        retired.Status.ShouldBe(DataProductStatus.Retired);
        ActiveOwnerGrantees(consents).ShouldBeEmpty();
    }

    [Fact]
    public async Task DataProduct_OwnerChange_RevertFails_StillInvalidatesCaches()
    {
        var invalidator = new RecordingGovernanceWriteInvalidator();
        var (svc, products, _, consents, _) = BuildProductHarness(invalidator);
        await CreateOwnedViewAsync(svc, GroupA);
        var invalidationsBefore = invalidator.WideCalls.Count;

        consents.FailNextRevokes = 1;
        products.FailReverts = true;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        invalidator.WideCalls.Count.ShouldBeGreaterThan(invalidationsBefore);
    }

    [Fact]
    public async Task DataProduct_OwnerChange_FailingInvalidation_DoesNotMaskOriginalFailure()
    {
        var invalidator = new RecordingGovernanceWriteInvalidator();
        var (svc, _, _, consents, _) = BuildProductHarness(invalidator);
        await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextRevokes = 1;
        invalidator.ThrowOnInvalidate = true;
        var ex = await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        ex.Message.ShouldBe("consent store down");
        (await svc.GetAsync(Admin, "sales", "customer_view")).OwnerGroupSid.ShouldBe(GroupA);
    }

    [Fact]
    public async Task DataProduct_OwnerChange_SyncAndRollbackFail_EmitsCriticalLogAndAuditEvent()
    {
        var logger = new CapturingLogger<DataProductService>();
        var audit = new InMemoryAuditWriter();
        var (svc, products, _, consents, _) = BuildProductHarness(auditWriter: audit, logger: logger);
        var created = await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextRevokes = 1;
        products.FailReverts = true;
        await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        logger.Count(LogLevel.Critical).ShouldBe(1);
        var critical = logger.Entries.Single(e => e.Level == LogLevel.Critical).Text;
        critical.ShouldContain(created.Id.ToString());
        critical.ShouldContain(GroupA.Value);
        critical.ShouldContain(GroupB.Value);
        critical.ShouldNotContain("consent store down");
        var entry = audit.Entries.Single(e => e.EventType == AuditEventTypes.ProductOwnerGrantReconciliationFailed);
        entry.TenantId.ShouldBe(TenantA);
        entry.DetailsJson.ShouldContain(created.Id.ToString());
        entry.DetailsJson.ShouldNotContain("consent store down");
    }

    [Fact]
    public async Task DataProduct_OwnerChange_SyncAndRollbackFail_AuditFailureDoesNotMaskOriginalFailure()
    {
        var audit = new ToggleAuditWriter();
        var (svc, products, _, consents, _) = BuildProductHarness(auditWriter: audit);
        await CreateOwnedViewAsync(svc, GroupA);

        consents.FailNextRevokes = 1;
        products.FailReverts = true;
        audit.ThrowOnBestEffort = true;
        var ex = await Should.ThrowAsync<InvalidOperationException>(() => svc.SetOwnerGroupAsync(Admin, "sales", "customer_view", GroupB));

        ex.Message.ShouldBe("consent store down");
    }

    private sealed class ToggleAuditWriter : IAuditWriter
    {
        private readonly InMemoryAuditWriter _inner = new();

        public bool ThrowOnBestEffort { get; set; }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => _inner.RecordRequiredAsync(entry, ct);

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            ThrowOnBestEffort ? throw new InvalidOperationException("audit down") : _inner.RecordBestEffortAsync(entry, ct);

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => _inner.RecordAsync(entry, ct);
    }
}
