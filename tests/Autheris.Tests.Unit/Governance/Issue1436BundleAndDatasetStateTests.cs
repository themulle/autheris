namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class Issue1436BundleAndDatasetStateTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset Now = new(2026, 5, 10, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier OrdersId = new("sales", "dbo", "orders");
    private static readonly TableIdentifier ItemsId = new("sales", "dbo", "order_items");

    private static ClaimsPrincipal Caller() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "user:alice"), new("tenant_id", TenantA.Value)], "Bearer"));

    private static TableMetadata MakeTable(TableIdentifier id, bool isActive = true) => new()
    {
        Identifier = id,
        OwnerTenantId = TenantA.Value,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = id.Domain,
            SchemaName = id.Schema,
            TableName = id.TableName,
            Description = id.TableName,
            IsActive = isActive
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" }
        ]
    };

    // ------------------------------------------------------------------
    // Finding #7: Atomic SubmitBundleAsync
    // ------------------------------------------------------------------

    [Fact]
    public async Task SubmitBundle_SecondItemInvalidColumn_PreValidationFails_LeavesZeroOrphanRequests()
    {
        var tables = new InMemoryTableMetadataRepository(MakeTable(OrdersId), MakeTable(ItemsId));
        var approvals = new TrackingBundleApprovalRepo();
        var engine = CreateSubmitEngine(tables, approvals, new InMemoryAuditWriter());

        var items = new[]
        {
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersId, ["id"]), GranteeType.User, "user:alice", "First valid justification.", ValidTo: Now.AddDays(10)),
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(ItemsId, ["nonexistent_col"]), GranteeType.User, "user:alice", "Second invalid column justification.", ValidTo: Now.AddDays(10))
        };

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitBundleAsync(Caller(), TenantA, items));

        ex.Code.ShouldBe("TARGET_NOT_FOUND");
        approvals.Requests.ShouldBeEmpty();
        approvals.CreateCalls.ShouldBe(0);
    }

    [Fact]
    public async Task SubmitBundle_IntraBundleDuplicatePending_RejectedBeforeAnyCreate()
    {
        var tables = new InMemoryTableMetadataRepository(MakeTable(OrdersId));
        var approvals = new TrackingBundleApprovalRepo();
        var engine = CreateSubmitEngine(tables, approvals, new InMemoryAuditWriter());

        var items = new[]
        {
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersId, ["id"]), GranteeType.User, "user:alice", "First bundle item justification.", ValidTo: Now.AddDays(10)),
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersId, ["id"]), GranteeType.User, "user:alice", "Duplicate bundle item justification.", ValidTo: Now.AddDays(10))
        };

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitBundleAsync(Caller(), TenantA, items));

        ex.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        approvals.Requests.ShouldBeEmpty();
        approvals.CreateCalls.ShouldBe(0);
    }

    [Fact]
    public async Task SubmitBundle_MidPersistenceAuditFailure_CompensatesAlreadyCreatedRequests()
    {
        var tables = new InMemoryTableMetadataRepository(MakeTable(OrdersId), MakeTable(ItemsId));
        var approvals = new TrackingBundleApprovalRepo();
        var failingAudit = new FailAfterNAuditWriter(succeedCount: 1);
        var engine = CreateSubmitEngine(tables, approvals, failingAudit);

        var items = new[]
        {
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersId, ["id"]), GranteeType.User, "user:alice", "First valid justification.", ValidTo: Now.AddDays(10)),
            new PermissionRequestSubmission(Caller(), TenantA, ConsentRequestKind.Data, PermissionTarget.ForTable(ItemsId, ["amount"]), GranteeType.User, "user:alice", "Second valid justification.", ValidTo: Now.AddDays(10))
        };

        await Should.ThrowAsync<InvalidOperationException>(() => engine.SubmitBundleAsync(Caller(), TenantA, items));

        approvals.CreateCalls.ShouldBe(2);
        approvals.DeleteCalls.ShouldBe(2);
        approvals.Requests.ShouldBeEmpty();
    }

    // ------------------------------------------------------------------
    // Finding #12: Distinct dataset lifecycle states (deprecated / quarantined)
    // ------------------------------------------------------------------

    [Fact]
    public async Task SetDatasetState_Deprecated_KeepsQueryable_AndReportsAccuratePreviousStateAcrossTransitions()
    {
        var initial = MakeTable(OrdersId, isActive: true);
        var tables = new InMemoryTableMetadataRepository(initial);
        var svc = new AccessPlanningService(
            new InMemoryAuditWriter(),
            tableMetadataRepository: tables,
            timeProvider: new FakeTimeProvider(Now));

        var dep = await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "deprecated", "Scheduled retirement"), "user:admin", TenantA.Value);
        dep.Success.ShouldBeTrue();
        dep.PreviousState.ShouldBe("active");
        dep.NewState.ShouldBe("deprecated");

        var afterDep = (await tables.GetTableMetadataAsync(OrdersId))!;
        afterDep.ShouldNotBeNull("deprecated datasets remain queryable until disabled/retired");
        afterDep.Table.IsActive.ShouldBeTrue();
        CatalogTenantOwnership.IsEligibleTargetInTenant(afterDep, TenantA, allowDiscoveryHidden: true).ShouldBeTrue();

        var quar = await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "quarantined", "PII leak detected"), "user:admin", TenantA.Value);
        quar.Success.ShouldBeTrue();
        quar.PreviousState.ShouldBe("deprecated");
        quar.NewState.ShouldBe("quarantined");
        tables.Peek(OrdersId)!.Table.IsActive.ShouldBeFalse();

        var reactivate = await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "active", "Issue resolved"), "user:admin", TenantA.Value);
        reactivate.Success.ShouldBeTrue();
        reactivate.PreviousState.ShouldBe("quarantined");
        reactivate.NewState.ShouldBe("active");
        tables.Peek(OrdersId)!.Table.IsActive.ShouldBeTrue();
    }

    [Fact]
    public async Task SetDatasetState_DistinguishesQuarantinedVsInactive_AndCatalogRatchetPreservesMarker()
    {
        var t1 = MakeTable(OrdersId, isActive: true);
        var t2 = MakeTable(ItemsId, isActive: true);
        var tables = new InMemoryTableMetadataRepository(t1, t2);
        var svc = new AccessPlanningService(new InMemoryAuditWriter(), tableMetadataRepository: tables, timeProvider: new FakeTimeProvider(Now));

        await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "quarantined"), "user:admin", TenantA.Value);
        await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(ItemsId.ToString(), "inactive"), "user:admin", TenantA.Value);

        var nextQuar = await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "inactive"), "user:admin", TenantA.Value);
        nextQuar.PreviousState.ShouldBe("quarantined");

        var backActive = await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(ItemsId.ToString(), "active"), "user:admin", TenantA.Value);
        backActive.PreviousState.ShouldBe("inactive");

        // Verify unsupported state is rejected explicitly.
        await Should.ThrowAsync<ArgumentException>(() =>
            svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "archived"), "user:admin", TenantA.Value));

        // CatalogGovernanceRatchet preserves lifecycle state marker across metadata sync.
        await svc.SetDatasetStateAsync(new AdminSetDatasetStateRequest(OrdersId.ToString(), "deprecated"), "user:admin", TenantA.Value);
        var existingDep = tables.Peek(OrdersId)!;
        var incomingRefresh = MakeTable(OrdersId, isActive: true) with
        {
            Table = existingDep.Table with { Description = "Updated description", SourceMeta = new Dictionary<string, string>() }
        };
        var merged = CatalogGovernanceRatchet.Merge(incomingRefresh, existingDep);
        merged.Table.SourceMeta![AccessPlanningService.LifecycleStateSourceMetaKey].ShouldBe("deprecated");
    }

    private static PermissionRequestEngine CreateSubmitEngine(
        ITableMetadataRepository tables,
        TrackingBundleApprovalRepo approvals,
        IAuditWriter auditWriter)
    {
        return new PermissionRequestEngine(
            approvals,
            auditWriter,
            new ApproverResolver(metadataRepository: tables),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            [],
            metadataRepository: tables,
            timeProvider: new FakeTimeProvider(Now),
            gatewayOptions: Options.Create(new GatewayOptions()));
    }

    private sealed class FailAfterNAuditWriter(int succeedCount) : IAuditWriter
    {
        private int _writes;

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (Interlocked.Increment(ref _writes) > succeedCount)
            {
                throw new InvalidOperationException("Simulated audit failure.");
            }

            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private sealed class TrackingBundleApprovalRepo : IConsentApprovalRepository
    {
        public Dictionary<Guid, ConsentRequest> Requests { get; } = [];
        public int CreateCalls { get; private set; }
        public int DeleteCalls { get; private set; }

        public Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default)
        {
            CreateCalls++;
            var id = request.Id == Guid.Empty ? Guid.NewGuid() : request.Id;
            var stored = new ConsentRequest
            {
                Id = id,
                Version = 1,
                TenantId = request.TenantId,
                RequesterSid = request.RequesterSid,
                RequestKind = request.RequestKind,
                TableIdentifier = request.TableIdentifier,
                TargetColumns = request.TargetColumns,
                RequestedGranteeType = request.RequestedGranteeType,
                RequestedGranteeRef = request.RequestedGranteeRef,
                BusinessJustification = request.BusinessJustification,
                Status = request.Status,
                WorkflowMode = request.WorkflowMode,
                RequestedAt = request.RequestedAt,
                RequestedValidFrom = request.RequestedValidFrom,
                RequestedValidTo = request.RequestedValidTo,
                BundleId = request.BundleId
            };
            Requests[id] = stored;
            return Task.FromResult(stored);
        }

        public Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) =>
            Task.FromResult(Requests.TryGetValue(requestId, out var r) ? r : null);

        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>([]);

        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<int> ExpirePendingRequestsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
        public Task<bool> WithdrawConsentRequestAsync(Guid requestId, Sid requesterSid, CancellationToken ct = default) => Task.FromResult(false);
        public Task<ConsentRequest?> GetByExternalReferenceAsync(Guid externalSystemId, string externalReference, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<ConsentRequest?>(null);

        public Task<int> CountPendingRequestsForRequesterAsync(TenantId tenantId, Sid requesterSid, CancellationToken ct = default) =>
            Task.FromResult(Requests.Values.Count(r => r.TenantId == tenantId && r.RequesterSid == requesterSid && r.Status.StartsWith("PENDING", StringComparison.OrdinalIgnoreCase)));

        public Task<IReadOnlyList<ConsentRequest>> GetPendingApprovalsForTargetAsync(TenantId tenantId, ConsentRequestKind kind, Sid granteeSid, PermissionTarget target, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>([]);

        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default)
        {
            DeleteCalls++;
            Requests.Remove(requestId);
            return Task.CompletedTask;
        }

        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) => Task.CompletedTask;
    }
}
