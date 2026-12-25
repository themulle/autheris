namespace Autheris.Tests.Unit.ConsentRequests.Routing;

using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;

/// <summary>Catalog and profile requests name no table: a domain route never applies to them, and every step resolves the global route.</summary>
public sealed class RequestsWithoutTableRoutingTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    private static readonly IReadOnlyList<ConsentWorkflowRoute> Routes =
    [
        new(WorkflowRouteScopeKind.Domain, Guid.NewGuid().ToString("D"), ConsentWorkflowMode.External, Guid.NewGuid(), 14, 7, true, "admin", Now),
        new(WorkflowRouteScopeKind.Global, "*", ConsentWorkflowMode.Internal, null, 90, 20, true, "admin", Now)
    ];

    /// <summary>The production router over the production protection provider, which refuses a table without a name.</summary>
    private static ConsentWorkflowRouter Router()
    {
        var admin = NullFake.Create<IConsentWorkflowAdminRepository>((m, _) => m.Name switch
        {
            nameof(IConsentWorkflowAdminRepository.GetRoutingInputsForTableAsync) => Task.FromResult(new ConsentWorkflowTableInputs(Routes)),
            nameof(IConsentWorkflowAdminRepository.ListWorkflowRoutesAsync) => Task.FromResult(Routes),
            _ => NullFake.UseDefault
        });
        return new ConsentWorkflowRouter(
            NullFake.Create<IAuditLogRepository>(), admin,
            protectionProvider: new ProtectionSnapshotProvider(
                NullFake.Create<ITableMetadataRepository>(), NullFake.Create<IGovernanceDomainRepository>(),
                new GovernanceEpochProvider(NullFake.Create<IGovernanceEpochStore>()), new StaticCatalogVersionProvider()));
    }

    [Fact]
    public async Task Router_answers_the_global_route()
    {
        var router = Router();

        foreach (var route in new[] { await router.ResolveForTableAsync(default), await router.ResolveForTablesAsync([default]) })
        {
            route.MatchedScopeKind.ShouldBe(WorkflowRouteScopeKind.Global);
            route.RequestTimeoutDays.ShouldBe(20);
        }
    }

    [Theory]
    [InlineData(ConsentRequestKind.Catalog)]
    [InlineData(ConsentRequestKind.ProfileAssignment)]
    public async Task Request_can_be_decided(ConsentRequestKind kind)
    {
        var request = Request(kind, Now.AddDays(-2));
        var decided = false;
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, args) =>
        {
            if (m.Name != nameof(IConsentApprovalRepository.TryDecideAsync))
            {
                return NullFake.UseDefault;
            }

            var decide = (Func<IGovernanceTransaction, ConsentRequest, Task<PermissionDecisionRecord>>)args![2]!;
            return Task.Run(async () =>
            {
                await decide(NullFake.Create<IGovernanceTransaction>(), request);
                decided = true;
                return new DecisionCasResult(DecisionCasOutcome.Applied, request);
            });
        });
        var engine = new PermissionRequestEngine(
            approvals, new InMemoryAuditWriter(), new ApproverResolver(), new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(), new GrantPolicy(), GrantValidityPolicy.CreateDefault(), [],
            timeProvider: new FakeTimeProvider(Now), workflowRouter: Router());

        await engine.DecideAsync(new PermissionDecisionCommand(request.Id, 1, Approver(), Approve: false, Reason: "Not needed any longer."));

        decided.ShouldBeTrue();
    }

    [Fact]
    public async Task Sweep_expires_the_requests_by_the_global_route()
    {
        var store = new SweepStore([Request(ConsentRequestKind.Catalog, Now.AddDays(-25)), Request(ConsentRequestKind.ProfileAssignment, Now.AddDays(-15))]);

        var summary = await Sweep(store, Router()).RunSweepAsync();

        summary.RequestsTimedOut.ShouldBe(1);
        store.Expired.ShouldBe([store.Requests[0].Id]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // the call of one request ran into its own time limit; the host does not stop
    public async Task Sweep_continues_after_a_request_that_fails(bool timedOut)
    {
        // More requests than one sweep reads; the first of every page cannot be expired.
        var requests = Enumerable.Range(0, (GrantExpiryHostedService.MaxPagesPerSweep * GrantExpiryHostedService.SweepPageSize) + 5)
            .Select(i => Request(ConsentRequestKind.Data, Now.AddDays(-60).AddMinutes(i), Orders)).ToList();
        var failing = requests.Where((_, i) => i % GrantExpiryHostedService.SweepPageSize == 0).Select(static r => r.Id).ToHashSet();
        var store = new SweepStore(requests) { Failing = failing, FailsWithTimeout = timedOut };
        var sweep = Sweep(store, new FixedRouter());

        await sweep.RunSweepAsync();
        await sweep.RunSweepAsync();

        store.Expired.Count.ShouldBe(requests.Count - failing.Count);
    }

    [Fact]
    public async Task Sweep_stops_when_the_governance_store_is_unavailable_and_keeps_its_position()
    {
        var requests = Enumerable.Range(0, GrantExpiryHostedService.SweepPageSize + 2)
            .Select(i => Request(ConsentRequestKind.Data, Now.AddDays(-60).AddMinutes(i), Orders)).ToList();
        var store = new SweepStore(requests) { Failing = [requests[^2].Id], StoreIsDown = true };
        var sweep = Sweep(store, new FixedRouter());

        await Should.ThrowAsync<InvalidOperationException>(() => sweep.RunSweepAsync());
        store.Attempts.ShouldBe(GrantExpiryHostedService.SweepPageSize + 1);

        store.Failing = [];
        (await sweep.RunSweepAsync()).RequestsTimedOut.ShouldBe(2);
    }

    private static GrantExpiryHostedService Sweep(SweepStore store, IConsentWorkflowRouter router) =>
        new(store.AsStore(), router, NullLogger<GrantExpiryHostedService>.Instance, timeProvider: new FakeTimeProvider(Now));

    private static ConsentRequest Request(ConsentRequestKind kind, DateTimeOffset requestedAt, TableIdentifier table = default) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table,
        ContainerKind = kind == ConsentRequestKind.Catalog ? ContainerKind.Domain : null,
        ContainerId = kind == ConsentRequestKind.Catalog ? Guid.NewGuid() : null,
        ProfileId = kind == ConsentRequestKind.ProfileAssignment ? Guid.NewGuid() : null,
        RequesterSid = new Sid("user:alice"),
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = "user:alice",
        BusinessJustification = "Quarterly reporting.",
        Status = "PENDING",
        RequestedAt = requestedAt,
        RequestedValidFrom = Now,
        RequestedValidTo = Now.AddDays(30),
        Version = 1,
        RequestKind = kind
    };

    private static SecurityPrincipalContext Approver()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new(ClaimTypes.PrimarySid, "user:approver"), new(ClaimTypes.Role, "GovernanceAdmin")], "Bearer"));
        return new SecurityPrincipalContext
        {
            UserSid = new Sid("user:approver"),
            GroupSids = new HashSet<Sid>(),
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            Roles = new HashSet<string>(["GovernanceAdmin"], StringComparer.OrdinalIgnoreCase),
            AuthenticationScheme = "Bearer",
            Principal = principal
        };
    }

    private sealed class FixedRouter : IConsentWorkflowRouter
    {
        public Task<ConsentWorkflowRouteResolution> ResolveForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(new ConsentWorkflowRouteResolution(ConsentWorkflowMode.Internal, null, 90, 20, true, WorkflowRouteScopeKind.Global));

        public Task<ConsentWorkflowRouteResolution> ResolveForTablesAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct = default) =>
            ResolveForTableAsync(default, ct);
    }

    /// <summary>Pending requests in the order of the sweep (request time, id), read page by page after the cursor.</summary>
    private sealed class SweepStore(IReadOnlyList<ConsentRequest> requests)
    {
        public IReadOnlyList<ConsentRequest> Requests { get; } = requests;
        public HashSet<Guid> Expired { get; } = [];
        public HashSet<Guid> Failing { get; set; } = [];
        public bool StoreIsDown { get; init; }
        public bool FailsWithTimeout { get; init; }
        public int Attempts { get; private set; }

        public IGrantExpiryStore AsStore() => NullFake.Create<IGrantExpiryStore>((m, args) => m.Name switch
        {
            nameof(IGrantExpiryStore.GetGrantsWithPendingReminderAsync) or nameof(IGrantExpiryStore.GetExpiredGrantsWithoutRecordAsync) =>
                Task.FromResult<IReadOnlyList<ExpiringGrantCandidate>>([]),
            nameof(IGrantExpiryStore.GetOpenPendingRequestsAsync) => Task.FromResult<IReadOnlyList<ConsentRequest>>(
                [.. Requests.Where(r => !Expired.Contains(r.Id) && r.RequestedAt < (DateTimeOffset)args![0]! && r.RequestedAt > (args[1] is GrantExpirySweepCursor after ? after.At : default))
                    .Take((int)args![2]!)]),
            nameof(IGrantExpiryStore.ExpirePendingRequestAsync) => ExpireAsync((ConsentRequest)args![0]!),
            _ => NullFake.UseDefault
        });

        private Task<bool> ExpireAsync(ConsentRequest request)
        {
            Attempts++;
            if (Failing.Contains(request.Id))
            {
                Exception failure = FailsWithTimeout ? new OperationCanceledException() : new InvalidOperationException("The request could not be expired.");
                if (StoreIsDown)
                {
                    Autheris.Application.Common.GovernanceStoreFailure.Mark(failure);
                }

                return Task.FromException<bool>(failure);
            }

            Expired.Add(request.Id);
            return Task.FromResult(true);
        }
    }
}
