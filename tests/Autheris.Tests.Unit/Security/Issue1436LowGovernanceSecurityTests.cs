namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed partial class Issue1436ConsentAndClassificationSecurityTests
{
    // ------------------------------------------------------------------
    // Finding #6: Fail-closed capability enforcement on APPROVE and REJECT
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("APPROVE")]
    [InlineData("REJECT")]
    public async Task ClassificationTransition_FailsClosed_WhenCapabilitiesCallerTenantMissingOrDenied(string action)
    {
        var store = new InMemoryClassificationProposalStore();
        var cap = new GovernanceCapabilities();
        var options = new FakeOptionsMonitor<GatewayOptions>(new GatewayOptions { Classification = new ClassificationOptions() });

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            OrdersId,
            "user:owner",
            "PENDING_OWNER_REVIEW",
            [new ColumnClassificationProposal("id", "int", "L1_PUBLIC", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public)],
            Now,
            ProposedBySid: "user:proposer",
            TenantId: TenantA);
        await store.SaveProposalAsync(proposal);

        // 1. Missing _capabilities fails closed for both APPROVE and REJECT.
        var smNoCaps = new ClassificationWorkflowStateMachine(options, NullLogger<ClassificationWorkflowStateMachine>.Instance, store);
        var noCapsRes = await smNoCaps.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov"), "DATA_GOVERNANCE_REVIEWER", action, [],
            TenantId: TenantA, Caller: AdminPrincipal("user:gov", TenantA, "GovernanceAdmin")));
        noCapsRes.Success.ShouldBeFalse();
        noCapsRes.ErrorCode.ShouldBe("CLASSIFY_FORBIDDEN");
        (await store.GetProposalByIdAsync(proposal.ProposalId, TenantA))!.Status.ShouldBe("PENDING_OWNER_REVIEW");

        // 2. Missing request.Caller fails closed for both APPROVE and REJECT.
        var smWithCaps = new ClassificationWorkflowStateMachine(options, NullLogger<ClassificationWorkflowStateMachine>.Instance, store, capabilities: cap);
        var noCallerRes = await smWithCaps.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov"), "DATA_GOVERNANCE_REVIEWER", action, [],
            TenantId: TenantA, Caller: null));
        noCallerRes.Success.ShouldBeFalse();
        noCallerRes.ErrorCode.ShouldBe("CLASSIFY_FORBIDDEN");

        // 3. Missing TenantId fails closed even without a proposal store.
        var smNoStore = new ClassificationWorkflowStateMachine(options, NullLogger<ClassificationWorkflowStateMachine>.Instance, capabilities: cap);
        var tenantlessProposal = proposal with { TenantId = null };
        var noTenantRes = await smNoStore.TransitionAsync(tenantlessProposal, new TableClassificationApprovalRequest(
            tenantlessProposal.ProposalId, OrdersId, new Sid("user:gov"), "DATA_GOVERNANCE_REVIEWER", action, [],
            TenantId: null, Caller: AdminPrincipal("user:gov", TenantA, "GovernanceAdmin")));
        noTenantRes.Success.ShouldBeFalse();
        noTenantRes.ErrorCode.ShouldBe("CLASSIFY_FORBIDDEN");

        // 4. Unauthorized caller (Consumer / TenantAdmin) fails closed for both APPROVE and REJECT.
        var unauthorizedRes = await smWithCaps.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:it"), "DATA_GOVERNANCE_REVIEWER", action, [],
            TenantId: TenantA, Caller: AdminPrincipal("user:it", TenantA, "TenantAdmin")));
        unauthorizedRes.Success.ShouldBeFalse();
        unauthorizedRes.ErrorCode.ShouldBe("CLASSIFY_FORBIDDEN");
        (await store.GetProposalByIdAsync(proposal.ProposalId, TenantA))!.Status.ShouldBe("PENDING_OWNER_REVIEW");

        // 5. Authorized GovernanceAdmin succeeds for REJECT as well as APPROVE.
        var authorizedRes = await smWithCaps.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov"), "DATA_GOVERNANCE_REVIEWER", action, [],
            TenantId: TenantA, Caller: AdminPrincipal("user:gov", TenantA, "GovernanceAdmin")));
        authorizedRes.Success.ShouldBeTrue(authorizedRes.Message);
        authorizedRes.NewStatus.ShouldBe(action == "REJECT" ? "REJECTED" : "CLASSIFIED");
    }

    // ------------------------------------------------------------------
    // Finding #8: ALREADY_COVERED does not disclose other principals' unmask grants
    // ------------------------------------------------------------------

    [Fact]
    public async Task SubmitUnmaskRequest_ForOtherUserOrNonMemberGroup_DoesNotDiscloseAlreadyCovered()
    {
        var approvals = new UnmaskApprovalRepoFake(TenantA);

        var aliceGrantId = Guid.NewGuid();
        var colleagueGrantId = Guid.NewGuid();
        var ownGroupGrantId = Guid.NewGuid();
        var otherGroupGrantId = Guid.NewGuid();
        List<Consent> grants =
        [
            new()
            {
                Id = aliceGrantId, TenantId = TenantA, TableIdentifier = OrdersId, GranteeType = GranteeType.User, GranteeSid = new Sid("user:alice"),
                Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Unmask, TargetColumns = ["email"], ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30)
            },
            new()
            {
                Id = colleagueGrantId, TenantId = TenantA, TableIdentifier = OrdersId, GranteeType = GranteeType.User, GranteeSid = new Sid("user:colleague"),
                Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Unmask, TargetColumns = ["email"], ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30)
            },
            new()
            {
                Id = ownGroupGrantId, TenantId = TenantA, TableIdentifier = OrdersId, GranteeType = GranteeType.Group, GranteeSid = new Sid("group:analysts"),
                Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Unmask, TargetColumns = ["email"], ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30)
            },
            new()
            {
                Id = otherGroupGrantId, TenantId = TenantA, TableIdentifier = OrdersId, GranteeType = GranteeType.Group, GranteeSid = new Sid("group:finance"),
                Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Unmask, TargetColumns = ["email"], ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30)
            }
        ];

        var consents = new UnmaskConsentRepoFake(TenantA, OrdersId, grants);

        var engine = new PermissionRequestEngine(
            approvals,
            new InMemoryAuditWriter(),
            new ApproverResolver(),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            [],
            metadataRepository: new InMemoryTableMetadataRepository(OrdersTable(TenantA)),
            timeProvider: new FakeTimeProvider(Now),
            consentRepository: consents,
            gatewayOptions: Options.Create(new GatewayOptions()));

        var alicePrincipal = AdminPrincipal("user:alice", TenantA, "Consumer");
        var aliceCtx = new SecurityPrincipalContext
        {
            UserSid = new Sid("user:alice"),
            TenantId = TenantA,
            GroupSids = new HashSet<Sid> { new("group:analysts") },
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            TenantRoles = new HashSet<string>(["Consumer"]),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            IsAuthenticated = true,
            Principal = alicePrincipal
        };

        var target = PermissionTarget.ForTable(OrdersId, ["email"]);

        // 1. Probing a colleague's active unmask grant must NOT return ALREADY_COVERED or look up colleague grants.
        var forColleague = await engine.SubmitAsync(new PermissionRequestSubmission(
            alicePrincipal, TenantA, ConsentRequestKind.Unmask, target, GranteeType.User, "user:colleague",
            "Need colleague unmask check", DurationDays: 7, CallerContext: aliceCtx));
        forColleague.Request.Status.ShouldBe("PENDING");
        consents.QueriedSubjects.ShouldNotContain("user:colleague");

        // Second identical request hits normal DUPLICATE_PENDING_REQUEST instead of ALREADY_COVERED.
        var dupColleague = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            alicePrincipal, TenantA, ConsentRequestKind.Unmask, target, GranteeType.User, "user:colleague",
            "Need colleague unmask check", DurationDays: 7, CallerContext: aliceCtx)));
        dupColleague.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");

        // 2. Probing an unrelated group's active unmask grant must NOT return ALREADY_COVERED or look up that group.
        var forOtherGroup = await engine.SubmitAsync(new PermissionRequestSubmission(
            alicePrincipal, TenantA, ConsentRequestKind.Unmask, target, GranteeType.Group, "group:finance",
            "Need finance group unmask check", DurationDays: 7, CallerContext: aliceCtx));
        forOtherGroup.Request.Status.ShouldBe("PENDING");
        consents.QueriedSubjects.ShouldNotContain("group:finance");

        // 3. Requesting for self or caller's own group DOES detect ALREADY_COVERED.
        var selfCovered = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            alicePrincipal, TenantA, ConsentRequestKind.Unmask, target, GranteeType.User, "user:alice",
            "Need own unmask access", DurationDays: 7, CallerContext: aliceCtx)));
        selfCovered.Code.ShouldBe("ALREADY_COVERED");
        selfCovered.CoveringGrantId.ShouldBe(aliceGrantId);

        var groupCovered = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            alicePrincipal, TenantA, ConsentRequestKind.Unmask, target, GranteeType.Group, "group:analysts",
            "Need own group unmask access", DurationDays: 7, CallerContext: aliceCtx)));
        groupCovered.Code.ShouldBe("ALREADY_COVERED");
        groupCovered.CoveringGrantId.ShouldBe(ownGroupGrantId);
    }

    // ------------------------------------------------------------------
    // Finding #9: Deprovisioning audit REVOKED runs only after revocation succeeds
    // ------------------------------------------------------------------

    [Fact]
    public async Task GrantRevocationService_WhenRevocationFailsOrReturnsFalse_EmitsNoRevokedAuditEntry()
    {
        var subject = new Sid("S-1-5-21-DEPROV-9");
        var grantReturnFalse = new Consent
        {
            Id = Guid.NewGuid(), TenantId = TenantA, TableIdentifier = OrdersId, GranteeSid = subject,
            Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Data, ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(10)
        };
        var grantThrow = new Consent
        {
            Id = Guid.NewGuid(), TenantId = TenantA, TableIdentifier = OrdersId, GranteeSid = subject,
            Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Unmask, ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(10)
        };
        var grantSucceed = new Consent
        {
            Id = Guid.NewGuid(), TenantId = TenantA, TableIdentifier = OrdersId, GranteeSid = subject,
            Effect = ConsentEffect.Allow, GrantKind = PermissionGrantKind.Data, ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(10)
        };
        var catGrantFalse = new CatalogVisibilityGrant
        {
            Id = Guid.NewGuid(), TenantId = TenantA, ContainerKind = ContainerKind.Domain, ContainerId = Guid.NewGuid(), GranteeSid = subject
        };
        var reqWithdrawFalse = new ConsentRequest
        {
            Id = Guid.NewGuid(), TenantId = TenantA, TableIdentifier = OrdersId, RequesterSid = subject, Status = "PENDING"
        };

        var consents = new DeprovisioningConsentRepoFake(
            TenantA,
            [grantReturnFalse, grantThrow, grantSucceed],
            id =>
            {
                if (id == grantThrow.Id)
                {
                    throw new InvalidOperationException("db transient error");
                }

                return id == grantSucceed.Id;
            });

        var catalog = new DeprovisioningCatalogRepoFake(TenantA, [catGrantFalse]);
        var approvals = new DeprovisioningApprovalRepoFake(TenantA, subject, [reqWithdrawFalse]);
        var audit = new InMemoryAuditWriter();
        var svc = new GrantRevocationService(consents, approvals, audit, catalog, timeProvider: new FakeTimeProvider(Now));

        var result = await svc.RevokeAllForSubjectAsync(TenantA, subject, "SCIM_DEPROVISION");

        result.Complete.ShouldBeFalse();
        result.GrantsRevoked.ShouldBe(1);
        result.CatalogGrantsRevoked.ShouldBe(0);
        result.RequestsWithdrawn.ShouldBe(0);
        result.Failed.ShouldBe(4);
        approvals.WithdrawnCalls.ShouldBe([(TenantA, reqWithdrawFalse.Id, subject)]);

        var entries = audit.Entries.ToList();
        var revokedEntries = entries.Where(e => e.Decision == "REVOKED").ToList();
        revokedEntries.Count.ShouldBe(1);
        revokedEntries[0].EventType.ShouldBe(AuditEventTypes.GrantRevokedDeprovisioned);
        revokedEntries[0].DetailsJson.ShouldContain(grantSucceed.Id.ToString("D"));

        // Attempt entry for grantSucceed must precede its REVOKED entry; failing items must have no REVOKED entry at all.
        var attemptIdx = entries.FindIndex(e => e.EventType == AuditEventTypes.GrantRevocationAttempted && e.DetailsJson.Contains(grantSucceed.Id.ToString("D")));
        var revokedIdx = entries.FindIndex(e => e.Decision == "REVOKED" && e.DetailsJson.Contains(grantSucceed.Id.ToString("D")));
        attemptIdx.ShouldBeGreaterThanOrEqualTo(0);
        revokedIdx.ShouldBeGreaterThan(attemptIdx);
        entries.Where(e => e.Decision == "REVOKED" && (e.DetailsJson.Contains(grantReturnFalse.Id.ToString("D")) || e.DetailsJson.Contains(grantThrow.Id.ToString("D")) || e.DetailsJson.Contains(catGrantFalse.Id.ToString("D")) || e.DetailsJson.Contains(reqWithdrawFalse.Id.ToString("D"))))
            .ShouldBeEmpty();
    }

    // ------------------------------------------------------------------
    // Finding #11: Shared webhook secret resolution, Development gate, and error transition
    // ------------------------------------------------------------------

    [Fact]
    public async Task ConsentWebhookDispatcher_RejectsPlaintextSecretOutsideDevelopment_AndHandlesUnavailableProtector()
    {
        var systemId = Guid.NewGuid();
        var clock = new FakeTimeProvider(Now);
        var gatewayOptions = new GatewayOptions();
        var retryPolicy = new WebhookRetryPolicy(gatewayOptions.Webhooks, clock, () => 1.0);

        static ExternalWorkflowSystem SystemWithSecret(Guid id, string secret) =>
            new(id, TenantA.Value, "ServiceNow", "sn-client", "https://workflow.example.test/hook", secret,
                Enabled: true, CreatedBy: "admin", CreatedAt: Now, DisabledAt: null);

        static PendingConsentEventDelivery Delivery(Guid eventId, Guid sysId, int attempts) =>
            new(eventId, sysId, TenantA.Value, ConsentEventTypes.RequestCreated, eventId.ToString("D"), "{}", Now, attempts, Now);

        // 1. Plaintext secret with no protector and allowPlaintextSecret=false -> dead-letters SecretMissing without HTTP send (matches ExternalDecisionGuard).
        var event1 = Guid.NewGuid();
        var outbox1 = new RecordingConsentEventOutboxFake(Delivery(event1, systemId, 1));
        var cfg1 = new SingleSystemWorkflowConfigFake(TenantA, SystemWithSecret(systemId, "plain-secret"));
        var handler1 = new StubWebhookHttpHandler(HttpStatusCode.Accepted);
        var client1 = new WebhookDeliveryClient(new HttpClient(handler1), Options.Create(gatewayOptions), retryPolicy, NullLogger<WebhookDeliveryClient>.Instance, new TestHostEnvironment(Environments.Production), clock, (_, _, _) => Task.CompletedTask);
        var audit1 = new InMemoryAuditWriter();

        var prodDispatcher = new ConsentWebhookDispatcherHostedService(
            outbox1, cfg1, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: null, timeProvider: clock, auditWriter: audit1, allowPlaintextSecret: false);

        await prodDispatcher.RunOnceAsync("w-prod", CancellationToken.None);

        handler1.CallCount.ShouldBe(0);
        outbox1.DeadLettered.ShouldBe([(event1, systemId, "w-prod", Now)]);
        audit1.Entries.ShouldContain(e => e.EventType == AuditEventTypes.WebhookDeliveryFailed && e.DetailsJson.Contains(WebhookDeliveryErrorCodes.SecretMissing));

        // 2. Same plaintext secret with allowPlaintextSecret=true (Development) -> delivers.
        var event2 = Guid.NewGuid();
        var outbox2 = new RecordingConsentEventOutboxFake(Delivery(event2, systemId, 1));
        var handler2 = new StubWebhookHttpHandler(HttpStatusCode.Accepted);
        var client2 = new WebhookDeliveryClient(new HttpClient(handler2), Options.Create(gatewayOptions), retryPolicy, NullLogger<WebhookDeliveryClient>.Instance, new TestHostEnvironment(Environments.Development), clock, (_, _, _) => Task.CompletedTask);
        var devDispatcher = new ConsentWebhookDispatcherHostedService(
            outbox2, cfg1, client2, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: null, timeProvider: clock, auditWriter: new InMemoryAuditWriter(), allowPlaintextSecret: true);

        await devDispatcher.RunOnceAsync("w-dev", CancellationToken.None);

        handler2.CallCount.ShouldBe(1);
        outbox2.Delivered.ShouldBe([(event2, systemId, "w-dev", Now)]);

        // 3. Key Vault / protector outage (WebhookSecretUnavailableException) reschedules before MaxAttempts and dead-letters with SecretMissing at MaxAttempts.
        var failingProtector = new FailingWebhookSecretProtector();
        var cfgEncrypted = new SingleSystemWorkflowConfigFake(TenantA, SystemWithSecret(systemId, "enc:v1:cipher"));

        var event3 = Guid.NewGuid();
        var outboxRetry = new RecordingConsentEventOutboxFake(Delivery(event3, systemId, 1));
        var outboxDead = new RecordingConsentEventOutboxFake(Delivery(event3, systemId, 3));
        var auditDead = new InMemoryAuditWriter();

        var retryDispatcher = new ConsentWebhookDispatcherHostedService(
            outboxRetry, cfgEncrypted, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: failingProtector, timeProvider: clock, auditWriter: auditDead, allowPlaintextSecret: false);
        await retryDispatcher.RunOnceAsync("w-kv", CancellationToken.None);

        outboxRetry.Rescheduled.Count.ShouldBe(1);
        outboxRetry.Rescheduled[0].EventId.ShouldBe(event3);
        outboxRetry.Rescheduled[0].SystemId.ShouldBe(systemId);
        outboxRetry.Rescheduled[0].Owner.ShouldBe("w-kv");
        outboxRetry.Rescheduled[0].NextAttemptAt.ShouldBeGreaterThan(Now);
        outboxRetry.DeadLettered.ShouldBeEmpty();

        var deadDispatcher = new ConsentWebhookDispatcherHostedService(
            outboxDead, cfgEncrypted, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: failingProtector, timeProvider: clock, auditWriter: auditDead, allowPlaintextSecret: false);
        await deadDispatcher.RunOnceAsync("w-kv", CancellationToken.None);

        outboxDead.DeadLettered.ShouldBe([(event3, systemId, "w-kv", Now)]);
        auditDead.Entries.ShouldContain(e => e.EventType == AuditEventTypes.WebhookDeliveryFailed && e.DetailsJson.Contains(WebhookDeliveryErrorCodes.SecretMissing));
    }

    // ------------------------------------------------------------------
    // Hand-crafted test doubles (shared with Issue1436ConsentAndClassificationSecurityTests)
    // ------------------------------------------------------------------

    private abstract class StubConsentRepositoryBase : IConsentRepository
    {
        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, TenantId? tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, TenantId? tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => Task.FromResult<Consent?>(null);
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveConsentsByConsentRequestIdAsync(Guid consentRequestId, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) => Task.FromResult(consent);
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, Guid consentRequestId, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) =>
            Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage([], null));
        public virtual Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class TrackingWritableConsentRepo : StubConsentRepositoryBase
    {
        public List<IReadOnlyList<Consent>> ReplacedBatches { get; } = [];

        public override Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default)
        {
            ReplacedBatches.Add(create);
            return Task.CompletedTask;
        }
    }

    private sealed class UnmaskConsentRepoFake(TenantId expectedTenant, TableIdentifier expectedTable, IReadOnlyList<Consent> grants)
        : StubConsentRepositoryBase, IConsentRepository
    {
        public List<string> QueriedSubjects { get; } = [];

        public Task<IReadOnlyList<Consent>> GetActiveUnmaskGrantsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, TenantId tenantId, CancellationToken ct = default)
        {
            if (tenantId != expectedTenant || table != expectedTable)
            {
                return Task.FromResult<IReadOnlyList<Consent>>([]);
            }

            var set = subjects.Select(s => s.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
            QueriedSubjects.AddRange(set);
            return Task.FromResult<IReadOnlyList<Consent>>(grants.Where(g => g.GranteeSid is { } sid && set.Contains(sid.Value)).ToList());
        }
    }

    private sealed class DeprovisioningConsentRepoFake(TenantId expectedTenant, IReadOnlyList<Consent> activeGrants, Func<Guid, bool> revokeResult)
        : StubConsentRepositoryBase, IConsentRepository
    {
        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant ? activeGrants : Array.Empty<Consent>());

        public Task<bool> RevokeSystemConsentByIdAsync(TenantId tenantId, Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant && revokeResult(consentId));
    }

    private abstract class StubApprovalRepositoryBase : IConsentApprovalRepository
    {
        public virtual Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default) => Task.FromResult(request);
        public virtual Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) => Task.FromResult<ConsentRequest?>(null);
        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>([]);
        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) => Task.CompletedTask;
        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class UnmaskApprovalRepoFake(TenantId expectedTenant)
        : StubApprovalRepositoryBase, IConsentApprovalRepository
    {
        private readonly List<ConsentRequest> _pending = [];

        public Task<int> CountPendingRequestsForRequesterAsync(TenantId tenantId, Sid requesterSid, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant ? _pending.Count(r => r.RequesterSid == requesterSid) : 0);

        public Task<IReadOnlyList<ConsentRequest>> GetRequestsByRequesterSidAsync(Sid requesterSid, TenantId tenantId, string? status = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>(tenantId == expectedTenant
                ? _pending.Where(r => r.RequesterSid == requesterSid && (status is null || string.Equals(r.Status, status, StringComparison.OrdinalIgnoreCase))).ToList()
                : []);

        public override Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default)
        {
            _pending.Add(request);
            return Task.FromResult(request);
        }
    }

    private sealed class DeprovisioningApprovalRepoFake(TenantId expectedTenant, Sid expectedSubject, IReadOnlyList<ConsentRequest> pendingRequests)
        : StubApprovalRepositoryBase, IConsentApprovalRepository
    {
        public List<(TenantId TenantId, Guid RequestId, Sid RequesterSid)> WithdrawnCalls { get; } = [];

        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForSubjectAsync(Sid subject, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant && subject == expectedSubject ? pendingRequests : Array.Empty<ConsentRequest>());

        public Task<bool> WithdrawConsentRequestAsync(Guid requestId, Sid requesterSid, CancellationToken ct = default) =>
            Task.FromResult(false);

        public Task<bool> WithdrawConsentRequestAsync(TenantId tenantId, Guid requestId, Sid requesterSid, CancellationToken ct = default)
        {
            WithdrawnCalls.Add((tenantId, requestId, requesterSid));
            return Task.FromResult(false);
        }
    }

    private sealed class DeprovisioningCatalogRepoFake(TenantId expectedTenant, IReadOnlyList<CatalogVisibilityGrant> grants) : ICatalogVisibilityGrantRepository
    {
        public Task<CatalogVisibilityGrant> CreateAsync(CatalogVisibilityGrant grant, DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(grant);
        public Task<CatalogVisibilityGrant?> GetByIdAsync(TenantId tenantId, Guid grantId, CancellationToken ct = default) => Task.FromResult<CatalogVisibilityGrant?>(null);
        public Task<bool> RevokeAsync(TenantId tenantId, Guid grantId, Sid revokedBySid, string reason, DateTimeOffset revokedAt, DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(false);
        public Task<int> RevokeAllForSubjectAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, Sid revokedBySid, string reason, DateTimeOffset revokedAt, DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListActiveForSubjectsAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant ? grants : Array.Empty<CatalogVisibilityGrant>());
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListForDeprovisioningAsync(TenantId tenantId, IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant ? grants : Array.Empty<CatalogVisibilityGrant>());
        public Task<IReadOnlyList<CatalogVisibilityGrant>> ListByContainerAsync(TenantId tenantId, ContainerKind containerKind, Guid containerId, bool includeInactive = false, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogVisibilityGrant>>([]);
    }

    private sealed class RecordingConsentEventOutboxFake(params PendingConsentEventDelivery[] claimed) : IConsentEventOutbox
    {
        public List<(Guid EventId, Guid SystemId, string Owner, DateTimeOffset At)> Delivered { get; } = [];
        public List<(Guid EventId, Guid SystemId, string Owner, DateTimeOffset NextAttemptAt)> Rescheduled { get; } = [];
        public List<(Guid EventId, Guid SystemId, string Owner, DateTimeOffset At)> DeadLettered { get; } = [];

        public Task<long> AppendAsync(ConsentEventWrite entry, DbTransaction? transaction = null, CancellationToken ct = default) => Task.FromResult(0L);
        public Task<IReadOnlyList<PendingConsentEventDelivery>> ClaimDeliveriesAsync(int limit, DateTimeOffset now, TimeSpan leaseDuration, string leaseOwner, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<PendingConsentEventDelivery>>(claimed);
        public Task MarkDeliveredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deliveredAt, CancellationToken ct = default)
        {
            Delivered.Add((eventId, externalSystemId, leaseOwner, deliveredAt));
            return Task.CompletedTask;
        }
        public Task RescheduleDeliveryAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset nextAttemptAt, CancellationToken ct = default)
        {
            Rescheduled.Add((eventId, externalSystemId, leaseOwner, nextAttemptAt));
            return Task.CompletedTask;
        }
        public Task MarkDeadLetteredAsync(Guid eventId, Guid externalSystemId, string leaseOwner, DateTimeOffset deadLetteredAt, CancellationToken ct = default)
        {
            DeadLettered.Add((eventId, externalSystemId, leaseOwner, deadLetteredAt));
            return Task.CompletedTask;
        }
        public Task<ConsentEventFeedPage> ReadFeedAsync(TenantId tenantId, long sinceSeq, int pageSize, Guid? externalSystemId = null, DateTimeOffset? retentionCutoff = null, CancellationToken ct = default) =>
            Task.FromResult(new ConsentEventFeedPage([], 0L, false));
        public Task<int> PurgeExpiredEventsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
    }

    private sealed class SingleSystemWorkflowConfigFake(TenantId expectedTenant, ExternalWorkflowSystem system) : IConsentWorkflowConfigRepository
    {
        public Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<ConsentWorkflowRoute?>(null);
        public Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(TenantId tenantId, Guid systemId, CancellationToken ct = default) =>
            Task.FromResult(tenantId == expectedTenant && systemId == system.Id ? system : null);
    }

    private sealed class FailingWebhookSecretProtector : IWebhookSecretProtector
    {
        public bool IsAvailable => true;
        public string Protect(string tenantId, string subscriptionId, string secret) => throw new WebhookSecretUnavailableException();
        public string Unprotect(string tenantId, string subscriptionId, string protectedValue) => throw new WebhookSecretUnavailableException();
    }

    private sealed class InMemoryClassProtectionDomainRepo : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<(string Tenant, Guid TableId), ObjectProtection> _tableProt = [];
        private readonly Dictionary<(string Tenant, Guid TableId, string Col), ObjectProtection> _colProt = [];
        private long _epoch = 1;

        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(_epoch);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(Interlocked.Increment(ref _epoch));

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<GovernanceDomain>>([]);
        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) => Task.FromResult<GovernanceDomain?>(null);
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) => Task.FromResult(new GovernanceDomainUpsertResult(GovernanceDomainWriteStatus.Created, domain));
        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) => Task.FromResult(false);
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) =>
            Task.FromResult(new GovernanceDomain(Guid.NewGuid(), tenant, "Unassigned", null, null, null, null, CatalogVisibilityMode.OnRequest, true, 1, Now, Now));
        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) => Task.FromResult(ContainerDefaults.Unassigned);

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            _tableProt.TryGetValue((tenant.Value, tableId), out var tProt);
            var cols = _colProt.Where(kv => kv.Key.Tenant == tenant.Value && kv.Key.TableId == tableId)
                .ToDictionary(kv => kv.Key.Col, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
            return Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((tProt, cols));
        }

        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default)
        {
            _colProt[(tenant.Value, tableId, column)] = protection;
            return Task.CompletedTask;
        }

        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default)
        {
            _tableProt[(tenant.Value, tableId)] = protection;
            if (clearColumns is not null)
            {
                foreach (var c in clearColumns)
                {
                    _colProt.Remove((tenant.Value, tableId, c));
                }
            }

            return Task.CompletedTask;
        }
    }

    private sealed class DecisionRepoFake(ConsentRequest initial) : IConsentApprovalRepository
    {
        public ConsentRequest Current { get; private set; } = initial;

        public Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default) => Task.FromResult(request);
        public Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) =>
            Task.FromResult<ConsentRequest?>(Current.Id == requestId ? Current : null);
        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>([]);
        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<int> ExpirePendingRequestsAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
        public Task<bool> WithdrawConsentRequestAsync(Guid requestId, Sid requesterSid, CancellationToken ct = default) => Task.FromResult(false);
        public Task<ConsentRequest?> GetByExternalReferenceAsync(Guid externalSystemId, string externalReference, TenantId tenantId, CancellationToken ct = default) => Task.FromResult<ConsentRequest?>(null);
        public Task<int> CountPendingRequestsForRequesterAsync(TenantId tenantId, Sid requesterSid, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<ConsentRequest>> GetPendingApprovalsForTargetAsync(TenantId tenantId, ConsentRequestKind kind, Sid granteeSid, PermissionTarget target, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsentRequest>>([]);
        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default) => Task.CompletedTask;
        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) => Task.CompletedTask;

        public async Task<DecisionCasResult> TryDecideAsync(Guid requestId, int expectedVersion, Func<IGovernanceTransaction, ConsentRequest, Task<PermissionDecisionRecord>> decideInTransaction, Func<IGovernanceTransaction, PermissionDecisionRecord, ConsentRequest, Task<IReadOnlyList<GrantRef>>> applyEffect, CancellationToken ct = default)
        {
            if (Current.Id != requestId) return new DecisionCasResult(DecisionCasOutcome.NotFound);
            if (Current.Version != expectedVersion) return new DecisionCasResult(DecisionCasOutcome.AlreadyDecided, Current);
            var tx = NullFake.Create<IGovernanceTransaction>();
            var rec = await decideInTransaction(tx, Current);
            var grants = string.Equals(rec.StepDecision, "APPROVED", StringComparison.OrdinalIgnoreCase) ? await applyEffect(tx, rec, Current) : [];
            Current = new ConsentRequest
            {
                Id = Current.Id, Version = Current.Version + 1, TenantId = Current.TenantId, RequesterSid = Current.RequesterSid,
                RequestKind = Current.RequestKind, TableIdentifier = Current.TableIdentifier, RequestedGranteeType = Current.RequestedGranteeType,
                RequestedGranteeRef = Current.RequestedGranteeRef, BusinessJustification = Current.BusinessJustification,
                Status = rec.NewStatus, WorkflowMode = Current.WorkflowMode, ExternalSystemId = Current.ExternalSystemId,
                RequestedAt = Current.RequestedAt, RequestedValidTo = Current.RequestedValidTo
            };
            return new DecisionCasResult(DecisionCasOutcome.Applied, Current, grants);
        }
    }

    private sealed class StubWebhookHttpHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(status));
        }
    }
}
