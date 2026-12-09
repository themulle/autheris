namespace Autheris.Tests.Unit.Security;

using System.Security.Claims;
using System.Text;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The decision sub-resource of an access-profile assignment: order role (403), body (400), lookup (404), decider gate (403/503), state (409), store;
/// four-eyes on APPROVE only, the data-owner gate on both actions, one audit entry per success and no failed request recorded as a decision.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProfileAssignmentDecisionEndpointTests
{
    private const string Tenant = "tenant-a";
    private const string ProfileId = "prof";
    private const string Creator = "S-1-5-21-CREATOR";
    private const string Approver = "S-1-5-21-APPROVER";
    private const string Grantee = "S-1-5-21-GRANTEE";

    private const string ApproveBody = """{"action":"APPROVE"}""";
    private const string RejectBody = """{"action":"REJECT","reason":"not needed"}""";

    private sealed class Fixture
    {
        public InMemoryAccessProfileRepository Repo { get; }
        public List<AuditLogEntry> DecisionAudits { get; } = [];
        public bool FailDecisionAudit { get; set; }
        public InMemoryAuditLogRepository Audit { get; } = new();
        public StubAccessProfileCache Cache { get; } = new();
        public IContainerOwnership Owners { get; } = Substitute.For<IContainerOwnership>();
        public ITableMetadataRepository Tables { get; } = Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        public bool OwnershipRegistered { get; set; } = true;
        public Guid AssignmentId { get; private set; }
        public Autheris.Tests.Common.CapturingLogger Logs { get; } = new();

        public Fixture() => Repo = new InMemoryAccessProfileRepository(entry =>
        {
            if (FailDecisionAudit)
            {
                throw new InvalidOperationException("secret-sql-text SELECT * FROM audit");
            }

            DecisionAudits.Add(entry);
        });

        public async Task SeedAsync(
            MaskingPolicyMode mode = MaskingPolicyMode.Unmasked,
            AccessProfileSubjectType type = AccessProfileSubjectType.Group,
            string subject = "S-1-5-21-GRP",
            AccessProfileAssignmentStatus status = AccessProfileAssignmentStatus.Pending,
            string[]? targets = null)
        {
            await Repo.UpsertProfileAsync(new AccessProfile
            {
                ProfileId = ProfileId,
                Name = "n",
                TenantId = new TenantId(Tenant),
                MaskingMode = mode,
                TargetTables = [.. targets ?? ["sales.public.orders"]],
                Assignments =
                [
                    new AccessProfileAssignment
                    {
                        Subject = subject, SubjectType = type, CreatedBy = Creator,
                        Justification = "needed", AssignedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddDays(3)
                    }
                ]
            });
            // The id and the state are server-owned: read the id back, and reject through the repository for a decided row.
            AssignmentId = (await Repo.GetProfileAsync(new TenantId(Tenant), ProfileId))!.Assignments.Single().Id;
            if (status == AccessProfileAssignmentStatus.Rejected)
            {
                await Repo.DecideAssignmentAsync(new TenantId(Tenant), ProfileId, AssignmentId, false, "S-1-5-21-REJECTER", null, ProfileDecisionAudit.Entry());
            }
        }

        public void OwnerOfOrders(bool isOwner)
        {
            var meta = new TableMetadata
            {
                Identifier = new TableIdentifier("sales", "public", "orders"),
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "public", TableName = "orders" }
            };
            Tables.StubAllTables([meta]);
            Owners.IsAuthorizedApproverForTableAsync(meta.Identifier, Arg.Any<Sid>(), Arg.Any<CancellationToken>()).Returns(isOwner);
        }

        public DefaultHttpContext Context(ClaimsPrincipal principal, string body, string tenant = Tenant, IEnumerable<string>? groups = null)
        {
            var services = new ServiceCollection().AddLogging(b => b.AddProvider(new CapturingProvider(Logs))).AddAuditWriterOver(Audit).AddSingleton<Autheris.Application.Policy.Interfaces.IAccessProfileCache>(Cache);
            if (OwnershipRegistered)
            {
                services.AddSingleton(Owners).AddSingleton(Tables);
            }

            var context = new DefaultHttpContext { User = principal, RequestServices = services.BuildServiceProvider(), TraceIdentifier = "fixed-trace" };
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            context.Request.ContentType = "application/json";
            context.Response.Body = new MemoryStream();
            context.Features.Set(new AuditContext());
            context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(tenant);
            var security = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId(tenant));
            context.Items[SecurityPrincipalContext.ItemKey] = groups is null
                ? security
                : security with { GroupSids = new HashSet<Sid>(groups.Select(g => new Sid(g))) };
            return context;
        }
    }

    private sealed class CapturingProvider(Microsoft.Extensions.Logging.ILogger logger) : Microsoft.Extensions.Logging.ILoggerProvider
    {
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => logger;

        public void Dispose()
        {
        }
    }

    private static ClaimsPrincipal Caller(string sid, params string[] roles) => CallerIn(Tenant, sid, roles);

    private static ClaimsPrincipal CallerIn(string tenant, string sid, params string[] roles) => new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("tenant_id", tenant),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete),
            .. roles.Select(r => new Claim(ClaimTypes.Role, r))
        ], "Bearer"));

    private static ClaimsPrincipal Admin(string sid = Approver) => Caller(sid, "GovernanceAdmin");

    private static async Task<(int Status, string Body)> RunAsync(Fixture f, HttpContext context, Guid? id = null, string profile = ProfileId)
    {
        var result = await GovernanceEndpoints.DecideProfileAssignmentAsync(context, profile, id ?? f.AssignmentId, f.Repo, CancellationToken.None);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private static AccessProfileAssignment Stored(Fixture f) =>
        f.Repo.GetProfileAsync(new TenantId(Tenant), ProfileId).GetAwaiter().GetResult()!.Assignments.Single();

    [Fact]
    public async Task NonGovernanceAdmin_InvalidAction_Is403Not400()
    {
        var f = new Fixture();
        await f.SeedAsync();
        var context = f.Context(Caller(Approver, "TenantAdmin"), """{"action":"approve"}""");

        (await RunAsync(f, context)).Status.ShouldBe(StatusCodes.Status403Forbidden);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task NonGovernanceAdmin_OversizeBody_Is403Not413()
    {
        var f = new Fixture();
        await f.SeedAsync();
        var context = f.Context(Caller(Approver, "TenantAdmin"), new string('x', 20 * 1024));

        (await RunAsync(f, context)).Status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task Approve_Pending_Is200_EpochBumped_AuditConsentApproved()
    {
        var f = new Fixture();
        await f.SeedAsync();
        var context = f.Context(Admin(), ApproveBody);

        var (status, body) = await RunAsync(f, context);

        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain("APPROVED");
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        Stored(f).ApprovedBy.ShouldBe(Approver);
        f.Cache.InvalidatedTenants.Count.ShouldBe(1);
        f.DecisionAudits.Single().EventType.ShouldBe(AuditEventTypes.ConsentApproved);
        context.Features.Get<AuditContext>()!.IsHandled.ShouldBeTrue();
    }

    [Fact]
    public async Task Reject_Pending_Is200_NoEpochBump_AuditConsentDenied()
    {
        var f = new Fixture();
        await f.SeedAsync();
        var context = f.Context(Admin(), RejectBody);

        var (status, body) = await RunAsync(f, context);

        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain("REJECTED");
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
        Stored(f).RejectedBy.ShouldBe(Approver);
        f.Cache.InvalidatedTenants.ShouldBeEmpty();
        var audit = f.DecisionAudits.Single();
        audit.EventType.ShouldBe(AuditEventTypes.ConsentDenied);
        audit.Decision.ShouldBe("ALLOW");
        audit.DetailsJson.ShouldContain("\"action\":\"REJECT\"");
        audit.DetailsJson.ShouldContain("rejectReasonLength");
    }

    [Fact]
    public async Task Approve_ByCreator_Is403()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(Creator), ApproveBody))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        f.Cache.InvalidatedTenants.ShouldBeEmpty();
    }

    [Fact]
    public async Task Reject_ByCreator_Is200()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(Creator), RejectBody))).Status.ShouldBe(StatusCodes.Status200OK);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
    }

    [Theory]
    [InlineData(ApproveBody)]
    [InlineData(RejectBody)]
    public async Task Decide_ByGrantee_Is403_BothActions(string body)
    {
        var f = new Fixture();
        await f.SeedAsync(subject: Grantee);

        (await RunAsync(f, f.Context(Admin(Grantee), body))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Theory]
    [InlineData(ApproveBody)]
    [InlineData(RejectBody)]
    public async Task Decide_ByGranteeGroupMember_Is403(string body)
    {
        var f = new Fixture();
        await f.SeedAsync(subject: "S-1-5-21-GRP");

        (await RunAsync(f, f.Context(Admin(), body, groups: ["S-1-5-21-GRP"]))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public Task Approve_UnmaskedIndividual_NonOwner_Is403() => NonOwnerIsRefusedAsync(ApproveBody);

    [Fact]
    public Task Reject_UnmaskedIndividual_NonOwner_Is403() => NonOwnerIsRefusedAsync(RejectBody);

    private static async Task NonOwnerIsRefusedAsync(string body)
    {
        var f = new Fixture();
        await f.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee);
        f.OwnerOfOrders(false);

        var (status, response) = await RunAsync(f, f.Context(Admin(), body));

        status.ShouldBe(StatusCodes.Status403Forbidden);
        response.ShouldContain("DATA_OWNER_APPROVAL_REQUIRED");
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Theory]
    [InlineData(ApproveBody, "APPROVED")]
    [InlineData(RejectBody, "REJECTED")]
    public async Task Decide_UnmaskedIndividual_Owner_Is200(string body, string expected)
    {
        var f = new Fixture();
        await f.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee);
        f.OwnerOfOrders(true);

        var (status, response) = await RunAsync(f, f.Context(Admin(), body));

        status.ShouldBe(StatusCodes.Status200OK);
        response.ShouldContain(expected);
    }

    [Theory]
    [InlineData(ApproveBody)]
    [InlineData(RejectBody)]
    public async Task Decide_OwnershipServicesMissing_Is503(string body)
    {
        var f = new Fixture { OwnershipRegistered = false };
        await f.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee);

        (await RunAsync(f, f.Context(Admin(), body))).Status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Theory]
    [InlineData(ApproveBody)]
    [InlineData(RejectBody)]
    public async Task Decide_Wildcard_Is403_BothActions(string body)
    {
        var f = new Fixture();
        await f.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee, targets: ["sales.*"]);

        var (status, response) = await RunAsync(f, f.Context(Admin(), body));

        status.ShouldBe(StatusCodes.Status403Forbidden);
        response.ShouldContain("DATA_OWNER_APPROVAL_REQUIRED");
    }

    [Fact]
    public async Task Decide_AlreadyDecided_Is409()
    {
        var f = new Fixture();
        await f.SeedAsync();
        (await RunAsync(f, f.Context(Admin(), ApproveBody))).Status.ShouldBe(StatusCodes.Status200OK);

        (await RunAsync(f, f.Context(Admin("S-1-5-21-OTHER"), ApproveBody))).Status.ShouldBe(StatusCodes.Status409Conflict);
        f.Cache.InvalidatedTenants.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Approve_AfterReject_Is409()
    {
        var f = new Fixture();
        await f.SeedAsync();
        (await RunAsync(f, f.Context(Admin(Creator), RejectBody))).Status.ShouldBe(StatusCodes.Status200OK);

        (await RunAsync(f, f.Context(Admin(), ApproveBody))).Status.ShouldBe(StatusCodes.Status409Conflict);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
        AccessProfileAssignmentRules.IsEffective((await f.Repo.GetProfileAsync(new TenantId(Tenant), ProfileId))!, Stored(f), DateTimeOffset.UtcNow, IndividualGrantLimits.Unbounded).ShouldBeFalse();
    }

    [Fact]
    public async Task Reject_OnNonUnmasked_Is409()
    {
        var f = new Fixture();
        await f.SeedAsync(mode: MaskingPolicyMode.Default);

        (await RunAsync(f, f.Context(Admin(), RejectBody))).Status.ShouldBe(StatusCodes.Status409Conflict);
        f.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Decide_ForbiddenCaller_OnDecidedRow_Is403Not409()
    {
        var f = new Fixture();
        await f.SeedAsync(subject: Grantee, status: AccessProfileAssignmentStatus.Rejected);

        // a caller who may not decide learns nothing about the state of the row
        (await RunAsync(f, f.Context(Admin(Grantee), ApproveBody))).Status.ShouldBe(StatusCodes.Status403Forbidden);
        (await RunAsync(f, f.Context(Admin(Creator), ApproveBody))).Status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task Decide_UnknownForeignTenantForeignProfileId_ByteIdenticalNotFound()
    {
        var f = new Fixture();
        await f.SeedAsync();

        var unknownId = await RunAsync(f, f.Context(Admin(), RejectBody), Guid.NewGuid());
        var foreignProfile = await RunAsync(f, f.Context(Admin(), RejectBody), profile: "other-profile");
        var foreignTenant = await RunAsync(f, f.Context(CallerIn("tenant-b", Approver, "GovernanceAdmin"), RejectBody, tenant: "tenant-b"));

        unknownId.Status.ShouldBe(StatusCodes.Status404NotFound);
        foreignProfile.ShouldBe(unknownId);
        foreignTenant.ShouldBe(unknownId);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Theory]
    [InlineData("\r")]
    [InlineData(" ")]
    [InlineData("\t\n")]
    public async Task Decide_BlankProfileId_ByteIdenticalNotFound(string blankId)
    {
        var f = new Fixture();
        await f.SeedAsync();

        var unknownProfile = await RunAsync(f, f.Context(Admin(), RejectBody), profile: "other-profile");
        var blankProfile = await RunAsync(f, f.Context(Admin(), RejectBody), profile: blankId);

        unknownProfile.Status.ShouldBe(StatusCodes.Status404NotFound);
        blankProfile.ShouldBe(unknownProfile);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Theory]
    [InlineData("""{"action":"approve"}""")]
    [InlineData("""{"action":0}""")]
    [InlineData("""{"action":"DELETE-ME-NOW"}""")]
    [InlineData("""{"action":" APPROVE"}""")]
    [InlineData("""{}""")]
    public async Task Action_LowercaseNumericUnknown_Is400_NoEcho(string body)
    {
        var f = new Fixture();
        await f.SeedAsync();

        var (status, response) = await RunAsync(f, f.Context(Admin(), body));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        response.ShouldNotContain("DELETE-ME-NOW");
        response.ShouldNotContain("approve\"");
    }

    [Fact]
    public async Task Body_UnknownMember_Is400()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(), """{"action":"APPROVE","subject":"x"}"""))).Status.ShouldBe(StatusCodes.Status400BadRequest);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Reason_TooLong_Is400()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(), $$"""{"action":"REJECT","reason":"{{new string('r', 513)}}"}"""))).Status.ShouldBe(StatusCodes.Status400BadRequest);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Reason_ControlChars_Is400()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(), """{"action":"REJECT","reason":"a\u0001b"}"""))).Status.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    public async Task Reason_NeverInLogsAuditOrResponse()
    {
        var f = new Fixture();
        await f.SeedAsync();

        var context = f.Context(Admin(), """{"action":"REJECT","reason":"top-secret-reason-text"}""");
        var (status, response) = await RunAsync(f, context);

        status.ShouldBe(StatusCodes.Status200OK);
        response.ShouldNotContain("top-secret-reason-text");
        f.Logs.Lines.ShouldAllBe(l => !l.Contains("top-secret-reason-text", StringComparison.Ordinal));
        var details = f.DecisionAudits.Single().DetailsJson;
        details.ShouldNotContain("top-secret-reason-text");
        details.ShouldContain($"\"rejectReasonLength\":{"top-secret-reason-text".Length}");
    }

    [Fact]
    public async Task Approve_IgnoresReason_AndNeverStoresIt()
    {
        var f = new Fixture();
        await f.SeedAsync();

        (await RunAsync(f, f.Context(Admin(), """{"action":"APPROVE","reason":"noted"}"""))).Status.ShouldBe(StatusCodes.Status200OK);
        Stored(f).RejectReason.ShouldBeNull();
    }

    [Fact]
    public async Task FailedRequests_NeverAuditedAsConsentApprovedOrDenied()
    {
        var f = new Fixture();
        await f.SeedAsync(status: AccessProfileAssignmentStatus.Rejected);
        var unavailable = new Fixture { OwnershipRegistered = false };
        await unavailable.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee);

        var cases = new List<(Fixture Fx, HttpContext Ctx, Guid? Id)>
        {
            (f, f.Context(Caller(Approver, "TenantAdmin"), RejectBody), null),          // 403
            (f, f.Context(Admin(), RejectBody), Guid.NewGuid()),                        // 404
            (f, f.Context(Admin(), RejectBody), null),                                  // 409
            (f, f.Context(Admin(), """{"action":"nope"}"""), null),                     // 400
            (unavailable, unavailable.Context(Admin(), RejectBody), null)               // 503
        };

        var statuses = new List<int>();
        foreach (var (fx, ctx, id) in cases)
        {
            statuses.Add((await RunAsync(fx, ctx, id)).Status);
            var audit = ctx.Features.Get<AuditContext>()!;
            audit.EventType.ShouldBe(AuditEventTypes.AuthzEndpointDenied);
            audit.Decision.ShouldBe("DENY");
            fx.Audit.Entries.ShouldBeEmpty();
        }

        statuses.ShouldBe([403, 404, 409, 400, 503]);
    }

    private sealed class CollectingWriter(bool failRequired = false) : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (failRequired)
            {
                throw new AuditUnavailableException("audit store offline", new InvalidOperationException("down"));
            }

            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private static async Task<(int Status, List<AuditLogEntry> Entries)> ThroughMiddlewareAsync(Fixture f, DefaultHttpContext context, Guid? id = null, CollectingWriter? writer = null)
    {
        writer ??= new CollectingWriter();
        context.SetEndpoint(new Endpoint(_ => Task.CompletedTask,
            new EndpointMetadataCollection(new AuditPolicy(AuditLevel.Full, AuditEventTypes.ConsentApproved)), "profile-assignment-decision"));
        var middleware = new AccessAuditMiddleware(
            async http => await (await GovernanceEndpoints.DecideProfileAssignmentAsync(http, ProfileId, id ?? f.AssignmentId, f.Repo, CancellationToken.None)).ExecuteAsync(http),
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(context, writer, new AuditContext());
        return (context.Response.StatusCode, writer.Entries);
    }

    [Theory]
    [InlineData(ApproveBody, AuditEventTypes.ConsentApproved)]
    [InlineData(RejectBody, AuditEventTypes.ConsentDenied)]
    public async Task Decide_Success_WritesExactlyOneAuditEntry(string body, string expectedType)
    {
        var f = new Fixture();
        await f.SeedAsync();

        var (status, entries) = await ThroughMiddlewareAsync(f, f.Context(Admin(), body));

        status.ShouldBe(StatusCodes.Status200OK);
        entries.ShouldBeEmpty("the decision row is written in the decision transaction, never a second time by the request audit");
        f.DecisionAudits.Count.ShouldBe(1);
        f.DecisionAudits[0].EventType.ShouldBe(expectedType);
        f.DecisionAudits[0].Decision.ShouldBe("ALLOW");
        f.DecisionAudits[0].DetailsJson.ShouldContain(f.AssignmentId.ToString());
    }

    [Fact]
    public async Task FailedRequests_ThroughTheRealAuditMiddleware_AreOneDenyEntry_NeverApprovedOrDenied()
    {
        var decided = new Fixture();
        await decided.SeedAsync(status: AccessProfileAssignmentStatus.Rejected);
        var unavailable = new Fixture { OwnershipRegistered = false };
        await unavailable.SeedAsync(type: AccessProfileSubjectType.User, subject: Grantee);

        var cases = new List<(Fixture Fx, DefaultHttpContext Ctx, Guid? Id, int Expected)>
        {
            (decided, decided.Context(Caller(Approver, "TenantAdmin"), RejectBody), null, 403),
            (decided, decided.Context(Admin(), RejectBody), Guid.NewGuid(), 404),
            (decided, decided.Context(Admin(), RejectBody), null, 409),
            (decided, decided.Context(Admin(), """{"action":"nope"}"""), null, 400),
            (unavailable, unavailable.Context(Admin(), RejectBody), null, 503)
        };

        foreach (var (fx, ctx, id, expected) in cases)
        {
            var (status, entries) = await ThroughMiddlewareAsync(fx, ctx, id);

            status.ShouldBe(expected);
            entries.Count.ShouldBe(1, $"status {expected}: exactly one audit entry");
            entries[0].Decision.ShouldBe("DENY");
            entries[0].EventType.ShouldNotBe(AuditEventTypes.ConsentApproved);
            entries[0].EventType.ShouldNotBe(AuditEventTypes.ConsentDenied);
        }
    }

    [Fact]
    public async Task DecideAssignment_Approve_AuditUnavailable_Returns503_StaysPending_NoCacheInvalidation()
    {
        var f = new Fixture { FailDecisionAudit = true };
        await f.SeedAsync();
        var context = f.Context(Admin(), ApproveBody);

        var (status, _) = await RunAsync(f, context);

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        Stored(f).ApprovedBy.ShouldBeNull();
        f.Cache.InvalidatedTenants.ShouldBeEmpty();
        f.Audit.Entries.ShouldBeEmpty();
        var audit = context.Features.Get<AuditContext>()!;
        audit.Decision.ShouldBe("DENY");
        audit.ReasonCode.ShouldBe("DECISION_AUDIT_UNAVAILABLE");
        audit.EventType.ShouldNotBe(AuditEventTypes.ConsentApproved);
    }

    [Fact]
    public async Task DecideAssignment_Reject_AuditUnavailable_Returns503_StaysPending()
    {
        var f = new Fixture { FailDecisionAudit = true };
        await f.SeedAsync();

        var (status, _) = await RunAsync(f, f.Context(Admin(), RejectBody));

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        Stored(f).RejectReason.ShouldBeNull();
        f.Cache.InvalidatedTenants.ShouldBeEmpty();
    }

    [Fact]
    public async Task DecideAssignment_AuditUnavailable_ResponseBodyLeaksNothing()
    {
        var f = new Fixture { FailDecisionAudit = true };
        await f.SeedAsync();

        var (status, body) = await RunAsync(f, f.Context(Admin(), ApproveBody));

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        body.ShouldNotContain("secret-sql-text");
        body.ShouldNotContain("SELECT");
        body.ShouldNotContain(f.AssignmentId.ToString());
        body.ShouldNotContain(ProfileId + "\"");
        f.Logs.Lines.ShouldAllBe(l => !l.Contains("secret-sql-text", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(ApproveBody, AuditEventTypes.ConsentApproved)]
    [InlineData(RejectBody, AuditEventTypes.ConsentDenied)]
    public async Task DecideAssignment_Success_WritesExactlyOneDecisionAudit_WithoutReasonText_MarksContextHandled(string body, string expectedType)
    {
        var f = new Fixture();
        await f.SeedAsync();
        var context = f.Context(Admin(), body);

        (await RunAsync(f, context)).Status.ShouldBe(StatusCodes.Status200OK);

        var entry = f.DecisionAudits.Single();
        entry.EventType.ShouldBe(expectedType);
        entry.ActorSid.Value.ShouldBe(Approver);
        entry.TenantId.Value.ShouldBe(Tenant);
        entry.TargetTable.ShouldBe("sales.public.orders");
        using var json = System.Text.Json.JsonDocument.Parse(entry.DetailsJson);
        json.RootElement.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal).ShouldBe(
            ["profileId", "assignmentId", "action", "maskingMode", "decidedBy", "createdBy", "rejectReasonLength"], ignoreOrder: true);
        entry.DetailsJson.ShouldNotContain("not needed");
        context.Features.Get<AuditContext>()!.IsHandled.ShouldBeTrue();
    }

    [Fact]
    public async Task DecideAssignment_NotPending_StillWritesRouteLevelDenyAudit()
    {
        var f = new Fixture();
        await f.SeedAsync(status: AccessProfileAssignmentStatus.Rejected);

        var (status, entries) = await ThroughMiddlewareAsync(f, f.Context(Admin(), ApproveBody));

        status.ShouldBe(StatusCodes.Status409Conflict);
        entries.Count.ShouldBe(1);
        entries[0].Decision.ShouldBe("DENY");
        f.DecisionAudits.Count.ShouldBe(1, "only the seeding rejection wrote a decision row; the refused request wrote none");
    }

    [Fact]
    public async Task Approve_StoreInvalidationFailure_AfterCommit_Is503_WithFailureAudit()
    {
        var f = new Fixture();
        await f.SeedAsync();
        var inner = f.Repo;
        var repo = Substitute.For<IAccessProfileRepository>();
        repo.GetProfileAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(ci => inner.GetProfileAsync(ci.ArgAt<TenantId>(0), ci.ArgAt<string>(1)));
        repo.DecideAssignmentAsync(Arg.Any<TenantId>(), Arg.Any<string>(), Arg.Any<Guid>(), Arg.Any<bool>(), Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>())
            .Returns<Task<AccessProfileAssignment>>(async _ =>
            {
                var decided = await inner.DecideAssignmentAsync(new TenantId(Tenant), ProfileId, f.AssignmentId, true, Approver, null, ProfileDecisionAudit.Entry());
                throw new AccessProfileInvalidationFailedException(decided, new InvalidOperationException("cache down"));
            });
        var context = f.Context(Admin(), ApproveBody);

        var result = await GovernanceEndpoints.DecideProfileAssignmentAsync(context, ProfileId, f.AssignmentId, repo, CancellationToken.None);
        await result.ExecuteAsync(context);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        f.Audit.Entries.Select(e => e.EventType).ShouldBe([AuditEventTypes.ProfileInvalidationFailed]);
        context.Features.Get<AuditContext>()!.IsHandled.ShouldBeTrue();
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
    }

    [Fact]
    public async Task Approve_CacheFailure_Is503()
    {
        var f = new Fixture();
        await f.SeedAsync();
        f.Cache.OnInvalidateTenant = (_, _) => throw new InvalidOperationException("cache down");

        var (status, _) = await RunAsync(f, f.Context(Admin(), ApproveBody));

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        f.Audit.Entries.Select(e => e.EventType).ShouldBe([AuditEventTypes.ProfileInvalidationFailed]);
        Stored(f).Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
    }

    [Fact]
    public async Task Idempotency_Replay_DoesNotDuplicateAuditOrEpoch()
    {
        // A replay with a new key (or a second delivery) reaches the atomic transition, which refuses it: no second audit entry, no second epoch bump.
        var f = new Fixture();
        await f.SeedAsync();
        (await RunAsync(f, f.Context(Admin(), ApproveBody))).Status.ShouldBe(StatusCodes.Status200OK);

        (await RunAsync(f, f.Context(Admin(), ApproveBody))).Status.ShouldBe(StatusCodes.Status409Conflict);

        f.Audit.Entries.ShouldBeEmpty();
        f.Cache.InvalidatedTenants.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("GovernanceAdmin", true)]
    [InlineData("TenantAdmin", false)]
    [InlineData("SecurityAuditor", false)]
    public async Task GetProfile_RejectDetails_OnlyForGovernanceAdmin(string role, bool visible)
    {
        var f = new Fixture();
        await f.SeedAsync();
        await f.Repo.DecideAssignmentAsync(new TenantId(Tenant), ProfileId, f.AssignmentId, false, "S-1-5-21-REJECTER", "private-reason", ProfileDecisionAudit.Entry());
        var context = f.Context(Caller(Approver, role), "");

        var result = await GovernanceEndpoints.GetProfileByIdAsync(ProfileId, context, f.Repo, CancellationToken.None);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var json = await new StreamReader(context.Response.Body).ReadToEndAsync();

        json.Contains("private-reason", StringComparison.Ordinal).ShouldBe(visible);
        json.Contains("S-1-5-21-REJECTER", StringComparison.Ordinal).ShouldBe(visible);
        json.ShouldContain("Rejected", Case.Insensitive);
        (await f.Repo.GetProfileAsync(new TenantId(Tenant), ProfileId))!.Assignments.Single().RejectReason.ShouldBe("private-reason");
    }

    [Fact]
    public async Task GetProfiles_List_RedactsRejectDetailsForNonGovernanceAdmin()
    {
        var f = new Fixture();
        await f.SeedAsync();
        await f.Repo.DecideAssignmentAsync(new TenantId(Tenant), ProfileId, f.AssignmentId, false, "S-1-5-21-REJECTER", "private-reason", ProfileDecisionAudit.Entry());
        var context = f.Context(Caller(Approver, "TenantAdmin"), "");

        var result = await GovernanceEndpoints.GetProfilesAsync(context, f.Repo, CancellationToken.None);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;

        (await new StreamReader(context.Response.Body).ReadToEndAsync()).ShouldNotContain("private-reason");
    }
}
