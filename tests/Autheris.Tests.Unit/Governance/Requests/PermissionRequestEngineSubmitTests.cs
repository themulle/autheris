using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Requests;

[Trait("Category", "Security")]
public sealed class PermissionRequestEngineSubmitTests
{
    private static readonly TableIdentifier OrdersTable = new("sales", "dbo", "orders");
    private static readonly TableIdentifier HiddenTable = new("sales", "dbo", "secret_internal");
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-22T12:00:00Z");

    private static ClaimsPrincipal UserPrincipal(string sid = "user:alice", bool authenticated = true)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, sid) };
        var identity = authenticated ? new ClaimsIdentity(claims, "Bearer") : new ClaimsIdentity(claims);
        return new ClaimsPrincipal(identity);
    }

    private static ClaimsPrincipal SpPrincipal(string clientId = "sp-client-1") =>
        new(new ClaimsIdentity(
        [
            new(ClaimTypes.PrimarySid, $"sp:{clientId}"),
            new("appid", clientId),
            new("idtyp", "app")        ], "Bearer"));

    private static PermissionRequestEngine CreateEngine(
        IConsentApprovalRepository approvals,
        ITableMetadataRepository? metadata = null,
        IAccessPolicySettingsProvider? policyProvider = null,
        ICatalogVisibilityGrantRepository? catalogRepo = null,
        IProtectionSnapshotProvider? protection = null,
        IGovernanceDomainRepository? domainRepo = null,
        FakeTimeProvider? time = null,
        InMemoryAuditWriter? audit = null,
        Autheris.Application.ConsentRequests.Routing.IConsentWorkflowRouter? router = null,
        GatewayOptions? gatewayOptions = null,
        Autheris.Application.ConsentRequests.Events.IConsentEventOutbox? eventOutbox = null,
        bool systemEnabled = true,
        Autheris.Application.Governance.Notifications.IGovernanceNotificationDispatcher? notifications = null)
    {
        metadata ??= DefaultMetadata();
        return new PermissionRequestEngine(
            approvals,
            audit ?? new InMemoryAuditWriter(),
            new ApproverResolver(domainRepo, protectionSnapshotProvider: protection, metadataRepository: metadata),
            new ApproverEligibility(new GovernanceCapabilities(domainRepository: domainRepo)),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            Array.Empty<IGrantEffectApplier>(),
            metadataRepository: metadata,
            domainRepository: domainRepo,
            protectionProvider: protection,
            accessPolicyProvider: policyProvider,
            catalogVisibilityRepository: catalogRepo,
            capabilities: new GovernanceCapabilities(domainRepository: domainRepo),
            gatewayOptions: gatewayOptions is null ? null : Microsoft.Extensions.Options.Options.Create(gatewayOptions),
            timeProvider: time ?? new FakeTimeProvider(Now),
            workflowRouter: router,
            workflowConfigRepository: NullFake.Create<IConsentWorkflowConfigRepository>((m, args) =>
                m.Name == nameof(IConsentWorkflowConfigRepository.GetExternalWorkflowSystemAsync)
                    ? Task.FromResult<ExternalWorkflowSystem?>(new ExternalWorkflowSystem((Guid)args![0]!, "ticketing", "client", "https://tickets.example/cb", string.Empty, systemEnabled, "admin", Now, null))
                    : NullFake.UseDefault),
            eventOutbox: eventOutbox,
            notificationDispatcher: notifications);
    }

    [Theory]
    [InlineData(ConsentWorkflowMode.Internal)]
    [InlineData(ConsentWorkflowMode.External)]
    public async Task Submitted_request_appends_the_request_created_event_for_workflow_consumers(ConsentWorkflowMode mode)
    {
        var events = new List<Autheris.Application.ConsentRequests.Events.ConsentEventWrite>();
        var outbox = NullFake.Create<Autheris.Application.ConsentRequests.Events.IConsentEventOutbox>((m, args) =>
        {
            if (m.Name == nameof(Autheris.Application.ConsentRequests.Events.IConsentEventOutbox.AppendAsync))
            {
                events.Add((Autheris.Application.ConsentRequests.Events.ConsentEventWrite)args![0]!);
                return Task.FromResult(1L);
            }

            return NullFake.UseDefault;
        });
        var systemId = mode == ConsentWorkflowMode.External ? Guid.NewGuid() : (Guid?)null;
        var engine = CreateEngine(
            CapturingApprovals(),
            router: new StubRouter(Route(mode, systemId, mode == ConsentWorkflowMode.External ? WorkflowRouteScopeKind.Domain : null)),
            eventOutbox: outbox);

        var res = await SubmitOrdersAsync(engine);

        var created = events.ShouldHaveSingleItem();
        created.EventType.ShouldBe(Autheris.Application.ConsentRequests.Events.ConsentEventTypes.RequestCreated);
        created.SubjectId.ShouldBe(res.Request.Id.ToString("D"));
        created.ExternalSystemId.ShouldBe(systemId);
    }

    private static GatewayOptions AutoApproveOptions() =>
        new() { Insecure = new InsecureGettingStartedOptions { warn_auto_approve_access_requests = true } };

    /// <summary>Approval fake: captures created requests and records insecure auto-approve activations.</summary>
    private static IConsentApprovalRepository AutoApproveApprovals(List<Guid> activated, Dictionary<Guid, ConsentRequest> created) =>
        NullFake.Create<IConsentApprovalRepository>((m, args) =>
        {
            switch (m.Name)
            {
                case nameof(IConsentApprovalRepository.CreateConsentRequestAsync):
                    var req = (ConsentRequest)args![0]!;
                    created[req.Id] = req;
                    return Autheris.Tests.Common.Fakes.CreateConsentRequestFake.RunAsync(args);
                case nameof(IConsentApprovalRepository.ActivateConsentForAutoApproveAsync):
                    activated.Add((Guid)args![0]!);
                    created[(Guid)args[0]!].Status = "APPROVED";
                    return Task.CompletedTask;
                case nameof(IConsentApprovalRepository.GetConsentRequestAsync):
                    var lookupId = args![0] is Guid g ? g : (Guid)args[1]!;
                    return Task.FromResult(created.TryGetValue(lookupId, out var found) ? found : null);
                default:
                    return NullFake.UseDefault;
            }
        });

    [Fact]
    public async Task Insecure_auto_approve_activates_an_internal_data_request_and_audits_the_approval()
    {
        var activated = new List<Guid>();
        var created = new Dictionary<Guid, ConsentRequest>();
        var audit = new InMemoryAuditWriter();
        var engine = CreateEngine(
            AutoApproveApprovals(activated, created),
            audit: audit,
            router: new StubRouter(Route(ConsentWorkflowMode.Internal, null, null)),
            gatewayOptions: AutoApproveOptions());

        var res = await SubmitOrdersAsync(engine);

        activated.ShouldBe([res.Request.Id]);
        res.Request.Status.ShouldBe("APPROVED");
        res.AutoApproved.ShouldBeTrue();
        audit.Entries.ShouldContain(e => e.EventType == Autheris.Domain.Audit.AuditEventTypes.PermissionApproved && e.Decision == "APPROVED");
    }

    [Fact]
    public async Task Auto_approve_never_applies_to_an_external_route()
    {
        var activated = new List<Guid>();
        var created = new Dictionary<Guid, ConsentRequest>();
        var engine = CreateEngine(
            AutoApproveApprovals(activated, created),
            router: new StubRouter(Route(ConsentWorkflowMode.External, Guid.NewGuid(), WorkflowRouteScopeKind.Domain)),
            gatewayOptions: AutoApproveOptions());

        var res = await SubmitOrdersAsync(engine);

        activated.ShouldBeEmpty();
        res.AutoApproved.ShouldBeFalse();
        res.Request.Status.ShouldNotBe("APPROVED");
    }

    [Fact]
    public async Task Without_the_insecure_switch_a_request_stays_pending()
    {
        var activated = new List<Guid>();
        var created = new Dictionary<Guid, ConsentRequest>();
        var engine = CreateEngine(
            AutoApproveApprovals(activated, created),
            router: new StubRouter(Route(ConsentWorkflowMode.Internal, null, null)),
            gatewayOptions: new GatewayOptions());

        var res = await SubmitOrdersAsync(engine);

        activated.ShouldBeEmpty();
        res.AutoApproved.ShouldBeFalse();
        res.Request.Status.ShouldBe("PENDING");
    }

    private static Autheris.Application.ConsentRequests.Routing.ConsentWorkflowRouteResolution Route(ConsentWorkflowMode mode, Guid? systemId, WorkflowRouteScopeKind? scope) =>
        new(mode, systemId, 30, 30, false, scope);

    private static Task<PermissionSubmitResult> SubmitOrdersAsync(PermissionRequestEngine engine) =>
        engine.SubmitAsync(new PermissionRequestSubmission(
            UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
            GranteeType.User, "user:alice", "Need orders data access for billing.", ValidTo: Now.AddDays(30)));

    private static IConsentApprovalRepository CapturingApprovals() =>
        NullFake.Create<IConsentApprovalRepository>((m, args) =>
            m.Name == nameof(IConsentApprovalRepository.CreateConsentRequestAsync)
                ? Autheris.Tests.Common.Fakes.CreateConsentRequestFake.RunAsync(args!)
                : NullFake.UseDefault);

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_failing_notification_does_not_fail_a_committed_submission()
    {
        var engine = CreateEngine(
            CapturingApprovals(),
            notifications: new RecordingNotificationDispatcher { Failure = new InvalidOperationException("webhook down") });

        var res = await SubmitOrdersAsync(engine);

        res.Request.Status.ShouldBe("PENDING");
    }

    [Fact]
    public async Task Route_to_a_disabled_external_system_is_an_internal_route()
    {
        var engine = CreateEngine(
            CapturingApprovals(),
            router: new StubRouter(Route(ConsentWorkflowMode.External, Guid.NewGuid(), WorkflowRouteScopeKind.Domain)),
            systemEnabled: false);

        var res = await SubmitOrdersAsync(engine);

        res.Request.WorkflowMode.ShouldBe(ConsentWorkflowMode.Internal);
        res.Request.ExternalSystemId.ShouldBeNull();
        res.Request.Status.ShouldBe("PENDING");
    }

    [Fact]
    public async Task Submission_longer_than_the_route_maximum_duration_is_refused()
    {
        var engine = CreateEngine(
            CapturingApprovals(),
            router: new StubRouter(Route(ConsentWorkflowMode.Internal, null, WorkflowRouteScopeKind.Global) with { MaxDurationDays = 10 }));

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => SubmitOrdersAsync(engine));

        ex.Code.ShouldBe(ConsentDecisionErrorCodes.ValidityExceedsMaximum);
    }

    [Fact]
    public async Task Domain_routed_external_request_is_created_with_the_domain_route_system()
    {
        var systemId = Guid.NewGuid();
        var engine = CreateEngine(
            CapturingApprovals(),
            router: new StubRouter(Route(ConsentWorkflowMode.External, systemId, WorkflowRouteScopeKind.Domain)));

        var res = await SubmitOrdersAsync(engine);

        res.Request.WorkflowMode.ShouldBe(ConsentWorkflowMode.External);
        res.Request.ExternalSystemId.ShouldBe(systemId);
        res.Request.Status.ShouldBe("PENDING_EXTERNAL_APPROVAL");
    }

    [Fact]
    public async Task Unknown_route_kind_stays_internal_with_standard_approvers()
    {
        var engine = CreateEngine(
            CapturingApprovals(),
            router: new StubRouter(Route(ConsentWorkflowMode.Internal, null, null)));

        var res = await SubmitOrdersAsync(engine);

        res.Request.WorkflowMode.ShouldBe(ConsentWorkflowMode.Internal);
        res.Request.ExternalSystemId.ShouldBeNull();
        res.Request.Status.ShouldBe("PENDING");
    }

    [Fact]
    public async Task Delete_write_rule_is_rejected_before_the_request_is_stored()
    {
        var engine = CreateEngine(CapturingApprovals());

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
            GranteeType.User, "user:alice", "Need orders write access for billing.", ValidTo: Now.AddDays(30),
            RequestedWriteRules: [new WriteRule(Guid.Empty, WriteOperation.Delete, ["amount"], WriteRowScope.OwnRows, null, null)],
            IncludeReadAccess: false)));

        ex.Code.ShouldBe("VALIDATION_ERROR");
    }

    [Fact]
    public async Task Write_rule_on_unknown_column_is_rejected()
    {
        var engine = CreateEngine(CapturingApprovals());

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
            GranteeType.User, "user:alice", "Need orders write access for billing.", ValidTo: Now.AddDays(30),
            RequestedWriteRules: [new WriteRule(Guid.Empty, WriteOperation.Insert, ["does_not_exist"], WriteRowScope.OwnRows, null, null)],
            IncludeReadAccess: false)));

        ex.Code.ShouldBe("VALIDATION_ERROR");
    }

    private static ITableMetadataRepository DefaultMetadata(params TableMetadata[] extra)
    {
        var byTable = new Dictionary<TableIdentifier, TableMetadata>
        {
            [OrdersTable] = new()
            {
                Identifier = OrdersTable,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", IsActive = true },
                Columns = [new TableColumn { ColumnName = "email", DataType = "VARCHAR" }, new TableColumn { ColumnName = "amount", DataType = "DECIMAL" }]
            },
            [HiddenTable] = new()
            {
                Identifier = HiddenTable,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "secret_internal", IsActive = true, DiscoveryHidden = true }
            }
        };
        foreach (var e in extra)
        {
            byTable[e.Identifier] = e;
        }

        return NullFake.Create<ITableMetadataRepository>((m, args) =>
        {
            if (m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync) && args is [TableIdentifier tid, ..])
            {
                return Task.FromResult(byTable.GetValueOrDefault(tid));
            }

            return NullFake.UseDefault;
        });
    }

    [Fact]
    public async Task Missing_end_date_rejected()
    {
        var approvals = NullFake.Create<IConsentApprovalRepository>();
        var engine = CreateEngine(approvals);

        var dataEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Need orders read access for reporting.")));
        dataEx.Code.ShouldBe(GrantErrorCodes.EndDateRequired);

        var unmaskEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Unmask, PermissionTarget.ForTable(OrdersTable, ["email"]),
                GranteeType.User, "user:alice", "Need unmasked emails for customer support.")));
        unmaskEx.Code.ShouldBe(GrantErrorCodes.EndDateRequired);
    }

    [Fact]
    public async Task Duplicate_pending_rejected()
    {
        var seededId = Guid.NewGuid();
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.GetRequestsByRequesterSidAsync)
                ? Task.FromResult<IReadOnlyList<ConsentRequest>>(
                [
                    new ConsentRequest
                    {
                        Id = seededId,
                        TableIdentifier = OrdersTable,
                        RequesterSid = new Sid("user:alice"),
                        RequestedGranteeType = GranteeType.User,
                        RequestedGranteeRef = "user:alice",
                        RequestKind = ConsentRequestKind.Data,
                        Status = "PENDING"                    }
                ])
                : NullFake.UseDefault);

        var engine = CreateEngine(approvals);
        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Need orders data access for billing.", ValidTo: Now.AddDays(30))));
        ex.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        ex.PendingRequestId.ShouldBe(seededId);
    }

    [Theory]
    [InlineData(ConsentRequestKind.Data)]
    [InlineData(ConsentRequestKind.Unmask)]
    public async Task Submit_DuplicatePending_ExceptionCarriesPendingRequestIdOnlyForDuplicateCode(ConsentRequestKind kind)
    {
        var seededId = Guid.NewGuid();
        IReadOnlyList<string>? columns = kind == ConsentRequestKind.Unmask ? ["email"] : null;
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.GetRequestsByRequesterSidAsync)
                ? Task.FromResult<IReadOnlyList<ConsentRequest>>(
                [
                    new ConsentRequest
                    {
                        Id = seededId,
                        TableIdentifier = OrdersTable,
                        RequesterSid = new Sid("user:alice"),
                        RequestedGranteeType = GranteeType.User,
                        RequestedGranteeRef = "user:alice",
                        RequestKind = kind,
                        TargetColumns = columns,
                        Status = "PENDING"                    }
                ])
                : NullFake.UseDefault);
        var engine = CreateEngine(approvals);

        var duplicate = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), kind, PermissionTarget.ForTable(OrdersTable, columns),
                GranteeType.User, "user:alice", "Need orders data access for billing.", ValidTo: Now.AddDays(30))));
        duplicate.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        duplicate.PendingRequestId.ShouldBe(seededId);
        duplicate.Message.ShouldNotContain(seededId.ToString());

        // A different failure code (missing end date) must not carry a pending request id.
        var other = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), kind, PermissionTarget.ForTable(OrdersTable, columns),
                GranteeType.User, "user:alice", "Need orders data access for billing.")));
        other.Code.ShouldNotBe("DUPLICATE_PENDING_REQUEST");
        other.PendingRequestId.ShouldBeNull();
    }

    [Fact]
    public async Task Submit_DuplicatePendingCatalog_ExceptionCarriesPendingRequestId()
    {
        var seededId = Guid.NewGuid();
        var containerId = Guid.NewGuid();
        var approvals = PendingApprovals(new ConsentRequest
        {
            Id = seededId,
            RequesterSid = new Sid("user:alice"),
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "user:alice",
            RequestKind = ConsentRequestKind.Catalog,
            ContainerKind = ContainerKind.Domain,
            ContainerId = containerId,
            Status = "PENDING"        });
        var engine = CreateEngine(approvals);

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Catalog, PermissionTarget.ForContainer(ContainerKind.Domain, containerId),
                GranteeType.User, "user:alice", "Need catalog visibility for the domain.", ValidTo: Now.AddDays(30))));

        ex.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        ex.PendingRequestId.ShouldBe(seededId);
    }

    [Fact]
    public async Task Submit_DuplicatePendingProfileAssignment_ExceptionCarriesPendingRequestId()
    {
        var seededId = Guid.NewGuid();
        var profileId = Guid.NewGuid();
        var approvals = PendingApprovals(new ConsentRequest
        {
            Id = seededId,
            RequesterSid = new Sid("user:alice"),
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "user:alice",
            RequestKind = ConsentRequestKind.ProfileAssignment,
            ProfileId = profileId,
            Status = "PENDING"        });
        var engine = CreateEngine(approvals);

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.ProfileAssignment, PermissionTarget.ForProfile(profileId),
                GranteeType.User, "user:alice", "Need the analyst profile for reporting.", ValidTo: Now.AddDays(30))));

        ex.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        ex.PendingRequestId.ShouldBe(seededId);
    }

    private static IConsentApprovalRepository PendingApprovals(ConsentRequest seeded) =>
        NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.GetRequestsByRequesterSidAsync)
                ? Task.FromResult<IReadOnlyList<ConsentRequest>>([seeded])
                : NullFake.UseDefault);

    [Fact]
    public async Task Bundle_items_routed_individually()
    {
        var created = new List<ConsentRequest>();
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, args) =>
        {
            if (m.Name == nameof(IConsentApprovalRepository.CreateConsentRequestAsync))
            {
                var r = (ConsentRequest)args![0]!;
                created.Add(r);
                return Task.FromResult(r);
            }

            return NullFake.UseDefault;
        });

        var table2 = new TableIdentifier("hr", "dbo", "employees");
        var metadata = DefaultMetadata(new TableMetadata
        {
            Identifier = table2,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "hr", SchemaName = "dbo", TableName = "employees", IsActive = true }
        });

        var engine = CreateEngine(approvals, metadata: metadata, notifications: new RecordingNotificationDispatcher { Failure = new InvalidOperationException("webhook down") });
        var items = new[]
        {
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable), GranteeType.User, "user:alice", "Quarterly sales audit reporting.", ValidTo: Now.AddDays(14)),
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Unmask, PermissionTarget.ForTable(table2), GranteeType.User, "user:alice", "Payroll discrepancy verification.", ValidTo: Now.AddDays(14))
        };

        var result = await engine.SubmitBundleAsync(UserPrincipal(), items);
        result.BundleRequests!.Count.ShouldBe(2, "a failing notice about a stored bundle is not an error of the submission");
        result.BundleId.ShouldNotBeNull();
        created.Count.ShouldBe(2);
        created.Select(c => c.BundleId).Distinct().ShouldHaveSingleItem().ShouldBe(result.BundleId);
        created[0].Id.ShouldNotBe(created[1].Id);
        created[0].RequestKind.ShouldBe(ConsentRequestKind.Data);
        created[1].RequestKind.ShouldBe(ConsentRequestKind.Unmask);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(GranteeType.ServicePrincipal, "realm:corp:analysts")]
    [InlineData(GranteeType.User, "realm:corp:analysts")]
    [InlineData(GranteeType.ServicePrincipal, "group:S-1-5-21-ANALYSTS")]
    public async Task A_group_reference_under_a_personal_grantee_type_is_refused(GranteeType type, string reference)
    {
        var engine = CreateEngine(CapturingApprovals());

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(new PermissionRequestSubmission(
            UserPrincipal(), ConsentRequestKind.Unmask, PermissionTarget.ForTable(OrdersTable), type, reference, "Quarterly sales audit reporting.", ValidTo: Now.AddDays(14))));

        ex.Code.ShouldBe("VALIDATION_ERROR");
    }

    [Fact]
    public async Task ServicePrincipal_can_request_data_access()
    {
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, args) =>
            m.Name == nameof(IConsentApprovalRepository.CreateConsentRequestAsync)
                ? Autheris.Tests.Common.Fakes.CreateConsentRequestFake.RunAsync(args!)
                : NullFake.UseDefault);
        var audit = new InMemoryAuditWriter();
        var engine = CreateEngine(approvals, audit: audit);

        var res = await engine.SubmitAsync(new PermissionRequestSubmission(
            SpPrincipal(),
            ConsentRequestKind.Data,
            PermissionTarget.ForTable(OrdersTable),
            GranteeType.ServicePrincipal,
            "sp:sp-client-1",
            "Automated nightly ETL pipeline sync.",
            ValidTo: Now.AddDays(90)));

        res.Request.RequesterSid.ShouldBe(new Sid("sp:sp-client-1"));
        res.Request.GrantKind.ShouldBe(PermissionGrantKind.Data);
        audit.Entries.ShouldContain(e => e.DetailsJson.Contains("\"ActorKind\":\"ServicePrincipal\""));
    }

    [Fact]
    public async Task Anonymous_or_unresolved_subject_rejected()
    {
        var engine = CreateEngine(NullFake.Create<IConsentApprovalRepository>());
        var unauthenticated = UserPrincipal(authenticated: false);
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "anonymous")], "Bearer"));

        (await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(unauthenticated, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10)))))
            .Code.ShouldBe("UNAUTHENTICATED");

        (await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(anonymous, ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10)))))
            .Code.ShouldBe("UNAUTHENTICATED");
    }

    [Fact]
    public async Task Invisible_target_same_response_as_missing()
    {
        var engine = CreateEngine(NullFake.Create<IConsentApprovalRepository>());
        var missingTable = new TableIdentifier("sales", "dbo", "does_not_exist");

        var missingEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(missingTable),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));

        var hiddenEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(HiddenTable),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));

        hiddenEx.Code.ShouldBe(missingEx.Code);
        hiddenEx.Message.ShouldBe(missingEx.Message);
    }

    [Fact]
    public async Task Bundle_cap_and_pending_cap_enforced()
    {
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.CountPendingRequestsForRequesterAsync)
                ? Task.FromResult(10)
                : NullFake.UseDefault);

        var policyProvider = NullFake.Create<IAccessPolicySettingsProvider>((m, _) =>
            m.Name == nameof(IAccessPolicySettingsProvider.GetEffectiveAsync)
                ? Task.FromResult(AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions
                {
                    MaxBundleItems = 2,
                    MaxPendingRequestsPerRequester = 10
                }))
                : NullFake.UseDefault);

        var engine = CreateEngine(approvals, policyProvider: policyProvider);
        var tooBigBundle = Enumerable.Range(0, 3).Select(_ =>
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Valid bundle justification text.", ValidTo: Now.AddDays(10))).ToArray();

        var bundleEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitBundleAsync(UserPrincipal(), tooBigBundle));
        bundleEx.Code.ShouldBe("BUNDLE_LIMIT_EXCEEDED");

        var pendingEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(tooBigBundle[0]));
        pendingEx.Code.ShouldBe("PENDING_REQUEST_LIMIT_EXCEEDED");
    }

    [Fact]
    public async Task Pending_cap_per_requester()
    {
        // Deployment default (100) applies without a stored policy: a requester at the cap cannot open another request.
        var atDefaultCap = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.CountPendingRequestsForRequesterAsync) ? Task.FromResult(100) : NullFake.UseDefault);
        var submission = new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
            GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10));

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => CreateEngine(atDefaultCap).SubmitAsync(submission));
        ex.Code.ShouldBe("PENDING_REQUEST_LIMIT_EXCEEDED");

        // A stored access policy may tighten the cap.
        var tightened = NullFake.Create<IAccessPolicySettingsProvider>((m, _) =>
            m.Name == nameof(IAccessPolicySettingsProvider.GetEffectiveAsync)
                ? Task.FromResult(AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions { MaxPendingRequestsPerRequester = 3 }))
                : NullFake.UseDefault);
        var atTightenedCap = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.CountPendingRequestsForRequesterAsync) ? Task.FromResult(3) : NullFake.UseDefault);
        var tightEx = await Should.ThrowAsync<ConsentRequestException>(() => CreateEngine(atTightenedCap, policyProvider: tightened).SubmitAsync(submission));
        tightEx.Code.ShouldBe("PENDING_REQUEST_LIMIT_EXCEEDED");
    }

    [Fact]
    public async Task Caps_enforced()
    {
        // Deployment default bundle cap (50) applies without a stored policy.
        var engine = CreateEngine(NullFake.Create<IConsentApprovalRepository>());
        var oversized = Enumerable.Range(0, 51).Select(_ =>
            new PermissionRequestSubmission(UserPrincipal(), ConsentRequestKind.Data, PermissionTarget.ForTable(OrdersTable),
                GranteeType.User, "user:alice", "Valid bundle justification text.", ValidTo: Now.AddDays(10))).ToArray();
        (await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitBundleAsync(UserPrincipal(), oversized)))
            .Code.ShouldBe("BUNDLE_LIMIT_EXCEEDED");

        // Caps are bounded: a policy cannot raise a cap beyond the hard maximum.
        AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions { MaxBundleItems = 5000 }).MaxBundleItems.ShouldBeLessThanOrEqualTo(1000);
    }

    [Fact]
    public async Task Whitespace_or_blank_target_columns_rejected()
    {
        var engine = CreateEngine(NullFake.Create<IConsentApprovalRepository>());

        var blankOnlyEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Data,
                PermissionTarget.ForTable(OrdersTable, ["   ", ""]),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));
        blankOnlyEx.Code.ShouldBe("VALIDATION_ERROR");

        var mixedBlankEx = await Should.ThrowAsync<ConsentRequestException>(() => engine.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Unmask,
                PermissionTarget.ForTable(OrdersTable, ["email", " "]),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));
        mixedBlankEx.Code.ShouldBe("VALIDATION_ERROR");
    }

    [Fact]
    public async Task Column_scoped_request_when_metadata_absent_or_empty_rejected()
    {
        var emptyColsTable = new TableIdentifier("sales", "dbo", "no_cols");
        var metadata = DefaultMetadata(new TableMetadata
        {
            Identifier = emptyColsTable,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "no_cols", IsActive = true },
            Columns = []
        });

        var engineWithEmptyCols = CreateEngine(NullFake.Create<IConsentApprovalRepository>(), metadata: metadata);
        var emptyColsEx = await Should.ThrowAsync<ConsentRequestException>(() => engineWithEmptyCols.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Data,
                PermissionTarget.ForTable(emptyColsTable, ["email"]),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));
        emptyColsEx.Code.ShouldBe("TARGET_NOT_FOUND");

        var engineWithoutMetadata = new PermissionRequestEngine(
            NullFake.Create<IConsentApprovalRepository>(),
            new InMemoryAuditWriter(),
            new ApproverResolver(),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            Array.Empty<IGrantEffectApplier>(),
            metadataRepository: null,
            timeProvider: new FakeTimeProvider(Now));

        var noMetaEx = await Should.ThrowAsync<ConsentRequestException>(() => engineWithoutMetadata.SubmitAsync(
            new PermissionRequestSubmission(
                UserPrincipal(), ConsentRequestKind.Unmask,
                PermissionTarget.ForTable(OrdersTable, ["email"]),
                GranteeType.User, "user:alice", "Valid justification text here.", ValidTo: Now.AddDays(10))));
        noMetaEx.Code.ShouldBe("COLUMN_METADATA_UNAVAILABLE");
    }
}

file sealed class StubRouter(Autheris.Application.ConsentRequests.Routing.ConsentWorkflowRouteResolution resolution)
    : Autheris.Application.ConsentRequests.Routing.IConsentWorkflowRouter
{
    public Task<Autheris.Application.ConsentRequests.Routing.ConsentWorkflowRouteResolution> ResolveForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
        Task.FromResult(resolution);

    public Task<Autheris.Application.ConsentRequests.Routing.ConsentWorkflowRouteResolution> ResolveForTablesAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct = default) =>
        Task.FromResult(resolution);
}
