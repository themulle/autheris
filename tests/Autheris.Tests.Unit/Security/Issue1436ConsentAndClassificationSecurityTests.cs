namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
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
using Autheris.Application.Security.Totp.Interfaces;
using Autheris.Application.Security.Totp.Services;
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
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class Issue1436ConsentAndClassificationSecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly DateTimeOffset Now = new(2026, 5, 10, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier OrdersId = new("sales", "dbo", "orders");

    private static ClaimsPrincipal AdminPrincipal(string sid, TenantId tenant, params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new("tenant_id", tenant.Value)
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    private static SecurityPrincipalContext AdminContext(string sid, TenantId tenant, params string[] roles) => new()
    {
        UserSid = new Sid(sid),
        TenantId = tenant,
        GroupSids = new HashSet<Sid>(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        TenantRoles = new HashSet<string>(roles, StringComparer.OrdinalIgnoreCase),
        ClusterRoles = new HashSet<string>(),
        AuthenticationScheme = "ExternalWorkflow",
        IsAuthenticated = true,
        Principal = AdminPrincipal(sid, tenant, roles)
    };

    private static TableMetadata OrdersTable(TenantId? ownerTenant = null, bool isActive = true) => new()
    {
        Identifier = OrdersId,
        OwnerTenantId = ownerTenant?.Value,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = OrdersId.Domain,
            SchemaName = OrdersId.Schema,
            TableName = OrdersId.TableName,
            Description = "Orders",
            IsActive = isActive
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "email", DataType = "varchar" },
            new TableColumn { ColumnName = "ssn", DataType = "varchar" }
        ]
    };

    // ------------------------------------------------------------------
    // Finding #1: Internal vs External workflow mode enforcement (409)
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InternalDecision_OnExternalWorkflowRequest_Throws409WorkflowModeMismatch_AndWritesNoGrant(bool approve)
    {
        var extSystemId = Guid.NewGuid();
        var pendingExternal = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            Version = 1,
            TenantId = TenantA,
            RequesterSid = new Sid("user:bob"),
            RequestKind = ConsentRequestKind.Data,
            TableIdentifier = OrdersId,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "user:bob",
            BusinessJustification = "Need order access.",
            Status = "PENDING_EXTERNAL_APPROVAL",
            WorkflowMode = ConsentWorkflowMode.External,
            ExternalSystemId = extSystemId,
            RequestedAt = Now,
            RequestedValidTo = Now.AddDays(30)
        };

        var store = new DecisionRepoFake(pendingExternal);
        var applier = new TrackingDataApplier();
        var engine = CreateDecisionEngine(store, applier);

        var ex = await Should.ThrowAsync<ConsentDecisionException>(() =>
            engine.DecideAsync(new PermissionDecisionCommand(
                pendingExternal.Id,
                1,
                AdminContext("user:alice", TenantA, "GovernanceAdmin"),
                Approve: approve,
                ValidTo: approve ? Now.AddDays(10) : null,
                Reason: approve ? null : "Rejected internally.")));

        ex.StatusCode.ShouldBe(409);
        ex.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.WorkflowModeMismatch);
        store.Current.Status.ShouldBe("PENDING_EXTERNAL_APPROVAL");
        applier.ApplyCalls.ShouldBe(0);
    }

    [Fact]
    public async Task ExternalEvidence_OnInternalRequest_Throws409_WhileMatchingExternalRequest_Succeeds()
    {
        var internalReq = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            Version = 1,
            TenantId = TenantA,
            RequesterSid = new Sid("user:bob"),
            RequestKind = ConsentRequestKind.Data,
            TableIdentifier = OrdersId,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "user:bob",
            BusinessJustification = "Need order access.",
            Status = "PENDING",
            WorkflowMode = ConsentWorkflowMode.Internal,
            RequestedAt = Now,
            RequestedValidTo = Now.AddDays(30)
        };

        var storeInternal = new DecisionRepoFake(internalReq);
        var applierInternal = new TrackingDataApplier();
        var engineInternal = CreateDecisionEngine(storeInternal, applierInternal);
        var evidence = new ExternalDecisionEvidence(Guid.NewGuid(), "EXT-101");

        var ex = await Should.ThrowAsync<ConsentDecisionException>(() =>
            engineInternal.DecideAsync(new PermissionDecisionCommand(
                internalReq.Id,
                1,
                AdminContext("user:alice", TenantA, "GovernanceAdmin"),
                Approve: true,
                ValidTo: Now.AddDays(10),
                External: evidence)));

        ex.StatusCode.ShouldBe(409);
        ex.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.WorkflowModeMismatch);
        storeInternal.Current.Status.ShouldBe("PENDING");
        applierInternal.ApplyCalls.ShouldBe(0);

        // Matching external request + external system succeeds cleanly.
        var extSystemId = Guid.NewGuid();
        var externalReq = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            Version = 1,
            TenantId = TenantA,
            RequesterSid = new Sid("user:bob"),
            RequestKind = ConsentRequestKind.Data,
            TableIdentifier = OrdersId,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = "user:bob",
            BusinessJustification = "Need order access.",
            Status = "PENDING_EXTERNAL_APPROVAL",
            WorkflowMode = ConsentWorkflowMode.External,
            ExternalSystemId = extSystemId,
            RequestedAt = Now,
            RequestedValidTo = Now.AddDays(30)
        };

        var storeExternal = new DecisionRepoFake(externalReq);
        var applierExternal = new TrackingDataApplier();
        var engineExternal = CreateDecisionEngine(storeExternal, applierExternal);

        var ok = await engineExternal.DecideAsync(new PermissionDecisionCommand(
            externalReq.Id,
            1,
            AdminContext("user:alice", TenantA, "GovernanceAdmin"),
            Approve: true,
            ValidTo: Now.AddDays(10),
            External: new ExternalDecisionEvidence(extSystemId, "TICKET-42")));

        ok.Request.Status.ShouldBe("APPROVED");
        applierExternal.ApplyCalls.ShouldBe(1);
    }

    // ------------------------------------------------------------------
    // Finding #2: Tenant ownership guard in Declarative Apply & MCP Plan
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeclarativeApply_ForeignTenantAndInactiveTable_BehaveIdenticallyToMissing_NoConsentsWritten(bool dryRun)
    {
        var manifest = new DeclarativeConsentManifest(
            "1.0",
            [new DeclarativeConsentPolicy("sales", "dbo", "orders", "User", "user:bob", "Allow", [new DeclarativeColumnRule("id", "Clear")], Description: "Allow clear read on id column", ValidUntil: DateTimeOffset.UtcNow.AddDays(30), TenantId: TenantA.Value)],
            TenantId: TenantA.Value);
        var caller = AdminPrincipal("user:gov", TenantA, "GovernanceAdmin");

        var (missingResult, missingConsents) = await RunDeclarativeApplyAsync([], caller, manifest, dryRun);
        var (foreignResult, foreignConsents) = await RunDeclarativeApplyAsync([OrdersTable(ownerTenant: TenantB)], caller, manifest, dryRun);
        var (inactiveResult, inactiveConsents) = await RunDeclarativeApplyAsync([OrdersTable(ownerTenant: TenantA, isActive: false)], caller, manifest, dryRun);

        foreignResult.Applied.ShouldBe(0);
        foreignResult.Details.ShouldBe(missingResult.Details);
        foreignConsents.ShouldBeEmpty();

        inactiveResult.Applied.ShouldBe(0);
        inactiveResult.Details.ShouldBe(missingResult.Details);
        inactiveConsents.ShouldBeEmpty();
    }

    [Fact]
    public async Task AccessPlanning_PlanAccess_And_ApplyAccess_RejectForeignTenantIdenticallyToMissing()
    {
        var foreignTables = new InMemoryTableMetadataRepository(OrdersTable(ownerTenant: TenantB));
        var emptyTables = new InMemoryTableMetadataRepository();
        var missingPlanSvc = CreateAccessPlanningService(emptyTables, new TrackingWritableConsentRepo());
        var foreignPlanSvc = CreateAccessPlanningService(foreignTables, new TrackingWritableConsentRepo());

        var req = new AdminPlanAccessRequest(
            OrdersId.ToString(),
            [new PrincipalAccessGrant("user:bob", new Dictionary<string, string> { ["id"] = "Clear" }, ValidUntil: Now.AddDays(30))],
            "Grant access");

        var missingOutcome = await CaptureOutcomeAsync(() => missingPlanSvc.PlanAccessAsync(req, "user:admin", TenantA.Value));
        var foreignOutcome = await CaptureOutcomeAsync(() => foreignPlanSvc.PlanAccessAsync(req, "user:admin", TenantA.Value));
        foreignOutcome.ExceptionType.ShouldBe(missingOutcome.ExceptionType);
        foreignOutcome.ExceptionMessage.ShouldBe(missingOutcome.ExceptionMessage);
        if (missingOutcome.Result is not null && foreignOutcome.Result is not null)
        {
            foreignOutcome.Result.Warnings.ShouldBe(missingOutcome.Result.Warnings);
            foreignOutcome.Result.Diffs.ShouldBe(missingOutcome.Result.Diffs);
        }

        // Also test TOCTOU ownership transfer between Plan and Apply vs table removed before Apply.
        var tableA = OrdersTable(ownerTenant: TenantA);
        var mutableForeignTables = new InMemoryTableMetadataRepository(tableA);
        var writableForeignConsents = new TrackingWritableConsentRepo();
        var totp = new TotpVerificationService();
        var secrets = new InMemoryTotpSecretStore();
        var enrollment = totp.GenerateEnrollment("user:admin", "admin@test.local");
        await secrets.SetSecretAsync("user:admin", enrollment.SecretBase32);

        var foreignApplySvc = CreateAccessPlanningService(mutableForeignTables, writableForeignConsents, totp, secrets);
        var planF = await foreignApplySvc.PlanAccessAsync(req, "user:admin", TenantA.Value);
        var confirmedF = await foreignApplySvc.ConfirmPlanAsync(planF.PlanId, totp.GenerateTotpCode(enrollment.SecretBase32), "user:admin");
        confirmedF.ConfirmationToken.ShouldNotBeNullOrWhiteSpace();
        mutableForeignTables.Add(tableA with { OwnerTenantId = TenantB.Value });
        var foreignApplyOutcome = await CaptureOutcomeAsync(() =>
            foreignApplySvc.ApplyAccessAsync(new AdminApplyAccessRequest(planF.PlanId, confirmedF.ConfirmationToken!), "user:admin", TenantA));

        var mutableMissingTables = new InMemoryTableMetadataRepository(tableA);
        var writableMissingConsents = new TrackingWritableConsentRepo();
        var missingTotp = new TotpVerificationService();
        var missingSecrets = new InMemoryTotpSecretStore();
        await missingSecrets.SetSecretAsync("user:admin", enrollment.SecretBase32);
        var missingApplySvc = CreateAccessPlanningService(mutableMissingTables, writableMissingConsents, missingTotp, missingSecrets);
        var planM = await missingApplySvc.PlanAccessAsync(req, "user:admin", TenantA.Value);
        var confirmedM = await missingApplySvc.ConfirmPlanAsync(planM.PlanId, missingTotp.GenerateTotpCode(enrollment.SecretBase32), "user:admin");
        mutableMissingTables.Add(tableA with { Table = tableA.Table with { IsActive = false } });
        var missingApplyOutcome = await CaptureOutcomeAsync(() =>
            missingApplySvc.ApplyAccessAsync(new AdminApplyAccessRequest(planM.PlanId, confirmedM.ConfirmationToken!), "user:admin", TenantA));

        writableForeignConsents.ReplacedBatches.ShouldBeEmpty();
        foreignApplyOutcome.ExceptionType.ShouldBe(missingApplyOutcome.ExceptionType);
        foreignApplyOutcome.ExceptionMessage.ShouldBe(missingApplyOutcome.ExceptionMessage);
    }

    // ------------------------------------------------------------------
    // Finding #4: Downgrade requires Step-Up + Four-Eyes on Secret
    // ------------------------------------------------------------------

    [Fact]
    public async Task ClassificationApproval_DowngradeExistingSecretTable_RequiresStepUpAndFourEyesDistinctApprover()
    {
        var table = OrdersTable(ownerTenant: TenantA);
        var tables = new InMemoryTableMetadataRepository(table);
        var domainRepo = new InMemoryClassProtectionDomainRepo();
        var auditWriter = new InMemoryAuditWriter();
        var cap = new GovernanceCapabilities(domainRepository: domainRepo);
        var domainSvc = new GovernanceDomainService(domainRepo, tables, new TrackingWritableConsentRepo(), auditWriter, cap, timeProvider: new FakeTimeProvider(Now));

        var govAdmin1 = AdminContext("user:gov1", TenantA, "GovernanceAdmin");
        var setRes = await domainSvc.SetTableProtectionAsync(govAdmin1, TenantA, OrdersId.ToString(), ProtectionClass.Secret, null);
        setRes.Status.ShouldBe(DomainServiceStatus.Ok);

        var totp = new DeterministicTotpService();
        var secrets = new InMemoryTotpSecretStore();
        await secrets.SetSecretAsync("user:gov1", "SECRET1");
        await secrets.SetSecretAsync("user:gov2", "SECRET2");

        var proposalStore = new InMemoryClassificationProposalStore();
        using var epochProvider = new GovernanceEpochProvider(domainRepo);
        using var protectionProvider = new ProtectionSnapshotProvider(tables, domainRepo, epochProvider, StaticCatalogVersionProvider.Instance);
        var sm = new ClassificationWorkflowStateMachine(
            new FakeOptionsMonitor<GatewayOptions>(new GatewayOptions()),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            proposalStore,
            totpService: totp,
            totpSecretStore: secrets,
            governanceDomainService: domainSvc,
            capabilities: cap,
            domainRepository: domainRepo,
            tableMetadataRepository: tables,
            protectionProvider: protectionProvider);

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            OrdersId,
            "user:owner",
            "PENDING_OWNER_REVIEW",
            [
                new ColumnClassificationProposal("id", "int", "L2_INTERNAL", 2, null, "NONE", 0.9, false, ProposedProtectionClass: ProtectionClass.Internal),
                new ColumnClassificationProposal("ssn", "varchar", "L2_INTERNAL", 2, null, "NONE", 0.9, false, ProposedProtectionClass: ProtectionClass.Internal)
            ],
            Now,
            ProposedBySid: "user:requester",
            TenantId: TenantA);
        await proposalStore.SaveProposalAsync(proposal);

        var gov1Principal = AdminPrincipal("user:gov1", TenantA, "GovernanceAdmin");
        var gov2Principal = AdminPrincipal("user:gov2", TenantA, "GovernanceAdmin");

        // 1. Missing Step-Up rejected.
        var noTotp = await sm.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov1"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [],
            TenantId: TenantA, Caller: gov1Principal));
        noTotp.Success.ShouldBeFalse();
        noTotp.RequiresStepUpAuth.ShouldBeTrue();
        noTotp.ErrorCode.ShouldBe("STEP_UP_AUTH_REQUIRED");

        // 2. First approver with TOTP moves to PENDING_SECOND_APPROVAL; Secret remains intact.
        var step1 = await sm.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov1"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [],
            StepUpAuthToken: "111111",
            TenantId: TenantA, Caller: gov1Principal));
        step1.Success.ShouldBeTrue();
        step1.NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);

        var (protAfterStep1, _) = await domainRepo.GetProtectionAsync(TenantA, table.Table.Id);
        protAfterStep1!.Class.ShouldBe(ProtectionClass.Secret);

        // 3. Same approver cannot give second approval (fresh TOTP passes Step-Up and hits four-eyes check).
        var savedStep1 = (await proposalStore.GetProposalByIdAsync(proposal.ProposalId, TenantA))!;
        var sameApprover = await sm.TransitionAsync(savedStep1, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov1"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [],
            StepUpAuthToken: "222222",
            TenantId: TenantA, Caller: gov1Principal));
        sameApprover.Success.ShouldBeFalse();
        sameApprover.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesSameApprover);

        // 4. Second distinct approver without TOTP fails Step-Up.
        var secondNoTotp = await sm.TransitionAsync(savedStep1, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov2"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [],
            TenantId: TenantA, Caller: gov2Principal));
        secondNoTotp.Success.ShouldBeFalse();
        secondNoTotp.RequiresStepUpAuth.ShouldBeTrue();

        // 5. Distinct second approver with TOTP completes downgrade.
        var step2 = await sm.TransitionAsync(savedStep1, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov2"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [],
            StepUpAuthToken: "333333",
            TenantId: TenantA, Caller: gov2Principal));
        step2.Success.ShouldBeTrue($"{step2.ErrorCode}: {step2.Message}");
        step2.NewStatus.ShouldBe("CLASSIFIED");

        var (protAfterStep2, _) = await domainRepo.GetProtectionAsync(TenantA, table.Table.Id);
        protAfterStep2!.Class.ShouldBe(ProtectionClass.Internal);
    }

    [Fact]
    public async Task ClassificationApproval_DowngradeSecretColumnOnly_ViaEffectiveProtectionClass_AndServerSideSod()
    {
        var table = OrdersTable(ownerTenant: TenantA);
        var tables = new InMemoryTableMetadataRepository(table);
        var domainRepo = new InMemoryClassProtectionDomainRepo();
        var cap = new GovernanceCapabilities(domainRepository: domainRepo);
        var domainSvc = new GovernanceDomainService(domainRepo, tables, new TrackingWritableConsentRepo(), new InMemoryAuditWriter(), cap, timeProvider: new FakeTimeProvider(Now));

        var govAdmin1 = AdminContext("user:gov1", TenantA, "GovernanceAdmin");
        await domainSvc.SetTableProtectionAsync(govAdmin1, TenantA, OrdersId.ToString(), ProtectionClass.Confidential, null);
        await domainSvc.SetColumnProtectionAsync(govAdmin1, TenantA, OrdersId.ToString(), "ssn", ProtectionClass.Secret, "PII_SSN");

        var proposalStore = new InMemoryClassificationProposalStore();
        var totp = new TotpVerificationService();
        var secrets = new InMemoryTotpSecretStore();
        var e1 = totp.GenerateEnrollment("user:gov1", "gov1@test.local");
        await secrets.SetSecretAsync("user:gov1", e1.SecretBase32);

        using var epochProvider = new GovernanceEpochProvider(domainRepo);
        using var protectionProvider = new ProtectionSnapshotProvider(tables, domainRepo, epochProvider, StaticCatalogVersionProvider.Instance);
        var sm = new ClassificationWorkflowStateMachine(
            new FakeOptionsMonitor<GatewayOptions>(new GatewayOptions()),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            proposalStore,
            totpService: totp,
            totpSecretStore: secrets,
            governanceDomainService: domainSvc,
            capabilities: cap,
            domainRepository: domainRepo,
            tableMetadataRepository: tables,
            protectionProvider: protectionProvider);

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            OrdersId,
            "user:owner",
            "PENDING_OWNER_REVIEW",
            [
                new ColumnClassificationProposal("id", "int", "L3_CONFIDENTIAL", 3, null, "NONE", 1.0, false, ProposedProtectionClass: ProtectionClass.Confidential),
                new ColumnClassificationProposal("ssn", "varchar", "L1_PUBLIC", 1, null, "NONE", 1.0, false, ProposedProtectionClass: ProtectionClass.Internal)
            ],
            Now,
            ProposedBySid: "user:requester",
            TenantId: TenantA);
        await proposalStore.SaveProposalAsync(proposal);

        // Even when ExistingTableClass is omitted by caller, server-side SoD blocks requester from deciding own downgrade.
        var sodBlocked = await sm.TransitionAsync(proposal, new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:requester"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [new ColumnClassificationDecision("ssn", "OVERRIDE", "", 1, "NONE", EffectiveProtectionClass: ProtectionClass.Internal)],
            TenantId: TenantA,
            Caller: AdminPrincipal("user:requester", TenantA, "GovernanceAdmin")));
        sodBlocked.Success.ShouldBeFalse();
        sodBlocked.ErrorCode.ShouldBe("SOD_REQUESTER_DOWNGRADE_FORBIDDEN");

        // Column downgrade of Secret requires Step-Up first, then four-eyes PENDING_SECOND_APPROVAL even at low rank 1.
        var req = new TableClassificationApprovalRequest(
            proposal.ProposalId, OrdersId, new Sid("user:gov1"), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
            [new ColumnClassificationDecision("ssn", "OVERRIDE", "", 1, "NONE", EffectiveProtectionClass: ProtectionClass.Internal)],
            StepUpAuthToken: totp.GenerateTotpCode(e1.SecretBase32),
            TenantId: TenantA,
            Caller: AdminPrincipal("user:gov1", TenantA, "GovernanceAdmin"));

        var step1 = await sm.TransitionAsync(proposal, req);
        step1.Success.ShouldBeTrue();
        step1.NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
    }

    // ------------------------------------------------------------------
    // Finding #5: AI classification validation, deterministic floor & zero-touch cap
    // ------------------------------------------------------------------

    [Fact]
    public async Task ClassificationAi_DowngradeAttempt_EnforcesDeterministicFloor_AndDisablesZeroTouch()
    {
        var gw = CreateAutoApproveAiGatewayOptions();
        var aiProvider = new StubClassificationAiProvider(_ =>
        [
            new ColumnClassificationProposal("iban", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, "Safe public field", ProtectionClass.Public),
            new ColumnClassificationProposal("notes", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, "Plain text", ProtectionClass.Public)
        ]);

        var engine = new ClassificationEngine(
            new FakeOptionsMonitor<GatewayOptions>(gw),
            NullLogger<ClassificationEngine>.Instance,
            aiProvider: aiProvider);
        var stateMachine = new ClassificationWorkflowStateMachine(
            new FakeOptionsMonitor<GatewayOptions>(gw),
            NullLogger<ClassificationWorkflowStateMachine>.Instance);

        var ctx = new TableClassificationContext(OrdersId, [new ColumnMetadataContext("iban", "varchar"), new ColumnMetadataContext("notes", "varchar")], ExistingDataOwnerSid: "user:owner");
        var proposal = await engine.ClassifyTableAsync(ctx);

        var ibanCol = proposal.Columns.Single(c => c.ColumnName == "iban");
        ibanCol.ProposedSensitivityRank.ShouldBe(3);
        ibanCol.ProposedSensitivityKey.ShouldBe("L3_CONFIDENTIAL");
        ibanCol.ProposedProtectionClass.ShouldBe(ProtectionClass.Confidential);
        ibanCol.DetectedPiiCategoryKey.ShouldBe("IBAN");
        ibanCol.ProposedMaskingRule.ShouldBe("IBAN_STANDARD_4_4");

        proposal.IsAiAssisted.ShouldBeTrue();
        stateMachine.CanZeroTouchAutoApprove(proposal).ShouldBeFalse();
    }

    [Theory]
    [InlineData("unknown_col")]
    [InlineData("missing_col")]
    [InlineData("bad_key")]
    [InlineData("rank_mismatch")]
    public async Task ClassificationAi_MalformedOutput_FallsBackToDeterministic_AndDisablesZeroTouch(string fault)
    {
        var gw = CreateAutoApproveAiGatewayOptions();
        var aiProvider = new StubClassificationAiProvider(_ => fault switch
        {
            "unknown_col" =>
            [
                new ColumnClassificationProposal("ghost_col", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public),
                new ColumnClassificationProposal("notes", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public)
            ],
            "missing_col" =>
            [
                new ColumnClassificationProposal("email", "varchar", "L2_INTERNAL", 2, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Internal)
            ],
            "bad_key" =>
            [
                new ColumnClassificationProposal("email", "varchar", "L99_UNKNOWN", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public),
                new ColumnClassificationProposal("notes", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public)
            ],
            _ =>
            [
                new ColumnClassificationProposal("email", "varchar", "L1_PUBLIC", 4, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public),
                new ColumnClassificationProposal("notes", "varchar", "L1_PUBLIC", 1, null, "NONE", 0.99, false, ProposedProtectionClass: ProtectionClass.Public)
            ]
        });

        var engine = new ClassificationEngine(
            new FakeOptionsMonitor<GatewayOptions>(gw),
            NullLogger<ClassificationEngine>.Instance,
            aiProvider: aiProvider);
        var stateMachine = new ClassificationWorkflowStateMachine(
            new FakeOptionsMonitor<GatewayOptions>(gw),
            NullLogger<ClassificationWorkflowStateMachine>.Instance);

        var ctx = new TableClassificationContext(OrdersId, [new ColumnMetadataContext("email", "varchar"), new ColumnMetadataContext("notes", "varchar")]);
        var proposal = await engine.ClassifyTableAsync(ctx);

        var emailCol = proposal.Columns.Single(c => c.ColumnName == "email");
        emailCol.DetectedPiiCategoryKey.ShouldBe("EMAIL");
        emailCol.ProposedSensitivityRank.ShouldBe(2);
        emailCol.ProposedProtectionClass.ShouldBe(ProtectionClass.Internal);

        proposal.IsAiAssisted.ShouldBeTrue();
        stateMachine.CanZeroTouchAutoApprove(proposal).ShouldBeFalse();
    }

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
        var pendingStore = new List<ConsentRequest>();
        var approvals = Substitute.For<IConsentApprovalRepository>();
        approvals.CountPendingRequestsForRequesterAsync(TenantA, Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .Returns(ci => pendingStore.Count(r => r.RequesterSid == ci.ArgAt<Sid>(1)));
        approvals.GetRequestsByRequesterSidAsync(Arg.Any<Sid>(), TenantA, Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ci => pendingStore.Where(r => r.RequesterSid == ci.ArgAt<Sid>(0) && string.Equals(r.Status, ci.ArgAt<string>(2), StringComparison.OrdinalIgnoreCase)).ToList());
        approvals.CreateConsentRequestAsync(Arg.Any<ConsentRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var req = ci.Arg<ConsentRequest>();
                pendingStore.Add(req);
                return req;
            });

        var aliceGrantId = Guid.NewGuid();
        var colleagueGrantId = Guid.NewGuid();
        var ownGroupGrantId = Guid.NewGuid();
        var otherGroupGrantId = Guid.NewGuid();
        var grants = new List<Consent>
        {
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
        };

        var queriedSubjects = new List<string>();
        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveUnmaskGrantsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), OrdersId, Arg.Any<DateTimeOffset>(), TenantA, Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var subjects = ci.Arg<IEnumerable<Sid>>().Select(s => s.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
                queriedSubjects.AddRange(subjects);
                return grants.Where(g => g.GranteeSid is { } sid && subjects.Contains(sid.Value)).ToList();
            });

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
        queriedSubjects.ShouldNotContain("user:colleague");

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
        queriedSubjects.ShouldNotContain("group:finance");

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

        var consents = Substitute.For<IConsentRepository>();
        consents.GetActiveGrantsForSubjectsAsync(TenantA, Arg.Any<IReadOnlyCollection<Sid>>(), Arg.Any<DateTimeOffset>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns([grantReturnFalse, grantThrow, grantSucceed]);
        consents.RevokeSystemConsentByIdAsync(TenantA, grantReturnFalse.Id, Arg.Any<Sid>(), Arg.Any<string>(), SystemRevocationKind.Revoked, null, Arg.Any<CancellationToken>())
            .Returns(false);
        consents.RevokeSystemConsentByIdAsync(TenantA, grantThrow.Id, Arg.Any<Sid>(), Arg.Any<string>(), SystemRevocationKind.Revoked, null, Arg.Any<CancellationToken>())
            .Returns<Task<bool>>(_ => throw new InvalidOperationException("db transient error"));
        consents.RevokeSystemConsentByIdAsync(TenantA, grantSucceed.Id, Arg.Any<Sid>(), Arg.Any<string>(), SystemRevocationKind.Revoked, null, Arg.Any<CancellationToken>())
            .Returns(true);

        var catalog = Substitute.For<ICatalogVisibilityGrantRepository>();
        catalog.ListForDeprovisioningAsync(TenantA, Arg.Any<IReadOnlyCollection<Sid>>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns([catGrantFalse]);
        catalog.RevokeAsync(TenantA, catGrantFalse.Id, Arg.Any<Sid>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), null, Arg.Any<CancellationToken>())
            .Returns(false);

        var approvals = Substitute.For<IConsentApprovalRepository>();
        approvals.GetPendingRequestsForSubjectAsync(subject, TenantA, Arg.Any<CancellationToken>())
            .Returns([reqWithdrawFalse]);
        approvals.WithdrawConsentRequestAsync(reqWithdrawFalse.Id, subject, Arg.Any<CancellationToken>())
            .Returns(false);

        var audit = new InMemoryAuditWriter();
        var svc = new GrantRevocationService(consents, approvals, audit, catalog, timeProvider: new FakeTimeProvider(Now));

        var result = await svc.RevokeAllForSubjectAsync(TenantA, subject, "SCIM_DEPROVISION");

        result.Complete.ShouldBeFalse();
        result.GrantsRevoked.ShouldBe(1);
        result.CatalogGrantsRevoked.ShouldBe(0);
        result.RequestsWithdrawn.ShouldBe(0);
        result.Failed.ShouldBe(4);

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
        var outbox1 = Substitute.For<IConsentEventOutbox>();
        outbox1.ClaimDeliveriesAsync(Arg.Any<int>(), Arg.Any<DateTimeOffset>(), Arg.Any<TimeSpan>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns([Delivery(event1, systemId, 1)]);
        var cfg1 = Substitute.For<IConsentWorkflowConfigRepository>();
        cfg1.GetExternalWorkflowSystemAsync(TenantA, systemId, Arg.Any<CancellationToken>())
            .Returns(SystemWithSecret(systemId, "plain-secret"));
        var handler1 = new StubWebhookHttpHandler(HttpStatusCode.Accepted);
        var client1 = new WebhookDeliveryClient(new HttpClient(handler1), Options.Create(gatewayOptions), retryPolicy, NullLogger<WebhookDeliveryClient>.Instance, new TestHostEnvironment(Environments.Production), clock, (_, _, _) => Task.CompletedTask);
        var audit1 = new InMemoryAuditWriter();

        var prodDispatcher = new ConsentWebhookDispatcherHostedService(
            outbox1, cfg1, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: null, timeProvider: clock, auditWriter: audit1, allowPlaintextSecret: false);

        await prodDispatcher.RunOnceAsync("w-prod", CancellationToken.None);

        handler1.CallCount.ShouldBe(0);
        await outbox1.Received(1).MarkDeadLetteredAsync(event1, systemId, "w-prod", Now, Arg.Any<CancellationToken>());
        audit1.Entries.ShouldContain(e => e.EventType == AuditEventTypes.WebhookDeliveryFailed && e.DetailsJson.Contains(WebhookDeliveryErrorCodes.SecretMissing));

        // 2. Same plaintext secret with allowPlaintextSecret=true (Development) -> delivers.
        var event2 = Guid.NewGuid();
        var outbox2 = Substitute.For<IConsentEventOutbox>();
        outbox2.ClaimDeliveriesAsync(Arg.Any<int>(), Arg.Any<DateTimeOffset>(), Arg.Any<TimeSpan>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns([Delivery(event2, systemId, 1)]);
        var handler2 = new StubWebhookHttpHandler(HttpStatusCode.Accepted);
        var client2 = new WebhookDeliveryClient(new HttpClient(handler2), Options.Create(gatewayOptions), retryPolicy, NullLogger<WebhookDeliveryClient>.Instance, new TestHostEnvironment(Environments.Development), clock, (_, _, _) => Task.CompletedTask);
        var devDispatcher = new ConsentWebhookDispatcherHostedService(
            outbox2, cfg1, client2, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: null, timeProvider: clock, auditWriter: new InMemoryAuditWriter(), allowPlaintextSecret: true);

        await devDispatcher.RunOnceAsync("w-dev", CancellationToken.None);

        handler2.CallCount.ShouldBe(1);
        await outbox2.Received(1).MarkDeliveredAsync(event2, systemId, "w-dev", Now, Arg.Any<CancellationToken>());

        // 3. Key Vault / protector outage (WebhookSecretUnavailableException) reschedules before MaxAttempts and dead-letters with SecretMissing at MaxAttempts.
        var failingProtector = Substitute.For<IWebhookSecretProtector>();
        failingProtector.Unprotect(TenantA.Value, systemId.ToString("D"), "enc:v1:cipher")
            .Returns(_ => throw new WebhookSecretUnavailableException());
        var cfgEncrypted = Substitute.For<IConsentWorkflowConfigRepository>();
        cfgEncrypted.GetExternalWorkflowSystemAsync(TenantA, systemId, Arg.Any<CancellationToken>())
            .Returns(SystemWithSecret(systemId, "enc:v1:cipher"));

        var event3 = Guid.NewGuid();
        var outboxRetry = Substitute.For<IConsentEventOutbox>();
        outboxRetry.ClaimDeliveriesAsync(Arg.Any<int>(), Arg.Any<DateTimeOffset>(), Arg.Any<TimeSpan>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns([Delivery(event3, systemId, 1)]);
        var outboxDead = Substitute.For<IConsentEventOutbox>();
        outboxDead.ClaimDeliveriesAsync(Arg.Any<int>(), Arg.Any<DateTimeOffset>(), Arg.Any<TimeSpan>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns([Delivery(event3, systemId, 3)]);
        var auditDead = new InMemoryAuditWriter();

        var retryDispatcher = new ConsentWebhookDispatcherHostedService(
            outboxRetry, cfgEncrypted, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: failingProtector, timeProvider: clock, auditWriter: auditDead, allowPlaintextSecret: false);
        await retryDispatcher.RunOnceAsync("w-kv", CancellationToken.None);

        await outboxRetry.Received(1).RescheduleDeliveryAsync(event3, systemId, "w-kv", Arg.Is<DateTimeOffset>(t => t > Now), Arg.Any<CancellationToken>());
        await outboxRetry.DidNotReceive().MarkDeadLetteredAsync(Arg.Any<Guid>(), Arg.Any<Guid>(), Arg.Any<string>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>());

        var deadDispatcher = new ConsentWebhookDispatcherHostedService(
            outboxDead, cfgEncrypted, client1, retryPolicy, Options.Create(new ConsentEventsOptions { MaxAttempts = 3 }),
            NullLogger<ConsentWebhookDispatcherHostedService>.Instance, secretProtector: failingProtector, timeProvider: clock, auditWriter: auditDead, allowPlaintextSecret: false);
        await deadDispatcher.RunOnceAsync("w-kv", CancellationToken.None);

        await outboxDead.Received(1).MarkDeadLetteredAsync(event3, systemId, "w-kv", Now, Arg.Any<CancellationToken>());
        auditDead.Entries.ShouldContain(e => e.EventType == AuditEventTypes.WebhookDeliveryFailed && e.DetailsJson.Contains(WebhookDeliveryErrorCodes.SecretMissing));
    }

    // ------------------------------------------------------------------
    // Hand-crafted test doubles
    // ------------------------------------------------------------------

    private static GatewayOptions CreateAutoApproveAiGatewayOptions()
    {
        var opts = new ClassificationOptions
        {
            DefaultSensitivityKey = "L1_PUBLIC",
            Workflow = new WorkflowOptions
            {
                ActiveProfile = "TEST_AI_ZERO_TOUCH"
            }
        };
        opts.Workflow.Profiles["TEST_AI_ZERO_TOUCH"] = new ClassificationWorkflowProfile(
            new OwnerResolutionConfig("MetadataFirstThenCatalogCascade"),
            new PreClassificationConfig("AutoApproveUnambiguous", ZeroTouchAutoApprovePublicAndLowRisk: true, AutoApproveConfidenceThreshold: 0.9, AutoApproveMaxSensitivityRank: 2),
            new ApprovalPipelineConfig(RequireStepUpAuthThresholdRank: 4));

        return new GatewayOptions { Classification = opts };
    }

    private static PermissionRequestEngine CreateDecisionEngine(DecisionRepoFake store, TrackingDataApplier applier)
    {
        return new PermissionRequestEngine(
            store,
            new InMemoryAuditWriter(),
            new ApproverResolver(),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            [applier],
            timeProvider: new FakeTimeProvider(Now),
            gatewayOptions: Options.Create(new GatewayOptions()));
    }

    private static async Task<(DeclarativeApplyResult Result, IReadOnlyList<IReadOnlyList<Consent>> Writes)> RunDeclarativeApplyAsync(
        TableMetadata[] seededTables,
        ClaimsPrincipal caller,
        DeclarativeConsentManifest manifest,
        bool dryRun)
    {
        var tables = new InMemoryTableMetadataRepository(seededTables);
        var consents = new TrackingWritableConsentRepo();
        var audit = new InMemoryAuditLogRepository();
        var svc = new DeclarativeConsentApplyService(tables, consents, audit, grantPolicy: new GrantPolicy());
        var res = await svc.ApplyManifestAsync(caller, manifest, dryRun: dryRun);
        return (res, consents.ReplacedBatches);
    }

    private sealed record CapturedOutcome<T>(T? Result, string? ExceptionType, string? ExceptionMessage);

    private static async Task<CapturedOutcome<T>> CaptureOutcomeAsync<T>(Func<Task<T>> action) where T : class
    {
        try
        {
            return new CapturedOutcome<T>(await action(), null, null);
        }
        catch (Exception ex)
        {
            return new CapturedOutcome<T>(null, ex.GetType().FullName, ex.Message);
        }
    }

    private static AccessPlanningService CreateAccessPlanningService(
        ITableMetadataRepository tables,
        TrackingWritableConsentRepo consents,
        TotpVerificationService? totp = null,
        InMemoryTotpSecretStore? secrets = null)
    {
        var clock = new FakeTimeProvider(Now);
        return new AccessPlanningService(
            new InMemoryAuditWriter(),
            tableMetadataRepository: tables,
            consentRepository: consents,
            totpVerificationService: totp,
            totpSecretStore: secrets,
            timeProvider: clock,
            accessPlanStore: new InMemoryAccessPlanStore(clock));
    }

    private sealed class DeterministicTotpService : ITotpVerificationService
    {
        private readonly HashSet<string> _used = [];

        public TotpEnrollmentResult GenerateEnrollment(string userSid, string email, string issuer = "Autheris") =>
            new("SECRET", "otpauth://totp/test", "SECRET", []);

        public string BuildQrCodeUri(string issuer, string user, string secretBase32) => "otpauth://totp/test";

        public bool VerifyTotp(string secretBase32, string totpCode, int toleranceSteps = 1) =>
            !string.IsNullOrWhiteSpace(totpCode) && totpCode.Length == 6;

        public Task<bool> VerifyAndConsumeTotpAsync(string userSid, string secretBase32, string totpCode, CancellationToken ct = default) =>
            Task.FromResult(VerifyTotp(secretBase32, totpCode) && _used.Add($"{userSid}:{totpCode}"));

        public string GenerateTotpCode(string secretBase32, DateTimeOffset? timestamp = null) => "111111";
    }

    private sealed class StubClassificationAiProvider(Func<TableClassificationContext, IReadOnlyList<ColumnClassificationProposal>> fn) : IClassificationAiProvider
    {
        public ValueTask<IReadOnlyList<ColumnClassificationProposal>?> ProposeClassificationsAsync(
            TableClassificationContext context,
            IReadOnlyList<SensitivityLevelDefinition> levels,
            IReadOnlyList<PiiCategoryDefinition> categories,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<ColumnClassificationProposal>?>(fn(context));
    }

    private sealed class TrackingDataApplier : IGrantEffectApplier
    {
        public int ApplyCalls { get; private set; }
        public ConsentRequestKind RequestKind => ConsentRequestKind.Data;

        public Task<IReadOnlyList<GrantRef>> ApplyAsync(IGovernanceTransaction transaction, ApprovedPermission approved, CancellationToken ct = default)
        {
            ApplyCalls++;
            return Task.FromResult<IReadOnlyList<GrantRef>>([new GrantRef(Guid.NewGuid(), PermissionGrantKind.Data, Table: approved.Request.TableIdentifier, ValidFrom: Now, ValidTo: approved.ValidTo)]);
        }
    }

    private sealed class TrackingWritableConsentRepo : IConsentRepository
    {
        public List<IReadOnlyList<Consent>> ReplacedBatches { get; } = [];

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

        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default)
        {
            ReplacedBatches.Add(create);
            return Task.CompletedTask;
        }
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
