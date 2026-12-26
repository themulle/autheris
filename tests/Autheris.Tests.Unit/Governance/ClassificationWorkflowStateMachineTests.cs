namespace Autheris.Tests.Unit.Governance;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Governance.Services;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance.Classification;
using NSubstitute;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class ClassificationWorkflowStateMachineTests
{

    private static ClaimsPrincipal GovAdminPrincipal(string sid) =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Role, "GovernanceAdmin")
        ], "Bearer"));

    [Fact]
    public async Task TransitionAsync_RequiresStepUpMfa_ForHighSensitivityRank()
    {
        var options = new GatewayOptions { Classification = new ClassificationOptions() };
        // Step-up tokens are verified (SR-H-04), so a verification service is mandatory here.
        var stateMachine = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(options),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            totpService: new SrH04FakeTotpService("valid-mfa-token-12345"),
            totpSecretStore: new SrH04FakeTotpSecretStore(),
            capabilities: new GovernanceCapabilities());

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            new TableIdentifier("db", "hr", "payroll"),
            "owner@corp.local",
            "PENDING_OWNER_REVIEW",
            new List<ColumnClassificationProposal>
            {
                new("pan_card", "varchar(16)", "L4_STRICTLY_CONFIDENTIAL", 4, "CREDIT_CARD", "CREDIT_CARD_LAST_4", 0.95, false)
            },
            DateTimeOffset.UtcNow);

        // Approval attempt without Step-Up MFA token for Rank 4
        var requestWithoutMfa = new TableClassificationApprovalRequest(
            proposal.ProposalId,
            proposal.TableIdentifier,
            new Sid("owner@corp.local"),
            ReviewerRole: "DATA_OWNER",
            Action: "APPROVE",
            ColumnDecisions: new List<ColumnClassificationDecision>
            {
                new("pan_card", "ACCEPT_PROPOSAL", "L4_STRICTLY_CONFIDENTIAL", 4, "CREDIT_CARD_LAST_4")
            },
            StepUpAuthToken: null,
            Caller: GovAdminPrincipal("owner@corp.local")); // Missing token

        var resultWithoutMfa = await stateMachine.TransitionAsync(proposal, requestWithoutMfa);
        resultWithoutMfa.Success.ShouldBeFalse();
        resultWithoutMfa.RequiresStepUpAuth.ShouldBeTrue();
        resultWithoutMfa.ErrorCode.ShouldBe("STEP_UP_AUTH_REQUIRED");

        // Approval attempt with Step-Up MFA token
        var requestWithMfa = new TableClassificationApprovalRequest(
            proposal.ProposalId,
            proposal.TableIdentifier,
            new Sid("owner@corp.local"),
            ReviewerRole: "DATA_OWNER",
            Action: "APPROVE",
            ColumnDecisions: new List<ColumnClassificationDecision>
            {
                new("pan_card", "ACCEPT_PROPOSAL", "L4_STRICTLY_CONFIDENTIAL", 4, "CREDIT_CARD_LAST_4")
            },
            StepUpAuthToken: "valid-mfa-token-12345",
            Caller: GovAdminPrincipal("owner@corp.local"));

        var resultWithMfa = await stateMachine.TransitionAsync(proposal, requestWithMfa);
        resultWithMfa.Success.ShouldBeTrue();
        resultWithMfa.RequiresStepUpAuth.ShouldBeFalse();
    }

    [Fact]
    public async Task TransitionAsync_SingleApproval_OneDecisionClassifies()
    {
        var options = new GatewayOptions { Classification = new ClassificationOptions() };
        var stateMachine = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(options),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            capabilities: new GovernanceCapabilities());

        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            new TableIdentifier("db", "finance", "invoices"),
            "owner@corp.local",
            "PENDING_OWNER_REVIEW",
            new List<ColumnClassificationProposal>
            {
                new("iban", "varchar(34)", "L3_CONFIDENTIAL", 3, "IBAN", "IBAN_STANDARD_4_4", 0.95, false)
            },
            DateTimeOffset.UtcNow);

        // Single approval (Amendment 2): the Data Owner's decision classifies a rank-3 proposal immediately, without a second stage.
        var ownerRequest = new TableClassificationApprovalRequest(
            proposal.ProposalId,
            proposal.TableIdentifier,
            new Sid("owner@corp.local"),
            ReviewerRole: "DATA_OWNER",
            Action: "APPROVE",
            ColumnDecisions: new List<ColumnClassificationDecision>
            {
                new("iban", "ACCEPT_PROPOSAL", "L3_CONFIDENTIAL", 3, "IBAN_STANDARD_4_4")
            },
            Caller: GovAdminPrincipal("owner@corp.local"));

        var ownerResult = await stateMachine.TransitionAsync(proposal, ownerRequest);
        ownerResult.Success.ShouldBeTrue();
        ownerResult.NewStatus.ShouldBe("CLASSIFIED");

        // A Data Governance member decides alone as well, also on a legacy proposal still waiting for the retired second stage.
        var reviewerRequest = new TableClassificationApprovalRequest(
            proposal.ProposalId,
            proposal.TableIdentifier,
            new Sid("dg-member@corp.local"),
            ReviewerRole: "DATA_GOVERNANCE_REVIEWER",
            Action: "APPROVE",
            ColumnDecisions: new List<ColumnClassificationDecision>
            {
                new("iban", "ACCEPT_PROPOSAL", "L3_CONFIDENTIAL", 3, "IBAN_STANDARD_4_4")
            },
            Caller: GovAdminPrincipal("dg-member@corp.local"));

        var legacyPending = proposal with { Status = "PENDING_GOVERNANCE_REVIEW" };
        var reviewerResult = await stateMachine.TransitionAsync(legacyPending, reviewerRequest);
        reviewerResult.Success.ShouldBeTrue();
        reviewerResult.NewStatus.ShouldBe("CLASSIFIED");
    }

    [Fact]
    public async Task CanZeroTouchAutoApprove_ApprovesLowRiskPublicDataWhenEnabled()
    {
        var options = new GatewayOptions
        {
            Classification = new ClassificationOptions
            {
                Workflow = new WorkflowOptions
                {
                    ActiveProfile = "LEAN_DATA_MESH" // ZeroTouchAutoApprovePublicAndLowRisk is true, MaxRank is 2
                }
            }
        };

        var stateMachine = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(options),
            NullLogger<ClassificationWorkflowStateMachine>.Instance);

        var publicTable = new TableClassificationProposal(
            Guid.NewGuid(),
            new TableIdentifier("db", "public", "iso_currencies"),
            "steward@corp.local",
            "PENDING_OWNER_REVIEW",
            new List<ColumnClassificationProposal>
            {
                new("currency_code", "char(3)", "L1_PUBLIC", 1, null, "NONE", Confidence: 0.98, IsDisputed: false),
                new("currency_name", "varchar(50)", "L1_PUBLIC", 1, null, "NONE", Confidence: 0.99, IsDisputed: false)
            },
            DateTimeOffset.UtcNow);

        stateMachine.CanZeroTouchAutoApprove(publicTable).ShouldBeTrue();

        // If a column is disputed, it should NOT auto-approve
        var disputedTable = new TableClassificationProposal(
            Guid.NewGuid(),
            new TableIdentifier("db", "public", "ambiguous"),
            "steward@corp.local",
            "PENDING_OWNER_REVIEW",
            new List<ColumnClassificationProposal>
            {
                new("code", "varchar(10)", "L1_PUBLIC", 1, null, "NONE", Confidence: 0.60, IsDisputed: true)
            },
            DateTimeOffset.UtcNow);

        stateMachine.CanZeroTouchAutoApprove(disputedTable).ShouldBeFalse();
    }

    private static readonly Sid ProposerSid = new("S-1-5-21-100-200-300-11");
    private static readonly Sid ReviewerSid = new("S-1-5-21-100-200-300-22");

    private static (ClassificationWorkflowStateMachine Machine, TableClassificationProposal Proposal, TableClassificationApprovalRequest Request) ApprovalOver(
        ColumnClassificationFixture f, IColumnClassificationService service, string? proposedMask = ClassificationScopes.PiiCode, IProtectionSnapshotProvider? protection = null)
    {
        var options = new GatewayOptions { Classification = new ClassificationOptions() };
        var machine = new ClassificationWorkflowStateMachine(
            new StaticOptionsMonitor<GatewayOptions>(options),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            governanceDomainService: f.Domain,
            capabilities: f.Capabilities,
            domainRepository: f.Domains,
            tableMetadataRepository: f.Tables,
            protectionProvider: protection,
            columnClassification: service);
        var proposal = new TableClassificationProposal(
            Guid.NewGuid(),
            ColumnClassificationFixture.Orders,
            ProposerSid.Value,
            "PENDING_OWNER_REVIEW",
            [
                new("email", "varchar", "L3_CONFIDENTIAL", 3, proposedMask is null ? null : "EMAIL", "MASK", 0.95, false, Reasoning: null, ProposedProtectionClass: ProtectionClass.Confidential, ProposedMaskCategory: proposedMask),
                .. proposedMask is null ? [new ColumnClassificationProposal("id", "int", "L2_INTERNAL", 2, null, "NONE", 0.95, false, ProposedProtectionClass: ProtectionClass.Internal)] : Array.Empty<ColumnClassificationProposal>()
            ],
            ColumnClassificationFixture.T0,
            ProposedBySid: ProposerSid.Value);
        var request = new TableClassificationApprovalRequest(
            proposal.ProposalId,
            proposal.TableIdentifier,
            ReviewerSid,
            "DATA_GOVERNANCE_REVIEWER",
            "APPROVE",
            [],
            Caller: GovAdminPrincipal(ReviewerSid.Value));
        return (machine, proposal, request);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Approve_ManualColumn_SkippedAndReported()
    {
        var f = ColumnClassificationFixture.Create();
        f.Store.Respond = write => new ColumnClassificationWriteResult(
            ColumnWriteOutcome.SkippedByPrecedence,
            new ColumnClassificationState([], new ObjectProtection(ProtectionClass.Secret, null, "ADMIN")),
            new ColumnClassificationState([], new ObjectProtection(ProtectionClass.Secret, null, "ADMIN")));
        var (machine, proposal, request) = ApprovalOver(f, f.Service);

        var result = await machine.TransitionAsync(proposal, request);

        result.Success.ShouldBeTrue(result.Message);
        result.NewStatus.ShouldBe("CLASSIFIED");
        var skipped = result.SkippedColumns.ShouldHaveSingleItem();
        skipped.Column.ShouldBe("email");
        skipped.Reason.ShouldBe("PRECEDENCE");
        var write = f.Store.Writes.ShouldHaveSingleItem();
        write.Source.ShouldBe(ClassificationSource.Proposal);
    }

    [Fact]
    public async Task Approve_IngestionColumn_Applied()
    {
        var f = ColumnClassificationFixture.Create();
        var (machine, proposal, request) = ApprovalOver(f, f.Service);

        var result = await machine.TransitionAsync(proposal, request);

        result.Success.ShouldBeTrue(result.Message);
        result.SkippedColumns.ShouldBeEmpty();
        var write = f.Store.Writes.ShouldHaveSingleItem();
        write.Source.ShouldBe(ClassificationSource.Proposal);
        write.Protection.ShouldBe(new ProtectionEdit(ProtectionClass.Confidential, ClassificationScopes.PiiCode));
        write.Scope.ShouldBe(ClassificationScopes.Local);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Approve_AColumnWithoutAMaskProposal_KeepsTheStoredMask()
    {
        var f = ColumnClassificationFixture.Create(tableClass: ProtectionClass.Internal, columnOverride: ProtectionClass.Confidential, columnMask: ClassificationScopes.FinancialCode);
        var (machine, proposal, request) = ApprovalOver(f, f.Service, proposedMask: null);

        var result = await machine.TransitionAsync(proposal, request);

        result.Success.ShouldBeTrue(result.Message);
        f.Store.Writes.ShouldHaveSingleItem().Protection.ShouldBe(new ProtectionEdit(ProtectionClass.Confidential, ClassificationScopes.FinancialCode));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ClassificationScopes.CredentialsCode, true)]
    [InlineData(ClassificationScopes.FinancialCode, true)]
    [InlineData(null, false)]
    public async Task Approve_AnotherMaskInPlaceOfCredentials_IsADowngrade(string? stored, bool downgrade)
    {
        var f = ColumnClassificationFixture.Create(columnOverride: ProtectionClass.Confidential, columnMask: stored);
        using var epochs = new GovernanceEpochProvider(Autheris.Tests.Unit.Security.NullFake.Create<IGovernanceEpochStore>());
        using var protection = new ProtectionSnapshotProvider(f.Tables, f.Domains, epochs, StaticCatalogVersionProvider.Instance);
        var (machine, proposal, request) = ApprovalOver(f, f.Service, protection: protection);

        var result = await machine.TransitionAsync(proposal, request);

        result.RequiresStepUpAuth.ShouldBe(downgrade, result.Message);
        f.Store.Writes.Count(w => !w.DryRun).ShouldBe(downgrade ? 0 : 1);
    }

    /// <summary>The mask an owner has set is not overwritten by a proposal, so a proposal with another one weakens nothing.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task Approve_AnotherMaskOfAColumnThatAProposalCannotOverwrite_IsNoDowngrade()
    {
        var f = ColumnClassificationFixture.Create(columnOverride: ProtectionClass.Confidential, columnMask: ClassificationScopes.FinancialCode);
        f.Store.Respond = write => RecordingColumnStore.DefaultApplied(write) with { Outcome = ColumnWriteOutcome.SkippedByPrecedence };
        using var epochs = new GovernanceEpochProvider(Autheris.Tests.Unit.Security.NullFake.Create<IGovernanceEpochStore>());
        using var protection = new ProtectionSnapshotProvider(f.Tables, f.Domains, epochs, StaticCatalogVersionProvider.Instance);
        var (machine, proposal, request) = ApprovalOver(f, f.Service, protection: protection);

        var result = await machine.TransitionAsync(proposal, request);

        result.RequiresStepUpAuth.ShouldBeFalse(result.Message);
        result.Success.ShouldBeTrue(result.Message);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Approve_ManualColumn_StillRunsCanClassifyPerColumn()
    {
        var f = ColumnClassificationFixture.Create();
        var denying = Substitute.For<IGovernanceCapabilities>();
        denying.CanClassifyAsync(Arg.Any<SecurityPrincipalContext>(), Arg.Any<ContainerRef>(), Arg.Any<CancellationToken>()).Returns(false);
        var service = new ColumnClassificationService(f.Domain, f.Tables, f.Classifications, f.Store, denying, f.Time);
        var (machine, proposal, request) = ApprovalOver(f, service);

        var result = await machine.TransitionAsync(proposal, request);

        result.Success.ShouldBeFalse();
        result.ErrorCode.ShouldBe(ColumnClassificationService.AuthorityRequiredCode);
        f.Store.Writes.ShouldBeEmpty();
        await denying.Received().CanClassifyAsync(Arg.Any<SecurityPrincipalContext>(), Arg.Any<ContainerRef>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public void ProposalBatch_WritesColumnsInAscendingColumnIdOrder()
    {
        var tableId = Guid.NewGuid();
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "public", "orders"),
            Table = new Table { Id = tableId, SourceName = "crm", SchemaName = "public", TableName = "orders" },
            Columns =
            [
                new TableColumn { Id = Guid.Parse("00000000-0000-0000-0000-000000000009"), TableId = tableId, ColumnName = "alpha" },
                new TableColumn { Id = Guid.Parse("00000000-0000-0000-0000-000000000002"), TableId = tableId, ColumnName = "zulu" },
                new TableColumn { Id = Guid.Parse("00000000-0000-0000-0000-000000000005"), TableId = tableId, ColumnName = "mike" }
            ]
        };
        var requested = new List<(string ColumnName, ProtectionClass Class, string? MaskCategory)>
        {
            ("alpha", ProtectionClass.Secret, null), ("zulu", ProtectionClass.Secret, null), ("mike", ProtectionClass.Secret, null)
        };

        ClassificationWorkflowStateMachine.OrderForWrite(requested, table).Select(static c => c.ColumnName).ShouldBe(["zulu", "mike", "alpha"]);
        ClassificationWorkflowStateMachine.OrderForWrite(requested, null).Select(static c => c.ColumnName).ShouldBe(["alpha", "mike", "zulu"]);
    }
}
