using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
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
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;


public sealed partial class Issue1436ConsentAndClassificationSecurityTests
{
    private sealed class FourEyesFixture(
        ClassificationWorkflowStateMachine sm,
        InMemoryClassificationProposalStore store,
        InMemoryClassProtectionDomainRepo domainRepo,
        TableMetadata table,
        IDisposable[] disposables) : IDisposable
    {
        private int _tokenCounter = 100000;

        public ClassificationWorkflowStateMachine Sm { get; } = sm;
        public InMemoryClassificationProposalStore Store { get; } = store;
        public InMemoryClassProtectionDomainRepo DomainRepo { get; } = domainRepo;
        public TableMetadata Table { get; } = table;

        public async Task<TableClassificationApprovalResult> ApproveAsync(
            TableClassificationProposal proposal,
            string reviewer,
            params ColumnClassificationDecision[] decisions)
        {
            var token = (++_tokenCounter).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return await Sm.TransitionAsync(proposal, new TableClassificationApprovalRequest(
                proposal.ProposalId, OrdersId, new Sid(reviewer), "DATA_GOVERNANCE_REVIEWER", "APPROVE",
                decisions,
                StepUpAuthToken: token,
                TenantId: TenantA,
                Caller: AdminPrincipal(reviewer, TenantA, "GovernanceAdmin")));
        }

        public async Task<TableClassificationProposal> SeedAsync(TableClassificationProposal proposal)
        {
            await Store.SaveProposalAsync(proposal);
            return proposal;
        }

        public async Task<TableClassificationProposal> ReloadAsync(TableClassificationProposal proposal) =>
            (await Store.GetProposalByIdAsync(proposal.ProposalId, TenantA))!;

        public async Task<ProtectionClass?> TableClassAsync()
        {
            var (prot, _) = await DomainRepo.GetProtectionAsync(TenantA, Table.Table.Id);
            return prot!.Class;
        }

        public void Dispose()
        {
            foreach (var d in disposables)
            {
                d.Dispose();
            }
        }
    }

    private static async Task<FourEyesFixture> CreateFourEyesFixtureAsync()
    {
        var table = OrdersTable(ownerTenant: TenantA);
        var tables = new InMemoryTableMetadataRepository(table);
        var domainRepo = new InMemoryClassProtectionDomainRepo();
        var cap = new GovernanceCapabilities(domainRepository: domainRepo);
        var domainSvc = new GovernanceDomainService(domainRepo, tables, new TrackingWritableConsentRepo(), new InMemoryAuditWriter(), cap, timeProvider: new FakeTimeProvider(Now), columnStore: new LegacyRepositoryTableStore(domainRepo));

        var setRes = await domainSvc.SetTableProtectionAsync(TableCallers.Manual(AdminContext("user:gov1", TenantA, "GovernanceAdmin")), TenantA, OrdersId.ToString(), ProtectionClass.Secret, null);
        setRes.Status.ShouldBe(DomainServiceStatus.Ok);

        var secrets = new InMemoryTotpSecretStore();
        await secrets.SetSecretAsync("user:gov1", "SECRET1");
        await secrets.SetSecretAsync("user:gov2", "SECRET2");

        var store = new InMemoryClassificationProposalStore();
        var epochProvider = new GovernanceEpochProvider(domainRepo);
        var protectionProvider = new ProtectionSnapshotProvider(tables, domainRepo, epochProvider, StaticCatalogVersionProvider.Instance);
        var sm = new ClassificationWorkflowStateMachine(
            new FakeOptionsMonitor<GatewayOptions>(new GatewayOptions()),
            NullLogger<ClassificationWorkflowStateMachine>.Instance,
            store,
            totpService: new DeterministicTotpService(),
            totpSecretStore: secrets,
            governanceDomainService: domainSvc,
            capabilities: cap,
            domainRepository: domainRepo,
            tableMetadataRepository: tables,
            protectionProvider: protectionProvider,
            columnClassification: new Autheris.Application.Governance.Classification.ColumnClassificationService(
                domainSvc, tables, new Autheris.Tests.Unit.Governance.Classification.TestInMemoryClassificationStore(TenantA.Value),
                new Autheris.Tests.Unit.Governance.Classification.RecordingColumnStore(), cap, new FakeTimeProvider(Now)));

        return new FourEyesFixture(sm, store, domainRepo, table, [protectionProvider, epochProvider]);
    }

    private static TableClassificationProposal FourEyesProposal(
        string status,
        params (string Name, ProtectionClass Class)[] columns)
    {
        var cols = new List<ColumnClassificationProposal>();
        foreach (var (name, cls) in columns)
        {
            var (key, rank) = cls == ProtectionClass.Internal ? ("L2_INTERNAL", 2) : ("L3_CONFIDENTIAL", 3);
            cols.Add(new ColumnClassificationProposal(name, "varchar", key, rank, null, "NONE", 0.9, false, ProposedProtectionClass: cls));
        }

        return new TableClassificationProposal(
            Guid.NewGuid(), OrdersId, "user:owner", status, cols, Now,
            ProposedBySid: "user:requester", TenantId: TenantA);
    }

    private static ColumnClassificationDecision Lower(string column, string? maskCategory = null) =>
        new(column, "OVERRIDE", string.Empty, 2, "NONE", EffectiveProtectionClass: ProtectionClass.Internal, EffectiveMaskCategory: maskCategory);

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_SecondApproverWiderDowngrade_RejectedWithPlanMismatch_StaysPendingAndSecretIntact()
    {
        using var fx = await CreateFourEyesFixtureAsync();
        var proposal = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("id", ProtectionClass.Confidential), ("ssn", ProtectionClass.Secret)));

        var step1 = await fx.ApproveAsync(proposal, "user:gov1", Lower("ssn"));
        step1.Success.ShouldBeTrue($"{step1.ErrorCode}: {step1.Message}");
        step1.NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
        var pending = await fx.ReloadAsync(proposal);

        var step2 = await fx.ApproveAsync(pending, "user:gov2", Lower("ssn"), Lower("id"));
        step2.Success.ShouldBeFalse();
        step2.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesPlanMismatch);
        step2.NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);

        var after = await fx.ReloadAsync(proposal);
        after.ShouldBe(pending);
        (await fx.TableClassAsync()).ShouldBe(ProtectionClass.Secret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_SecondApproverIdenticalPlan_Classifies()
    {
        using var fx = await CreateFourEyesFixtureAsync();
        var proposal = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("id", ProtectionClass.Internal), ("ssn", ProtectionClass.Internal)));

        (await fx.ApproveAsync(proposal, "user:gov1", Lower("id"), Lower("ssn"))).NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
        var pending = await fx.ReloadAsync(proposal);

        var step2 = await fx.ApproveAsync(pending, "user:gov2", Lower("id"), Lower("ssn"));
        step2.Success.ShouldBeTrue($"{step2.ErrorCode}: {step2.Message}");
        step2.NewStatus.ShouldBe("CLASSIFIED");
        (await fx.TableClassAsync()).ShouldBe(ProtectionClass.Internal);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_SecondApproverDifferentMaskCategory_RejectedWithPlanMismatch()
    {
        using var fx = await CreateFourEyesFixtureAsync();
        var proposal = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("id", ProtectionClass.Internal), ("ssn", ProtectionClass.Secret)));

        (await fx.ApproveAsync(proposal, "user:gov1", Lower("ssn"))).NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
        var pending = await fx.ReloadAsync(proposal);

        var step2 = await fx.ApproveAsync(pending, "user:gov2", Lower("ssn", "PII_SSN"));
        step2.Success.ShouldBeFalse();
        step2.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesPlanMismatch);
        (await fx.TableClassAsync()).ShouldBe(ProtectionClass.Secret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_PendingSecondApprovalWithoutPlanHash_FailsClosed()
    {
        using var fx = await CreateFourEyesFixtureAsync();
        var seeded = FourEyesProposal(SecretFourEyesRule.PendingSecondApproval, ("id", ProtectionClass.Internal), ("ssn", ProtectionClass.Internal)) with
        {
            ApprovedBySid = "user:gov1",
            FirstApproverIdentifiers = ["user:gov1"],
            FirstApprovalPlanHash = null
        };
        var proposal = await fx.SeedAsync(seeded);

        var step2 = await fx.ApproveAsync(proposal, "user:gov2", Lower("id"), Lower("ssn"));
        step2.Success.ShouldBeFalse();
        step2.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesPlanMismatch);
        step2.NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
        (await fx.TableClassAsync()).ShouldBe(ProtectionClass.Secret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_PlanMismatch_DoesNotOverwriteFirstApprovalPlanHash()
    {
        using var fx = await CreateFourEyesFixtureAsync();
        var proposal = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("id", ProtectionClass.Confidential), ("ssn", ProtectionClass.Secret)));

        (await fx.ApproveAsync(proposal, "user:gov1", Lower("ssn"))).NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
        var pending = await fx.ReloadAsync(proposal);
        pending.FirstApprovalPlanHash.ShouldNotBeNullOrEmpty();

        var mismatch = await fx.ApproveAsync(pending, "user:gov2", Lower("ssn"), Lower("id"));
        mismatch.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesPlanMismatch);
        (await fx.ReloadAsync(proposal)).FirstApprovalPlanHash.ShouldBe(pending.FirstApprovalPlanHash);

        var correct = await fx.ApproveAsync(await fx.ReloadAsync(proposal), "user:gov2", Lower("ssn"));
        correct.Success.ShouldBeTrue($"{correct.ErrorCode}: {correct.Message}");
        correct.NewStatus.ShouldBe("CLASSIFIED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ClassificationApproval_PlanHash_ColumnCaseAndOrderIndependent_AndLengthPrefixedUnambiguous()
    {
        // Same plan expressed with different decision order and column-name casing classifies.
        using (var fx = await CreateFourEyesFixtureAsync())
        {
            var proposal = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("id", ProtectionClass.Internal), ("ssn", ProtectionClass.Internal)));
            (await fx.ApproveAsync(proposal, "user:gov1", Lower("id"), Lower("ssn"))).NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);

            var step2 = await fx.ApproveAsync(await fx.ReloadAsync(proposal), "user:gov2", Lower("SSN"), Lower("ID"));
            step2.Success.ShouldBeTrue($"{step2.ErrorCode}: {step2.Message}");
            step2.NewStatus.ShouldBe("CLASSIFIED");
        }

        // Columns "ab"+"c" and "a"+"bc" concatenate identically without length prefixes but must hash differently.
        using (var fx = await CreateFourEyesFixtureAsync())
        {
            var first = await fx.SeedAsync(FourEyesProposal("PENDING_OWNER_REVIEW", ("ab", ProtectionClass.Internal), ("c", ProtectionClass.Internal)));
            (await fx.ApproveAsync(first, "user:gov1")).NewStatus.ShouldBe(SecretFourEyesRule.PendingSecondApproval);
            var firstHash = (await fx.ReloadAsync(first)).FirstApprovalPlanHash;
            firstHash.ShouldNotBeNullOrEmpty();

            var other = FourEyesProposal(SecretFourEyesRule.PendingSecondApproval, ("a", ProtectionClass.Internal), ("bc", ProtectionClass.Internal)) with
            {
                ApprovedBySid = "user:gov1",
                FirstApproverIdentifiers = ["user:gov1"],
                FirstApprovalPlanHash = firstHash
            };
            await fx.SeedAsync(other);

            var step2 = await fx.ApproveAsync(other, "user:gov2");
            step2.Success.ShouldBeFalse();
            step2.ErrorCode.ShouldBe(ConsentDecisionErrorCodes.FourEyesPlanMismatch);
        }
    }
}
