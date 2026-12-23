using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.ConsentRequests;

public sealed partial class WriteConsentWorkflowTests
{
    [Trait("Category", "Security")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DataGrantApplier_WithPermissionRequestStore_PersistsWriteRulesOnce_AndHydratesCleanly(bool includeReadAccess)
    {
        var meta = CreateOrdersMetadata();
        var tableId = meta.Table.Id;
        var store = new FakeGovernanceStore(tableId);
        var dialect = new PostgreSqlGovernanceDialect(() => new FakeGovernanceDbConnection(store));
        var extrasWriter = new PermissionRequestStore(dialect);
        var grantWriter = new DirectConsentGrantWriter(new GrantRecordStore(dialect));

        var metaRepo = NullFake.Create<ITableMetadataRepository>((m, _) =>
            m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync)
                ? Task.FromResult<TableMetadata?>(meta)
                : NullFake.UseDefault);

        var insertRule = new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "status"], WriteRowScope.OwnRows, null, 25);
        var updateRule = new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["status"], WriteRowScope.AllRows, null, 10);
        var request = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = OrdersId,
            RequesterSid = Requester,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = Requester.Value,
            BusinessJustification = "Write access via regular decision flow",
            Status = "APPROVED",
            RequestedAt = DateTimeOffset.UtcNow,
            RequestedValidFrom = DateTimeOffset.UtcNow,
            RequestedValidTo = DateTimeOffset.UtcNow.AddDays(14),
            RequestKind = ConsentRequestKind.Data,
            GrantKind = PermissionGrantKind.Data,
            RequestedWriteRules = [insertRule, updateRule],
            IncludeReadAccess = includeReadAccess,
            TargetColumns = includeReadAccess ? ["id", "status"] : null
        };

        var applier = new DataGrantApplier(grantWriter, extrasWriter, Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Common.Interfaces.IClassificationRepository>(), metaRepo);
        await using var conn = new FakeGovernanceDbConnection(store);
        conn.Open();

        IReadOnlyList<GrantRef> grants;
        await using (var tx = await conn.BeginTransactionAsync())
        {
            var approved = new ApprovedPermission(
                request, Approver, ApproverCapacity.DataOwner, SelfGrant: false,
                DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, request.RequestedValidTo);
            grants = await applier.ApplyAsync(new FakeGovernanceTx(conn, tx), approved, CancellationToken.None);
            await tx.CommitAsync();
        }

        var grantId = grants.ShouldHaveSingleItem().GrantId;
        store.WriteRuleInsertCommandCount.ShouldBe(2);
        store.WriteRules.Count.ShouldBe(2);
        store.WriteRules.ShouldAllBe(r => r.ConsentId == grantId);
        store.ColumnRules.Count.ShouldBe(includeReadAccess ? 4 : 0);

        var consentToHydrate = new Consent
        {
            Id = grantId,
            TableId = tableId,
            TableIdentifier = OrdersId,
            GranteeType = GranteeType.User,
            GranteeSid = Requester
        };
        await ConsentSqlCore.HydrateConsentsBatchAsync(conn, [consentToHydrate], CancellationToken.None);

        consentToHydrate.WriteRules.Count.ShouldBe(2);
        var hydratedInsert = consentToHydrate.WriteRules.Single(r => r.Id == insertRule.Id);
        hydratedInsert.Operation.ShouldBe(WriteOperation.Insert);
        hydratedInsert.Columns.ShouldBe(["id", "status"]);
        hydratedInsert.RowScope.ShouldBe(WriteRowScope.OwnRows);
        hydratedInsert.MaxRowsPerStatement.ShouldBe(25);

        var hydratedUpdate = consentToHydrate.WriteRules.Single(r => r.Id == updateRule.Id);
        hydratedUpdate.Operation.ShouldBe(WriteOperation.Update);
        hydratedUpdate.Columns.ShouldBe(["status"]);
        hydratedUpdate.RowScope.ShouldBe(WriteRowScope.AllRows);
        hydratedUpdate.MaxRowsPerStatement.ShouldBe(10);

        if (includeReadAccess)
        {
            consentToHydrate.ColumnRules.Where(c => c.AccessLevel == ColumnAccessLevel.Deny).Select(c => c.ColumnName).OrderBy(c => c).ShouldBe(["amount", "created_by"]);
            consentToHydrate.ColumnRules.Where(c => c.AccessLevel == ColumnAccessLevel.Clear).Select(c => c.ColumnName).OrderBy(c => c).ShouldBe(["id", "status"]);
        }
        else
        {
            consentToHydrate.ColumnRules.ShouldBeEmpty();
        }
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PermissionRequestStore_TryDecideAsync_WithDataGrantApplierAndWriteRules_PersistsEachWriteRuleOnce(bool includeReadAccess)
    {
        var tableId = Guid.NewGuid();
        var store = new FakeGovernanceStore(tableId);
        var dialect = new PostgreSqlGovernanceDialect(() => new FakeGovernanceDbConnection(store));
        var repo = new GovernanceRepository(
            dialect,
            options: Options.Create(new GatewayOptions()),
            logger: NullLogger<GovernanceRepository>.Instance,
            auditAnchorStore: new InMemoryAuditChainAnchorStore(),
            grantWriter: new DirectConsentGrantWriter(new GrantRecordStore(dialect)));
        repo.InitializeAudit();

        var rule = new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["id", "status"], WriteRowScope.AllRows, null, 50);
        var request = await repo.CreateConsentRequestAsync(new ConsentRequest
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = OrdersId,
            RequesterSid = Requester,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = Requester.Value,
            BusinessJustification = "Decision flow PK regression test",
            Status = "PENDING",
            RequestedAt = DateTimeOffset.UtcNow,
            RequestedValidFrom = DateTimeOffset.UtcNow,
            RequestedValidTo = DateTimeOffset.UtcNow.AddDays(10),
            RequestKind = ConsentRequestKind.Data,
            GrantKind = PermissionGrantKind.Data,
            RequestedWriteRules = [rule],
            IncludeReadAccess = includeReadAccess
        }, CancellationToken.None);

        var permissionStore = new PermissionRequestStore(dialect);
        var applier = new DataGrantApplier(
            new DirectConsentGrantWriter(new GrantRecordStore(dialect)),
            extrasWriter: permissionStore,
            classificationRepository: Autheris.Tests.Common.Fakes.InertDependency.Of<Autheris.Application.Common.Interfaces.IClassificationRepository>(),
            metadataRepository: NullFake.Create<ITableMetadataRepository>((m, _) =>
                m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync)
                    ? Task.FromResult<TableMetadata?>(CreateOrdersMetadata())
                    : NullFake.UseDefault));

        var decidedAt = DateTimeOffset.UtcNow;
        var cas = await permissionStore.TryDecideAsync(
            request.Id,
            request.Version,
            (_, req) => Task.FromResult(new PermissionDecisionRecord(
                "APPROVED", Approver, decidedAt, ApproverCapacity.DataOwner, SelfGrant: false,
                "APPROVED", Reason: null, ApprovedValidTo: req.RequestedValidTo)),
            (tx, decision, updatedReq) => applier.ApplyAsync(
                tx,
                new ApprovedPermission(
                    updatedReq, decision.DecidedBy, decision.Capacity, decision.SelfGrant,
                    decision.DecidedAt, decision.DecidedAt, decision.ApprovedValidTo),
                CancellationToken.None),
            CancellationToken.None);

        cas.Outcome.ShouldBe(DecisionCasOutcome.Applied);
        var grantId = cas.CreatedGrants.ShouldHaveSingleItem().GrantId;
        store.WriteRuleInsertCommandCount.ShouldBe(1);
        store.WriteRules.ShouldHaveSingleItem().Id.ShouldBe(rule.Id.ToString());

        await using var conn = new FakeGovernanceDbConnection(store);
        conn.Open();
        var hydrated = new Consent
        {
            Id = grantId,
            TableId = tableId,
            TableIdentifier = OrdersId,
            GranteeType = GranteeType.User,
            GranteeSid = Requester
        };
        await ConsentSqlCore.HydrateConsentsBatchAsync(conn, [hydrated], CancellationToken.None);
        var hydratedRule = hydrated.WriteRules.ShouldHaveSingleItem();
        hydratedRule.Id.ShouldBe(rule.Id);
        hydratedRule.Operation.ShouldBe(WriteOperation.Insert);
        hydratedRule.RowScope.ShouldBe(WriteRowScope.AllRows);
        hydratedRule.Columns.ShouldBe(["id", "status"]);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task ProfileAssignmentApplier_WithPermissionRequestStore_PersistsTheRowScopeOfAReadOnlyProfile()
    {
        var meta = CreateOrdersMetadata();
        var tableId = meta.Table.Id;
        var profileId = Guid.NewGuid();
        var store = new FakeGovernanceStore(tableId);
        var dialect = new PostgreSqlGovernanceDialect(() => new FakeGovernanceDbConnection(store));
        var permissionStore = new PermissionRequestStore(dialect);
        var grantWriter = new DirectConsentGrantWriter(new GrantRecordStore(dialect));

        var profile = new AccessProfile
        {
            ProfileId = profileId.ToString("D"),
            Name = "OrdersReader",
            TargetTables = [OrdersId.ToString()],
            RowScope = [new GrantRowScopeEntry("tenant_match", new Dictionary<string, JsonElement>(StringComparer.Ordinal))]
        };
        var profileRepo = NullFake.Create<IAccessProfileRepository>((m, _) =>
            m.Name == nameof(IAccessProfileRepository.GetProfileAsync)
                ? Task.FromResult<AccessProfile?>(profile)
                : NullFake.UseDefault);

        var metaRepo = NullFake.Create<ITableMetadataRepository>((m, _) =>
            m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync)
                ? Task.FromResult<TableMetadata?>(meta)
                : NullFake.UseDefault);

        var request = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            RequesterSid = Requester,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = Requester.Value,
            BusinessJustification = "Profile write rule persistence check",
            Status = "APPROVED",
            RequestKind = ConsentRequestKind.ProfileAssignment,
            GrantKind = PermissionGrantKind.Data,
            ProfileId = profileId
        };

        var applier = new ProfileAssignmentApplier(profileRepo, new ProfileGrantMaterializer(grantWriter, NullFake.Create<IProfileAssignmentStore>(), metaRepo, permissionStore));
        await using var conn = new FakeGovernanceDbConnection(store);
        conn.Open();

        IReadOnlyList<GrantRef> grants;
        await using (var tx = await conn.BeginTransactionAsync())
        {
            var approved = new ApprovedPermission(
                request, Approver, ApproverCapacity.Governance, SelfGrant: false,
                DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(30));
            grants = await applier.ApplyAsync(new FakeGovernanceTx(conn, tx), approved, CancellationToken.None);
            await tx.CommitAsync();
        }

        grants.ShouldHaveSingleItem();
        store.RowScopes.ShouldHaveSingleItem().PolicyName.ShouldBe("tenant_match");
        store.WriteRuleInsertCommandCount.ShouldBe(0);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task ProfileAssignmentApplier_WithPermissionRequestStore_PersistsWriteRulesOnce()
    {
        var meta = CreateOrdersMetadata();
        var tableId = meta.Table.Id;
        var profileId = Guid.NewGuid();
        var ruleId = Guid.NewGuid();
        var store = new FakeGovernanceStore(tableId);
        var dialect = new PostgreSqlGovernanceDialect(() => new FakeGovernanceDbConnection(store));
        var permissionStore = new PermissionRequestStore(dialect);
        var grantWriter = new DirectConsentGrantWriter(new GrantRecordStore(dialect));

        var profile = new AccessProfile
        {
            ProfileId = profileId.ToString("D"),
            Name = "OrdersWriter",
            TargetTables = [OrdersId.ToString()],
            RowScope = [new GrantRowScopeEntry("tenant_match", new Dictionary<string, JsonElement>(StringComparer.Ordinal))],
            WriteRules =
            [
                new AccessProfileWriteRule(ruleId, OrdersId, WriteOperation.Update, ["status"], WriteRowScope.OwnRows, null, 20)
            ]
        };
        var profileRepo = NullFake.Create<IAccessProfileRepository>((m, _) =>
            m.Name == nameof(IAccessProfileRepository.GetProfileAsync)
                ? Task.FromResult<AccessProfile?>(profile)
                : NullFake.UseDefault);

        var metaRepo = NullFake.Create<ITableMetadataRepository>((m, _) =>
            m.Name == nameof(ITableMetadataRepository.GetTableMetadataAsync)
                ? Task.FromResult<TableMetadata?>(meta)
                : NullFake.UseDefault);

        var request = new ConsentRequest
        {
            Id = Guid.NewGuid(),
            RequesterSid = Requester,
            RequestedGranteeType = GranteeType.User,
            RequestedGranteeRef = Requester.Value,
            BusinessJustification = "Profile write rule persistence check",
            Status = "APPROVED",
            RequestKind = ConsentRequestKind.ProfileAssignment,
            GrantKind = PermissionGrantKind.Data,
            ProfileId = profileId
        };

        var applier = new ProfileAssignmentApplier(profileRepo, new ProfileGrantMaterializer(grantWriter, NullFake.Create<IProfileAssignmentStore>(), metaRepo, permissionStore));
        await using var conn = new FakeGovernanceDbConnection(store);
        conn.Open();

        IReadOnlyList<GrantRef> grants;
        await using (var tx = await conn.BeginTransactionAsync())
        {
            var approved = new ApprovedPermission(
                request, Approver, ApproverCapacity.Governance, SelfGrant: false,
                DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(30));
            grants = await applier.ApplyAsync(new FakeGovernanceTx(conn, tx), approved, CancellationToken.None);
            await tx.CommitAsync();
        }

        var grantId = grants.ShouldHaveSingleItem().GrantId;
        store.WriteRuleInsertCommandCount.ShouldBe(1);
        store.WriteRules.ShouldHaveSingleItem().Id.ShouldBe(ruleId.ToString());
        store.RowScopes.ShouldHaveSingleItem().PolicyName.ShouldBe("tenant_match");

        var hydrated = new Consent
        {
            Id = grantId,
            TableId = tableId,
            TableIdentifier = OrdersId,
            GranteeType = GranteeType.User,
            GranteeSid = Requester
        };
        await ConsentSqlCore.HydrateConsentsBatchAsync(conn, [hydrated], CancellationToken.None);
        hydrated.WriteRules.ShouldHaveSingleItem().Id.ShouldBe(ruleId);
        hydrated.RowScope.ShouldHaveSingleItem().PolicyName.ShouldBe("tenant_match");
    }
}
