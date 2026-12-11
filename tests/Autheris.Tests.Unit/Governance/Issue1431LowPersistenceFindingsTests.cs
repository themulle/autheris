namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.ConsentRequests;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1431 Low findings (#2, #3, #5):
/// <list type="bullet">
/// <item>#2: SQL Server lock hints (<c>WITH (UPDLOCK, HOLDLOCK)</c>) and PostgreSQL atomic upserts on check-then-insert paths.</item>
/// <item>#3: PostgreSQL CloudEvent subscription cap acquires a per-tenant <c>pg_advisory_xact_lock</c> before insertion.</item>
/// <item>#5: Consent request by-id paths carry <c>tenant_id = @tenant</c> predicates and callers pass tenant scope.</item>
/// </list>
/// </summary>
public sealed class Issue1431LowPersistenceFindingsTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid Requester = new("S-1-5-21-1001-2002-3003-11");
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task IdentityStore_SqlServer_GroupMemberAndNestingInserts_UseUpdlockHoldlockInTransaction()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        var store = new IdentityStore(
            IdentityStoreDialect.SqlServer,
            (_, _) => Task.FromResult(new IdentityStoreScope(conn, () => ValueTask.CompletedTask)));

        await store.AddGroupMemberAsync(TenantA, "realm-1", "group-1", "user-1");
        await store.AddGroupNestingEdgeAsync(TenantA, "realm-1", "parent-1", "child-1");

        conn.Commands.Count.ShouldBe(2);
        var memberCmd = conn.Commands[0];
        memberCmd.TransactionSet.ShouldBeTrue();
        memberCmd.CommandText.ShouldContain("dbo.IDENTITY_GROUP_MEMBERS WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);

        var nestingCmd = conn.Commands[1];
        nestingCmd.TransactionSet.ShouldBeTrue();
        nestingCmd.CommandText.ShouldContain("dbo.IDENTITY_GROUP_NESTING WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);
    }

    [Fact]
    public async Task CallerAttributeStore_PostgreSql_SaveDefinitionAndServiceSet_UseAtomicOnConflictUpsert()
    {
        using var conn = DialectKit.PostgreSql.NewConnection();
        var dialect = new PostgreSqlGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICallerAttributeRepository attrRepo = repo;

        var def = new CallerAttributeDefinition(
            Guid.NewGuid(),
            TenantA,
            "cost_center",
            CallerAttributeType.Text,
            CallerAttributeCardinality.List,
            25,
            300,
            new CallerAttributeProviderBinding("claims", new Dictionary<string, string> { ["claim"] = "cc" }),
            null,
            FilterApprovalStatus.Active);

        await attrRepo.SaveDefinitionAsync(def, "actor-1", T0);
        await attrRepo.SaveServiceSetAsync(TenantA, "aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0);

        conn.Commands.Any(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTES", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();
        conn.Commands.Any(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();

        var defInsert = conn.Commands.Single(c => c.CommandText.Contains("INSERT INTO CALLER_ATTRIBUTES", StringComparison.Ordinal));
        defInsert.CommandText.ShouldContain("ON CONFLICT (tenant_id, name) DO UPDATE SET", Case.Sensitive);
        defInsert.TransactionSet.ShouldBeTrue();

        var setInsert = conn.Commands.Single(c => c.CommandText.Contains("INSERT INTO CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.Ordinal));
        setInsert.CommandText.ShouldContain("ON CONFLICT (tenant_id, application_id, attribute_name) DO UPDATE SET", Case.Sensitive);
        setInsert.TransactionSet.ShouldBeTrue();
    }

    [Fact]
    public async Task CallerAttributeStore_SqlServer_SaveDefinitionAndServiceSet_UseUpdlockHoldlockProbes()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        conn.ScalarResult = 1;
        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICallerAttributeRepository attrRepo = repo;

        var def = new CallerAttributeDefinition(
            Guid.NewGuid(),
            TenantA,
            "cost_center",
            CallerAttributeType.Text,
            CallerAttributeCardinality.List,
            25,
            300,
            new CallerAttributeProviderBinding("claims", new Dictionary<string, string> { ["claim"] = "cc" }),
            null,
            FilterApprovalStatus.Active);

        await attrRepo.SaveDefinitionAsync(def, "actor-1", T0);
        await attrRepo.SaveServiceSetAsync(TenantA, "aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0);

        var defProbe = conn.Commands.Single(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTES", StringComparison.Ordinal));
        defProbe.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);
        defProbe.TransactionSet.ShouldBeTrue();

        var setProbe = conn.Commands.Single(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.Ordinal));
        setProbe.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);
        setProbe.TransactionSet.ShouldBeTrue();
    }

    [Fact]
    public async Task CallerAttributeStore_DefaultTenant_ThrowsArgumentExceptionWithoutExecutingCommands()
    {
        foreach (var (conn, dialect) in new[]
        {
            (DialectKit.PostgreSql.NewConnection(), (IGovernanceSqlDialect)new PostgreSqlGovernanceDialect(() => throw new InvalidOperationException("Should not open connection"))),
            (DialectKit.SqlServer.NewConnection(), (IGovernanceSqlDialect)new SqlServerGovernanceDialect(() => throw new InvalidOperationException("Should not open connection")))
        })
        {
            await using var repo = new GovernanceRepository(dialect);
            ICallerAttributeRepository attrRepo = repo;
            var def = new CallerAttributeDefinition(
                Guid.NewGuid(),
                default,
                "cost_center",
                CallerAttributeType.Text,
                CallerAttributeCardinality.List,
                25,
                300,
                new CallerAttributeProviderBinding("claims", new Dictionary<string, string> { ["claim"] = "cc" }),
                null,
                FilterApprovalStatus.Active);

            await Should.ThrowAsync<ArgumentException>(() => attrRepo.SaveDefinitionAsync(def, "actor-1", T0));
            await Should.ThrowAsync<ArgumentException>(() => attrRepo.DeleteDefinitionAsync(default, "cost_center"));
            await Should.ThrowAsync<ArgumentException>(() => attrRepo.SaveServiceSetAsync(default, "aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0));

            await Should.ThrowAsync<ArgumentException>(() => CallerAttributeStore.SaveDefinitionAsync(conn, null!, dialect, def, "actor-1", T0, null, CancellationToken.None));
            await Should.ThrowAsync<ArgumentException>(() => CallerAttributeStore.DeleteDefinitionAsync(conn, null!, default, "cost_center", CancellationToken.None));
            await Should.ThrowAsync<ArgumentException>(() => CallerAttributeStore.SaveServiceSetAsync(conn, null!, dialect, default, "aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0, null, CancellationToken.None));
            conn.Commands.ShouldBeEmpty();
            conn.Dispose();
        }
    }

    [Fact]
    public async Task CloudEventSubscriptions_PostgreSql_RegisterSubscription_AcquiresPerTenantAdvisoryLockBeforeInsert()
    {
        using var conn = DialectKit.PostgreSql.NewConnection();
        var dialect = new PostgreSqlGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICloudEventSubscriptionStore store = repo;

        var sub = new CloudEventWebhookSubscription(
            "sub-1",
            TenantA.Value,
            "https://example.test/webhook",
            "*",
            [],
            "enc:v1:secret",
            IsEnabled: true,
            CreatedAt: T0);

        await store.RegisterSubscriptionAsync(sub, maxSubscriptionsPerTenant: 5);

        conn.Commands.Count.ShouldBe(2);
        var lockCmd = conn.Commands[0];
        lockCmd.TransactionSet.ShouldBeTrue();
        lockCmd.CommandText.ShouldBe("SELECT pg_advisory_xact_lock(hashtext(@key));");
        lockCmd.Parameters.Single(p => p.Name == "@key").Value.ShouldBe("cloudevent_subs:" + TenantA.Value);

        var insertCmd = conn.Commands[1];
        insertCmd.TransactionSet.ShouldBeTrue();
        insertCmd.CommandText.ShouldContain("INSERT INTO CLOUDEVENT_SUBSCRIPTIONS", Case.Sensitive);
        insertCmd.CommandText.ShouldContain("WHERE (SELECT COUNT(*) FROM CLOUDEVENT_SUBSCRIPTIONS WHERE tenant_id = @tenant) < @max", Case.Sensitive);
    }

    [Fact]
    public async Task CloudEventSubscriptions_PostgreSql_WhenCapReached_ThrowsQuotaExceededAfterAdvisoryLock()
    {
        using var conn = DialectKit.PostgreSql.NewConnection();
        conn.NonQueryResult = 0;
        conn.ScalarResult = null;
        var dialect = new PostgreSqlGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICloudEventSubscriptionStore store = repo;

        var sub = new CloudEventWebhookSubscription(
            "sub-overflow",
            TenantA.Value,
            "https://example.test/webhook",
            "*",
            [],
            "enc:v1:secret",
            IsEnabled: true,
            CreatedAt: T0);

        var ex = await Should.ThrowAsync<InvalidOperationException>(async () =>
            await store.RegisterSubscriptionAsync(sub, maxSubscriptionsPerTenant: 2));

        ex.Message.ShouldContain("Maximum webhook subscriptions (2) reached", Case.Sensitive);
        conn.Commands[0].CommandText.ShouldBe("SELECT pg_advisory_xact_lock(hashtext(@key));");
        conn.Commands[1].CommandText.ShouldContain("INSERT INTO CLOUDEVENT_SUBSCRIPTIONS", Case.Sensitive);
        conn.Commands[2].CommandText.ShouldBe("SELECT 1 FROM CLOUDEVENT_SUBSCRIPTIONS WHERE id = @id;");
    }

    [Theory]
    [MemberData(nameof(DialectKit.Names), MemberType = typeof(DialectKit))]
    [Trait("Category", "Security")]
    public async Task ConsentApprovalRepository_Sql_TenantScopedPaths_FilterByTenant(string dialectName)
    {
        var kit = DialectKit.Of(dialectName);
        using var conn = kit.NewConnection();
        conn.ScalarResult = 1;
        IGovernanceSqlDialect dialect = dialectName == "PostgreSql"
            ? new PostgreSqlGovernanceDialect(() => conn)
            : new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        IConsentApprovalRepository approvals = repo;

        var reqId = Guid.NewGuid();

        await approvals.GetConsentRequestAsync(TenantA, reqId);
        var getCmd = conn.Commands.Last(c => c.CommandText.Contains("FROM CONSENT_REQUESTS r", StringComparison.Ordinal));
        getCmd.CommandText.ShouldContain("AND r.tenant_id = @tenant", Case.Sensitive);
        getCmd.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));

        await approvals.WithdrawConsentRequestAsync(TenantA, reqId, Requester);
        var withdrawUpdate = conn.Commands.Last(c => c.CommandText.StartsWith("UPDATE CONSENT_REQUESTS SET status = 'WITHDRAWN'", StringComparison.Ordinal));
        withdrawUpdate.CommandText.ShouldContain("AND tenant_id = @tenant", Case.Sensitive);
        withdrawUpdate.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));
        var withdrawRead = conn.Commands.Last(c => c.CommandText.Contains("FROM CONSENT_REQUESTS r", StringComparison.Ordinal));
        withdrawRead.CommandText.ShouldContain("AND r.tenant_id = @tenant", Case.Sensitive);

        await approvals.DeleteConsentRequestAsync(TenantA, reqId);
        var deleteSteps = conn.Commands.Last(c => c.CommandText.StartsWith("DELETE FROM APPROVAL_STEPS", StringComparison.Ordinal));
        deleteSteps.CommandText.ShouldContain("tenant_id = @tenant", Case.Sensitive);
        deleteSteps.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));
        var deleteReq = conn.Commands.Last(c => c.CommandText.StartsWith("DELETE FROM CONSENT_REQUESTS", StringComparison.Ordinal));
        deleteReq.CommandText.ShouldContain("AND tenant_id = @tenant", Case.Sensitive);
        deleteReq.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));

        var draftReq = CreatePendingRequest(reqId, TenantA);
        await using (var tx = await conn.BeginTransactionAsync())
        {
            await ConsentSqlCore.TryClaimConsentRequestActivationAsync(conn, tx, draftReq, allowPendingAutoApprove: true, "ALLOW", T0, CancellationToken.None);
        }

        var claimUpdate = conn.Commands.Last(c => c.CommandText.StartsWith("UPDATE CONSENT_REQUESTS SET status = 'APPROVED'", StringComparison.Ordinal));
        claimUpdate.CommandText.ShouldContain("AND tenant_id = @tenant", Case.Sensitive);
        claimUpdate.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));
        var claimExists = conn.Commands.Last(c => c.CommandText.StartsWith("SELECT COUNT(1) FROM CONSENTS", StringComparison.Ordinal));
        claimExists.CommandText.ShouldContain("AND tenant_id = @tenant", Case.Sensitive);
        claimExists.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));

        conn.EnqueueReader(CreateRequestDataTable(draftReq));
        await Should.ThrowAsync<Autheris.Application.Governance.ConsentRequests.ConsentRequestStatusConflictException>(() =>
            approvals.RejectConsentRequestAsync(reqId, new Sid("S-1-5-21-APPROVER"), "Denied"));
        var statusLock = conn.Commands.Last(c => c.CommandText.StartsWith("SELECT status FROM CONSENT_REQUESTS", StringComparison.Ordinal));
        statusLock.CommandText.ShouldContain("AND tenant_id = @tenant", Case.Sensitive);
        statusLock.Parameters.ShouldContain(p => p.Name == "@tenant" && Equals(p.Value, TenantA.Value));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConsentRequest_CrossTenantGetAndWithdraw_AreDeniedAndLeaveRequestIntact()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var reqA = harness.Store.SeedInternalRequest(TenantA.Value);
        IConsentApprovalRepository storeApprovals = harness.Store;

        // Tenant B cannot read or withdraw Tenant A's request even with the exact same request id and requester SID.
        (await storeApprovals.GetConsentRequestAsync(TenantB, reqA.Id)).ShouldBeNull();
        (await storeApprovals.WithdrawConsentRequestAsync(TenantB, reqA.Id, reqA.RequesterSid)).ShouldBeFalse();
        reqA.Status.ShouldBe("PENDING");

        // PermissionRequestEngine passes caller tenant to both lookup and withdraw.
        var engine = new PermissionRequestEngine(
            harness.Store,
            new InMemoryAuditWriter(),
            new ApproverResolver(),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            Array.Empty<IGrantEffectApplier>(),
            timeProvider: new FakeTimeProvider(T0));

        var tenantBPrincipal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, reqA.RequesterSid.Value), new Claim("tid", TenantB.Value)],
            "Bearer"));

        var ex = await Should.ThrowAsync<ConsentRequestException>(() => engine.WithdrawAsync(reqA.Id, tenantBPrincipal));
        ex.Code.ShouldBe("NOT_FOUND");
        reqA.Status.ShouldBe("PENDING");

        // API endpoints enforce tenant-scoped GetConsentRequestAsync for non-ClusterAdmin callers.
        var unscopedCalls = 0;
        var scopedCalls = new List<(TenantId Tenant, Guid RequestId)>();
        var trackingRepo = NullFake.Create<IConsentApprovalRepository>((m, args) =>
        {
            if (m.Name == nameof(IConsentApprovalRepository.GetConsentRequestAsync))
            {
                if (args is [Guid])
                {
                    unscopedCalls++;
                    return Task.FromResult<ConsentRequest?>(reqA);
                }

                if (args is [TenantId tid, Guid rid, ..])
                {
                    scopedCalls.Add((tid, rid));
                    return Task.FromResult(tid == reqA.TenantId && rid == reqA.Id ? reqA : null);
                }
            }

            return NullFake.UseDefault;
        });

        var tenantBContext = new DefaultHttpContext
        {
            RequestServices = harness.Services,
            Response = { Body = new System.IO.MemoryStream() },
            User = ConsentApiTestHarness.BuildUserPrincipal(TenantB.Value, reqA.RequesterSid.Value, "Developer")
        };

        var getResult = await ConsentApiEndpoints.GetRequestByIdAsync(reqA.Id, tenantBContext, trackingRepo, harness.Store);
        await getResult.ExecuteAsync(tenantBContext);
        tenantBContext.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);

        var withdrawResult = await ConsentApiEndpoints.WithdrawRequestAsync(reqA.Id, tenantBContext, engine, trackingRepo);
        await withdrawResult.ExecuteAsync(tenantBContext);
        tenantBContext.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);

        unscopedCalls.ShouldBe(0);
        scopedCalls.ShouldBe([(TenantB, reqA.Id), (TenantB, reqA.Id)]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ConsentApprovalRepository_DefaultInterfaceOverloads_RejectCrossTenantRequests()
    {
        var reqA = CreatePendingRequest(Guid.NewGuid(), TenantA);
        var fake = new LegacyOnlyApprovalFake(reqA);
        IConsentApprovalRepository repo = fake;

        (await repo.GetConsentRequestAsync(TenantB, reqA.Id)).ShouldBeNull();
        (await repo.WithdrawConsentRequestAsync(TenantB, reqA.Id, reqA.RequesterSid)).ShouldBeFalse();
        fake.WithdrawCalls.ShouldBe(0);
        reqA.Status.ShouldBe("PENDING");

        (await repo.GetConsentRequestAsync(TenantA, reqA.Id)).ShouldBeSameAs(reqA);
        (await repo.WithdrawConsentRequestAsync(TenantA, reqA.Id, reqA.RequesterSid)).ShouldBeTrue();
        fake.WithdrawCalls.ShouldBe(1);
        reqA.Status.ShouldBe("WITHDRAWN");
    }

    private sealed class LegacyOnlyApprovalFake(ConsentRequest stored) : IConsentApprovalRepository
    {
        public int WithdrawCalls { get; private set; }

        public Task<ConsentRequest> CreateConsentRequestAsync(ConsentRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct = default) =>
            Task.FromResult<ConsentRequest?>(stored.Id == requestId ? stored : null);

        public Task<bool> WithdrawConsentRequestAsync(Guid requestId, Sid requesterSid, CancellationToken ct = default)
        {
            WithdrawCalls++;
            if (stored.Id != requestId || stored.RequesterSid != requesterSid)
            {
                return Task.FromResult(false);
            }

            stored.Status = "WITHDRAWN";
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<ConsentRequest>> GetPendingRequestsForApproverAsync(Sid approverSid, TenantId tenantId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<ConsentRequest> RejectConsentRequestAsync(Guid requestId, Sid approverSid, string reason, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task ActivateConsentAsync(Guid requestId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task DeleteConsentRequestAsync(Guid requestId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private static ConsentRequest CreatePendingRequest(Guid id, TenantId tenant) => new()
    {
        Id = id,
        TableId = Guid.NewGuid(),
        TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
        RequesterSid = Requester,
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = Requester.Value,
        BusinessJustification = "Test justification",
        Status = "PENDING",
        RequestedAt = T0,
        RequestedValidFrom = T0,
        RequestedValidTo = T0.AddDays(7),
        UpdatedAt = T0,
        TenantId = tenant,
        Version = 1,
        WorkflowMode = ConsentWorkflowMode.Internal,
        RequestKind = ConsentRequestKind.Data,
        GrantKind = PermissionGrantKind.Data
    };

    private static DataTable CreateRequestDataTable(ConsentRequest req)
    {
        var table = new DataTable();
        for (var i = 0; i < 33; i++)
        {
            table.Columns.Add("c" + i, typeof(object));
        }

        table.Rows.Add(
            req.Id.ToString("D"),
            req.TableId.ToString("D"),
            req.RequesterSid.Value,
            Autheris.Infrastructure.Persistence.PersistedVocabularies.GranteeType.ToStored(req.RequestedGranteeType),
            req.RequestedGranteeRef,
            req.BusinessJustification,
            req.Status,
            req.RequestedAt,
            req.RequestedValidTo,
            req.TableIdentifier.Domain,
            req.TableIdentifier.Schema,
            req.TableIdentifier.TableName,
            req.TenantId.Value,
            DBNull.Value,
            DBNull.Value,
            DBNull.Value,
            req.Version,
            "INTERNAL",
            DBNull.Value,
            DBNull.Value,
            req.RequestedValidFrom ?? req.RequestedAt,
            req.UpdatedAt ?? T0,
            "DATA",
            DBNull.Value,
            "DATA",
            DBNull.Value,
            DBNull.Value,
            DBNull.Value,
            DBNull.Value,
            0,
            DBNull.Value,
            DBNull.Value,
            DBNull.Value);
        return table;
    }
}
