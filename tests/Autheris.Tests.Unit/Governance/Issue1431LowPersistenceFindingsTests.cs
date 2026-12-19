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
/// Issue #1431 Low findings (#2, #3):
/// <list type="bullet">
/// <item>#2: SQL Server lock hints (<c>WITH (UPDLOCK, HOLDLOCK)</c>) and PostgreSQL atomic upserts on check-then-insert paths.</item>
/// <item>#3: PostgreSQL CloudEvent subscription cap acquires a <c>pg_advisory_xact_lock</c> before insertion.</item>
/// </list>
/// </summary>
public sealed class Issue1431LowPersistenceFindingsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task IdentityStore_SqlServer_GroupMemberAndNestingInserts_UseUpdlockHoldlockInTransaction()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        var store = new IdentityStore(
            new Autheris.Infrastructure.Persistence.Dialects.SqlServerGovernanceDialect("Server=unused"),
            (_, _) => Task.FromResult(new IdentityStoreScope(conn, () => ValueTask.CompletedTask)));

        await store.AddGroupMemberAsync("realm-1", "group-1", "user-1");
        await store.AddGroupNestingEdgeAsync("realm-1", "parent-1", "child-1");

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
        ICallerAttributeRepository attrRepo = new GovernanceCallerAttributeRepository(repo);

        var def = new CallerAttributeDefinition(
            Guid.NewGuid(),
            "cost_center",
            CallerAttributeType.Text,
            CallerAttributeCardinality.List,
            25,
            300,
            new CallerAttributeProviderBinding("claims", new Dictionary<string, string> { ["claim"] = "cc" }),
            null,
            FilterApprovalStatus.Active);

        await attrRepo.SaveDefinitionAsync(def, "actor-1", T0);
        await attrRepo.SaveServiceSetAsync("aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0);

        conn.Commands.Any(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTES", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();
        conn.Commands.Any(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();

        var defInsert = conn.Commands.Single(c => c.CommandText.Contains("INSERT INTO CALLER_ATTRIBUTES", StringComparison.Ordinal));
        defInsert.CommandText.ShouldContain("ON CONFLICT (name) DO UPDATE SET", Case.Sensitive);
        defInsert.TransactionSet.ShouldBeTrue();

        var setInsert = conn.Commands.Single(c => c.CommandText.Contains("INSERT INTO CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.Ordinal));
        setInsert.CommandText.ShouldContain("ON CONFLICT (application_id, attribute_name) DO UPDATE SET", Case.Sensitive);
        setInsert.TransactionSet.ShouldBeTrue();
    }

    [Fact]
    public async Task CallerAttributeStore_SqlServer_SaveDefinitionAndServiceSet_UseUpdlockHoldlockProbes()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        conn.ScalarResult = 1;
        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICallerAttributeRepository attrRepo = new GovernanceCallerAttributeRepository(repo);

        var def = new CallerAttributeDefinition(
            Guid.NewGuid(),
            "cost_center",
            CallerAttributeType.Text,
            CallerAttributeCardinality.List,
            25,
            300,
            new CallerAttributeProviderBinding("claims", new Dictionary<string, string> { ["claim"] = "cc" }),
            null,
            FilterApprovalStatus.Active);

        await attrRepo.SaveDefinitionAsync(def, "actor-1", T0);
        await attrRepo.SaveServiceSetAsync("aaaaaaaa-0000-0000-0000-0000000000a1", "cost_center", ["eng"], "actor-1", T0);

        var defProbe = conn.Commands.Single(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTES", StringComparison.Ordinal));
        defProbe.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);
        defProbe.TransactionSet.ShouldBeTrue();

        var setProbe = conn.Commands.Single(c => c.CommandText.Contains("SELECT 1 FROM CALLER_ATTRIBUTE_SERVICE_SETS", StringComparison.Ordinal));
        setProbe.CommandText.ShouldContain("WITH (UPDLOCK, HOLDLOCK)", Case.Sensitive);
        setProbe.TransactionSet.ShouldBeTrue();
    }

    [Fact]
    public async Task CloudEventSubscriptions_PostgreSql_RegisterSubscription_AcquiresAdvisoryLockBeforeInsert()
    {
        using var conn = DialectKit.PostgreSql.NewConnection();
        var dialect = new PostgreSqlGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICloudEventSubscriptionStore store = new GovernanceCloudEventSubscriptionStore(repo);

        var sub = new CloudEventWebhookSubscription(
            "sub-1",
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
        lockCmd.Parameters.Single(p => p.Name == "@key").Value.ShouldBe("cloudevent_subs");

        var insertCmd = conn.Commands[1];
        insertCmd.TransactionSet.ShouldBeTrue();
        insertCmd.CommandText.ShouldContain("INSERT INTO CLOUDEVENT_SUBSCRIPTIONS", Case.Sensitive);
        insertCmd.CommandText.ShouldContain("WHERE (SELECT COUNT(*) FROM CLOUDEVENT_SUBSCRIPTIONS) < @max", Case.Sensitive);
    }

    [Fact]
    public async Task CloudEventSubscriptions_PostgreSql_WhenCapReached_ThrowsQuotaExceededAfterAdvisoryLock()
    {
        using var conn = DialectKit.PostgreSql.NewConnection();
        conn.NonQueryResult = 0;
        conn.ScalarResult = null;
        var dialect = new PostgreSqlGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        ICloudEventSubscriptionStore store = new GovernanceCloudEventSubscriptionStore(repo);

        var sub = new CloudEventWebhookSubscription(
            "sub-overflow",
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
}
