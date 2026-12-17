using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.GraphQL.Subscriptions;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// #1859: subscription revalidation decides with the decision point only. Without one it denies (no fallback to the table-access resolver),
/// and a wildcard subscription with nothing to authorize against is not a permit.
/// </summary>
[Trait("Category", "Security")]
public sealed class SubscriptionRevalidationFallbackTests
{
    private static readonly TableIdentifier Orders = new("erp", "public", "orders");

    private static ClaimsPrincipal User() =>
        new(new ClaimsIdentity([new Claim("objectSid", "S-1-5-21-SUB"), new Claim(ClaimTypes.Role, nameof(GatewayRole.GovernanceAdmin))], "TestAuth"));

    private sealed class AllowingResolver : ITableAccessResolver
    {
        public int Calls { get; private set; }

        public Task<ResolvedTableAccess> ResolveTableAccessAsync(
            ClaimsPrincipal? principal, TableIdentifier table, IReadOnlyList<string>? requestedFields,
            IReadOnlyDictionary<string, string[]>? requestHeaders, CancellationToken ct = default)
        {
            Calls++;
            var metadata = new TableMetadata { Identifier = table, Table = new Table { SourceName = "erp", SchemaName = "public", TableName = "orders", IsActive = true } };
            return Task.FromResult(new ResolvedTableAccess(
                metadata,
                TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
                new Sid("S-1-5-21-SUB"),
                principal!));
        }
    }

    private sealed class AllowingPdp : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(TableAccessDecision.Allowed(request.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Without_pdp_denies_even_when_a_resolver_would_allow()
    {
        var resolver = new AllowingResolver();
        using var services = new ServiceCollection().AddSingleton<ITableAccessResolver>(resolver).BuildServiceProvider();
        using var cts = new CancellationTokenSource();

        await Subscription.RevalidateSubscriptionAccessAsync(cts, services, User(), Orders, logger: null);

        cts.IsCancellationRequested.ShouldBeTrue();
        resolver.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Empty_wildcard_denies()
    {
        var principal = User();
        Autheris.Application.Security.ControlPlanePrivileges.IsGlobalGovernanceAdministrator(principal).ShouldBeTrue();
        using var services = new ServiceCollection()
            .AddSingleton<IAccessDecisionPoint>(new AllowingPdp())
            .AddSingleton<ITableAccessResolver>(new AllowingResolver())
            .BuildServiceProvider();
        using var cts = new CancellationTokenSource();

        await Subscription.RevalidateSubscriptionAccessAsync(cts, services, principal, tableId: null, logger: null);

        cts.IsCancellationRequested.ShouldBeTrue();
    }
}
