namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

internal sealed class FakeTraceContributor(
    DecisionTraceMechanism mechanism,
    Func<DecisionTraceContext, DecisionTraceEntry?>? produce = null) : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism { get; } = mechanism;

    public int Calls { get; private set; }

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        Calls++;
        ct.ThrowIfCancellationRequested();
        return new ValueTask<DecisionTraceEntry?>(produce is null ? DefaultEntry(Mechanism) : produce(context));
    }

    public static DecisionTraceEntry DefaultEntry(DecisionTraceMechanism m, string? sourceId = "src-1", IReadOnlyList<string>? columns = null) =>
        new(0, m, DecisionTraceEffect.RestrictsRows, "fixed " + m, sourceId, columns);
}

internal static class TraceFixtures
{
    internal static readonly TableIdentifier Orders = new("default", "dbo", "orders");

    internal static DecisionTraceMechanism[] All => Enum.GetValues<DecisionTraceMechanism>();

    internal static List<FakeTraceContributor> FullSet(Func<DecisionTraceMechanism, DecisionTraceEntry?>? produce = null) =>
        All.Select(m => new FakeTraceContributor(m, produce is null ? null : _ => produce(m))).ToList();

    internal static SecurityPrincipalContext Caller(string sid = "S-1-5-21-1", params string[] tenantRoles) => new()
    {
        UserSid = new Sid(sid),
        TenantId = new TenantId("tenant-a"),
        GroupSids = new HashSet<Sid>(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        TenantRoles = new HashSet<string>(tenantRoles),
        ClusterRoles = new HashSet<string>(),
        AuthenticationScheme = "test"
    };

    internal static TableMetadata Table(params string[] columns) => new()
    {
        Table = new Table { SourceName = "default", SchemaName = "dbo", TableName = "orders", IsActive = true },
        Identifier = Orders,
        Columns = columns.Select(c => new TableColumn { ColumnName = c }).ToList()
    };

    internal static TableAccessDecision Allowed(params (string Column, ColumnAccessLevel Level)[] access) =>
        TableAccessDecision.Allowed(Orders, access.ToDictionary(a => a.Column, a => a.Level, StringComparer.OrdinalIgnoreCase));

    internal static DecisionTraceContext Context(
        DecisionTraceAudience audience, TableAccessDecision? decision = null, TableMetadata? table = null) =>
        new(Caller(), table ?? Table("id", "name"), AccessOperation.Read, AccessTransport.Rest,
            decision ?? Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Clear)), audience);

    internal static DecisionTraceBuilder Builder(IEnumerable<IDecisionTraceContributor> contributors) => new(contributors);
}
