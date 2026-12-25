namespace Autheris.Application.Policy.WriteGrants;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed record WriteGrantQuery(
    ClaimsPrincipal User,
    TableMetadata Table,
    WriteOperation Operation,
    IReadOnlySet<string> WrittenColumns)
{
    /// <summary>Issue #1047: the caller's consents read once for a batch of decisions; null reads them per decision.</summary>
    public Autheris.Application.Policy.ConsentBatchPrefetch? ConsentPrefetch { get; init; }

    /// <summary>Grants whose row scope does not cover the table; their write rules are not used.</summary>
    public IReadOnlySet<Guid> UncoveredGrants { get; init; } = ImmutableHashSet<Guid>.Empty;
}

public sealed record WriteGrantDecision(
    bool IsAllowed,
    WriteRowScope RowScope,
    IReadOnlySet<string> WritableColumns,
    long? MaxRowsPerStatement,
    IReadOnlyList<string> GrantIds,
    string? DenyCode,
    TableWritePolicy? Policy = null)
{
    public static WriteGrantDecision Denied(string denyCode) =>
        new(false, WriteRowScope.OwnRows, ImmutableHashSet<string>.Empty, null, Array.Empty<string>(), denyCode, null);

    public static WriteGrantDecision Allowed(
        WriteRowScope rowScope,
        IReadOnlySet<string> writableColumns,
        long? maxRowsPerStatement,
        IReadOnlyList<string> grantIds,
        TableWritePolicy? policy = null) =>
        new(true, rowScope, writableColumns, maxRowsPerStatement, grantIds, null, policy);
}

public interface IWriteGrantEvaluator
{
    Task<WriteGrantDecision> EvaluateAsync(WriteGrantQuery query, CancellationToken ct = default);
}

/// <summary>Whether a table is read by a row policy (virtual filter); such a table must not be writable.</summary>
public interface IRowPolicyDependencyIndex
{
    ValueTask<bool> IsPolicyDependencyAsync(TableIdentifier table, CancellationToken ct = default);
}
