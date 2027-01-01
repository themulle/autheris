namespace Autheris.Application.DataSources.Relations;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Issue #75: Stable error codes for governed cross-data-source relation resolution.
/// </summary>
public static class CrossSourceRelationErrorCodes
{
    public const string CrossSourceRelationNotEnabled = "CROSS_SOURCE_RELATION_NOT_ENABLED";
    public const string CrossSourceRelationKeyNotClear = "CROSS_SOURCE_RELATION_KEY_NOT_CLEAR";
    public const string RelationKeyMasked = "RELATION_KEY_MASKED";
    public const string CrossSourceKeyMasked = "CROSS_SOURCE_KEY_MASKED";
    public const string CrossSourceSortNotSupported = "CROSS_SOURCE_SORT_NOT_SUPPORTED";
    public const string CrossSourceRelationArgumentNotSupported = "CROSS_SOURCE_RELATION_ARGUMENT_NOT_SUPPORTED";

    /// <summary>
    /// The client text of a cross-source relation code. The exception message names relations, join keys and the tables of both
    /// sides (some of which the caller may not see), so it stays in the server log; every channel answers this text instead.
    /// </summary>
    public static string FixedMessage(string? code) => code switch
    {
        CrossSourceRelationNotEnabled => "Relations across data sources are not enabled for this request.",
        CrossSourceRelationKeyNotClear => "The relation cannot be resolved: its join key is not readable in clear text for the current caller.",
        RelationKeyMasked => "The relation cannot be resolved: its join key is masked for the current caller.",
        CrossSourceKeyMasked => "The relation across data sources cannot be resolved: its join key is masked for the current caller.",
        CrossSourceSortNotSupported => "Sorting by a relation across data sources is not supported.",
        CrossSourceRelationArgumentNotSupported => "A relation across data sources does not support filtering, ordering or nested relations on its target.",
        _ => "The relation cannot be resolved."
    };
}

/// <summary>
/// Issue #75: Exception raised when a cross-source relation violates governance or execution bounds.
/// </summary>
public sealed class CrossSourceRelationException : GatewaySecurityException
{
    public CrossSourceRelationException(string errorCode, string message, Exception? innerException = null)
        : base(message, errorCode, innerException)
    {
    }
}

/// <summary>
/// Options controlling batched key lookup and filter pushdown bounds across data sources (#75).
/// </summary>
public sealed record CrossSourceRelationOptions
{
    /// <summary>Maximum number of distinct join keys per <c>WHERE key IN (...)</c> batch query on the target source.</summary>
    public int MaxBatchSize { get; init; } = 500;

    /// <summary>Maximum total nested rows materialized across all batches in a single relation resolution.</summary>
    public int MaxNestedRows { get; init; } = 5000;

    /// <summary>Cost weight charged per executed target batch query.</summary>
    public double CostPerBatch { get; init; } = 2.0;

    /// <summary>Cost weight charged per materialized target row.</summary>
    public double CostPerRow { get; init; } = 0.05;
}

/// <summary>
/// Request to resolve a <see cref="TableRelation"/> across data sources for a page of parent rows (#75).
/// </summary>
public sealed record CrossSourceRelationRequest(
    TableRelation Relation,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> ParentRows,
    ClaimsPrincipal User,
    IReadOnlyList<string>? SelectColumns = null,
    IReadOnlyList<string>? SortByTargetColumns = null,
    int? PerParentLimit = null,
    string? ClientIp = null,
    TableAccessDecision? ParentDecision = null,
    IReadOnlyDictionary<string, object?>? OperationArguments = null);

/// <summary>
/// Result of resolving a cross-source relation for a page of parent rows (#75).
/// </summary>
public sealed record CrossSourceRelationResult(
    TableRelation Relation,
    IReadOnlyList<IReadOnlyDictionary<string, object?>?> ManyToOneByParentIndex,
    IReadOnlyList<IReadOnlyList<IReadOnlyDictionary<string, object?>>> OneToManyByParentIndex,
    int BatchesExecuted,
    int TargetRowsMaterialized,
    double QueryCost);

/// <summary>
/// VF-02: one governed key read of a cross-source relation. Every column name is checked against <see cref="Target"/> by the reader;
/// <see cref="UserSid"/> initializes the database session.
/// </summary>
public sealed record CrossSourceKeyReadRequest(
    TableMetadata Target,
    IReadOnlyList<string> JoinKeyColumns,
    IReadOnlyList<string> ProjectedColumns,
    IReadOnlyList<CompositeKey> Keys,
    string? UserSid)
{
    public Autheris.Domain.Interfaces.IRowPolicy? RowPolicy { get; init; }

    /// <summary>
    /// Asks only whether the source accepts the columns: the statement has a constant false condition, so the source checks the names and reads
    /// nothing. <see cref="Keys"/> is not used.
    /// </summary>
    public bool ColumnsOnly { get; init; }
}
