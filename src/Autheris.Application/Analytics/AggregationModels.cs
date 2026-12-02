namespace Autheris.Application.Analytics;

using System;
using Autheris.Application.Sql.Tree;
using System.Collections.Generic;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Supported SQL/GraphQL aggregate functions for governed aggregation (#28).
/// </summary>
public enum AggregateFunction
{
    Count = 0,
    Sum = 1,
    Avg = 2,
    Min = 3,
    Max = 4,
    CountDistinct = 5
}

/// <summary>
/// Single aggregate projection requested on a table column (or <c>COUNT(*)</c> when <see cref="Column"/> is null).
/// </summary>
public sealed record AggregateSelection(
    AggregateFunction Function,
    string? Column = null,
    string? Alias = null)
{
    public string EffectiveAlias =>
        !string.IsNullOrWhiteSpace(Alias)
            ? Alias!
            : Column is null
                ? "count"
                : $"{Function.ToString().ToLowerInvariant()}_{Column}";
}

/// <summary>
/// Supported intervals for date/time bucketing in pushdown aggregations (Issue #112 Addendum).
/// </summary>
public enum TimeBucketInterval
{
    Hour = 0,
    Day = 1,
    Week = 2,
    Month = 3,
    Quarter = 4,
    Year = 5
}

/// <summary>
/// Specification for grouping aggregate queries by truncated date/time buckets with time-zone awareness (Issue #112 Addendum).
/// </summary>
public sealed record TimeBucketSpecification(
    string Column,
    TimeBucketInterval Interval,
    string TimeZone = "UTC");

/// <summary>
/// Transport-neutral governed aggregation request (#28, #37).
/// </summary>
public sealed record AggregationQuery(
    TableIdentifier Table,
    IReadOnlyList<string>? GroupBy = null,
    IReadOnlyList<AggregateSelection>? Aggregates = null,
    TableFilterClause? Where = null,
    IReadOnlyList<TableOrderBy>? OrderBy = null,
    int? Limit = null,
    int? MinGroupSizeOverride = null,
    SmallGroupStrategy? SmallGroupStrategyOverride = null,
    string? Transport = null,
    bool BypassTableConsent = false,
    TableAccessDecision? PreEvaluatedDecision = null,
    IReadOnlyList<TimeBucketSpecification>? TimeBuckets = null)
{
    /// <summary>
    /// Pre-resolved minimum group size from the semantic query layer, ensuring consistent enforcement across all semantic backends.
    /// Internal to <c>Autheris.Application</c> so external callers cannot override the policy floor.
    /// </summary>
    internal EffectiveMinGroupSize? SemanticResolvedMinGroupSize { get; init; }
}

/// <summary>
/// A single aggregated bucket (or grand total row) after minimum group size enforcement (#28, #37).
/// </summary>
public sealed record AggregationGroupRow(
    IReadOnlyDictionary<string, object?> GroupKey,
    long Count,
    IReadOnlyDictionary<string, object?> Aggregates,
    bool IsMergedOther = false)
{
    public IReadOnlyDictionary<string, object?> Group => GroupKey;
    public IReadOnlyDictionary<string, object?> Values => Aggregates;
    public IReadOnlyDictionary<string, object?> Sum { get; init; } = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, object?> Avg { get; init; } = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, object?> Min { get; init; } = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, object?> Max { get; init; } = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Source that determined the effective minimum group size for a query (#448).
/// </summary>
public enum MinGroupSizeSource
{
    Default = 0,
    Operator = 1,
    Catalog = 2,
    Request = 3
}

/// <summary>
/// Operator-level floor configuration for minimum group size resolution (#448).
/// </summary>
public readonly record struct OperatorFloor(int Value, bool IsExplicit = false)
{
    public static implicit operator OperatorFloor(int value) => new(value, false);
}

/// <summary>
/// Resolved minimum group size value and the source that determined it (#448).
/// </summary>
public readonly record struct EffectiveMinGroupSize(int Value, MinGroupSizeSource Source);

/// <summary>
/// Privacy and execution metadata accompanying an <see cref="AggregationResult"/> (#37).
/// </summary>
public sealed record AggregationMetadata(
    int MinimumGroupSize,
    SmallGroupStrategy Strategy,
    bool Suppressed,
    int SuppressedGroupsCount,
    long SuppressedRowsCount,
    bool MergedIntoOther,
    bool Truncated,
    MinGroupSizeSource MinimumGroupSizeSource = MinGroupSizeSource.Default);

/// <summary>
/// Governed aggregation result with groups, differencing-safe totals, and privacy metadata (#28, #37).
/// </summary>
public sealed record AggregationResult(
    TableIdentifier Table,
    IReadOnlyList<AggregationGroupRow> Groups,
    AggregationGroupRow? Totals,
    AggregationMetadata Metadata)
{
    /// <summary>Catalog table, path and fixed-text row-filter facts of the decision that allowed this aggregation.</summary>
    public DatasetAccessFacts? AccessFacts { get; init; }

    /// <summary>True when <see cref="SuppressedGroupsCount"/> carries the real count (Privacy.ExposeSuppressedGroupsCount); false means it is a placeholder 0.</summary>
    public bool SuppressedCountsExposed { get; init; }

    public bool Suppressed => Metadata.Suppressed;
    public int SuppressedGroupsCount => Metadata.SuppressedGroupsCount;
    public long SuppressedRowsCount => Metadata.SuppressedRowsCount;
    public int MinimumGroupSize => Metadata.MinimumGroupSize;
    public bool MergedIntoOther => Metadata.MergedIntoOther;
    public bool Truncated => Metadata.Truncated;
}

/// <summary>
/// Thrown when a caller attempts to group by or aggregate a column that is masked for their principal (#28).
/// </summary>
public sealed class MaskedAggregationException : GatewaySecurityException
{
    public const string ErrorCodeConst = "AGGREGATION_ON_MASKED_COLUMN";
    public const string FixedMessage = "The requested column is masked and cannot be used in an aggregation query.";
    public string ColumnName { get; }

    public MaskedAggregationException(string columnName, string? message = null)
        : base(
            message ?? FixedMessage,
            ErrorCodeConst)
    {
        ColumnName = columnName;
    }
}

/// <summary>
/// Thrown when a column used in <c>groupBy</c>, an aggregate argument, <c>where</c> or <c>orderBy</c> is unknown or denied for the caller
/// (<c>AGGREGATION_COLUMN_UNAVAILABLE</c>). Unknown and denied columns are deliberately indistinguishable (type, code, message, audit text),
/// and the message never carries the requested name, so the error cannot be used as an existence oracle for columns the caller may not read.
/// </summary>
public sealed class AggregationColumnUnavailableException : GatewaySecurityException
{
    public const string ErrorCodeConst = "AGGREGATION_COLUMN_UNAVAILABLE";
    public const string FixedMessage = "The requested column is not available for aggregation.";

    public AggregationColumnUnavailableException()
        : base(FixedMessage, ErrorCodeConst)
    {
    }
}

/// <summary>
/// MISC-09: thrown when <c>RestrictNegatedFilters</c> rejects a WHERE predicate that negates or isolates a non-grouping column
/// (<c>AGG_NEGATED_FILTER_REJECTED</c>, 400).
/// </summary>
public sealed class AggregationFilterRejectedException : GatewaySecurityException
{
    public const string ErrorCodeConst = "AGG_NEGATED_FILTER_REJECTED";
    public const string FixedMessage = "The aggregation filter is rejected by the privacy policy.";

    public AggregationFilterRejectedException()
        : base(FixedMessage, ErrorCodeConst)
    {
    }
}

/// <summary>
/// #389: the differential-privacy policy refuses the aggregate (MIN/MAX under noise, a repeated function/column pair, missing or invalid
/// measure bounds). One code and one fixed message for every cause; the exception carries no column, alias or bounds data (400).
/// </summary>
public sealed class AggregationPrivacyRestrictedException : GatewayInvalidQueryException
{
    public const string ErrorCodeConst = AggregationErrorCodes.PrivacyRestricted;
    public const string FixedMessage = "The requested aggregate is not available under the privacy policy.";

    public AggregationPrivacyRestrictedException()
        : base(FixedMessage, ErrorCodeConst)
    {
    }
}

/// <summary>
/// #450: time bucketing is not supported for this column (data type not temporal, non-UTC zone on Databricks/Oracle, etc.).
/// </summary>
public sealed class AggregationTimeBucketUnsupportedException : GatewayInvalidQueryException
{
    public const string ErrorCodeConst = AggregationErrorCodes.TimeBucketUnsupported;
    public const string FixedMessage = "Time bucketing is not supported for this column.";

    public AggregationTimeBucketUnsupportedException()
        : base(FixedMessage, ErrorCodeConst)
    {
    }
}

/// <summary>
/// Thrown when an aggregation would have to read at least the in-memory row cap: the aggregate over a truncated prefix would be wrong,
/// so the call fails closed (<c>AGGREGATION_ROW_CAP_EXCEEDED</c>) instead of returning a silently truncated result.
/// </summary>
public sealed class AggregationRowCapExceededException : GatewaySecurityException
{
    public const string ErrorCodeConst = "AGGREGATION_ROW_CAP_EXCEEDED";
    public const string FixedMessage = "The aggregation covers more rows than the governed in-memory aggregation limit allows; narrow the filter.";

    public AggregationRowCapExceededException()
        : base(FixedMessage, ErrorCodeConst)
    {
    }
}

/// <summary>
/// #405: the refusal of a group key whose type cannot be grouped. <see cref="Exception.Message"/> and the reason are exactly those of the
/// pre-#405 refusal, so every mapping site answers identically. <see cref="Family"/> is audit-only (I405-SC-02/-04): it is never part of the
/// message, the response or a log line, and no constructor takes a type text or column name.
/// </summary>
public sealed class AggregationGroupKeyNotSupportedException : TrinoSqlEngine.SqlCompileNotSupportedException
{
    public Autheris.Application.DataSources.Services.GroupKeyTypeFamily Family { get; }

    public AggregationGroupKeyNotSupportedException(Autheris.Application.DataSources.Services.GroupKeyTypeFamily family)
        : base(TrinoSqlEngine.SqlCompileNotSupportedReason.Construct, "aggregation group key type")
    {
        Family = family;
    }
}
