namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Issue #79: Diagnostic codes returned by static query analysis.
/// </summary>
public static class QueryDiagnosticCodes
{
    public const string SyntaxError = "SYNTAX_ERROR";
    public const string UnknownTable = "UNKNOWN_TABLE";
    public const string UnknownColumn = "UNKNOWN_COLUMN";
    public const string MaskedColumnInFilter = "MASKED_COLUMN_IN_FILTER";
    public const string ReferencedTablesMismatch = "REFERENCED_TABLES_MISMATCH";
    public const string QueryTooComplex = "QUERY_TOO_COMPLEX";

    /// <summary>Informational: the analysis target is another principal whose token scopes are unknown (issue #127).</summary>
    public const string TargetScopesUnknown = "TARGET_SCOPES_UNKNOWN";
}

/// <summary>
/// Issue #79: Configuration options for static query cost estimation and mandatory virtual filter checks.
/// </summary>
public sealed class QueryAnalysisOptions
{
    /// <summary>Maximum estimated query cost permitted before static analysis flags the query as over-budget.</summary>
    public int MaxAllowedCost { get; init; } = 500;

    /// <summary>Cost weight added per requested field in static query analysis.</summary>
    public int CostPerRequestedField { get; init; } = 5;

    /// <summary>Cost weight added per table join in static query analysis.</summary>
    public int CostPerJoin { get; init; } = 25;

    /// <summary>Cost weight added per level of subquery nesting in static query analysis.</summary>
    public int CostPerSubqueryDepth { get; init; } = 30;

    /// <summary>Cost penalty added when a query performs an unbounded table scan without a predicate or limit.</summary>
    public int UnboundedScanPenalty { get; init; } = 50;

    /// <summary>
    /// Optional map of dataset name (<c>domain.schema.table</c> or <c>table</c>) to mandatory virtual filter column names
    /// that must be supplied by the query (unless the target principal is exempt).
    /// </summary>
    public Dictionary<string, IReadOnlyList<string>> MandatoryVirtualFilters { get; init; } =
        new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Issue #79: A single item in a query analysis batch: a GraphQL query (with optional variables),
/// a SQL query, a declared <see cref="SqlEndpointDefinition"/>, or a declared <see cref="ProcedureDefinition"/>.
/// </summary>
public sealed record QueryAnalysisItem(
    string? GraphQlQuery = null,
    IReadOnlyDictionary<string, object?>? Variables = null,
    string? SqlQuery = null,
    string? DataSource = null,
    SqlEndpointDefinition? SqlEndpoint = null,
    ProcedureDefinition? StoredProcedure = null,
    string? ProcedureSqlBody = null,
    string? Name = null,
    long? PageSize = null,
    long? PageOffset = null,
    string? MaskedAggregates = null)
{
    public static QueryAnalysisItem FromGraphQl(
        string query,
        IReadOnlyDictionary<string, object?>? variables = null,
        string? name = null) =>
        new(GraphQlQuery: query, Variables: variables, Name: name);

    public static QueryAnalysisItem FromSql(
        string sql,
        string? dataSource = null,
        string? name = null,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates = TrinoSqlEngine.MaskedAggregateMode.Refuse) =>
        new(SqlQuery: sql, DataSource: dataSource, Name: name,
            MaskedAggregates: maskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Null ? Autheris.Application.Sql.MaskedAggregatesOption.NullValue : null);

    /// <summary>
    /// The mode of <see cref="MaskedAggregates"/> (the request option of <c>POST /api/v1/sql</c>). The surfaces refuse another value before the
    /// analysis; here it is an error, never a default.
    /// </summary>
    internal TrinoSqlEngine.MaskedAggregateMode MaskedAggregateMode =>
        Autheris.Application.Sql.MaskedAggregatesOption.TryParse(MaskedAggregates, out var mode)
            ? mode
            : throw new InvalidOperationException(Autheris.Application.Sql.MaskedAggregatesOption.InvalidMessage);

    public static QueryAnalysisItem FromSqlEndpoint(
        SqlEndpointDefinition endpoint,
        string? name = null) =>
        new(SqlEndpoint: endpoint, Name: name ?? endpoint.Name);

    public static QueryAnalysisItem FromProcedure(
        ProcedureDefinition procedure,
        string? procedureSqlBody = null,
        string? name = null) =>
        new(StoredProcedure: procedure, ProcedureSqlBody: procedureSqlBody, Name: name ?? procedure.Name);
}

/// <summary>
/// Issue #79: A static validation diagnostic produced during query analysis.
/// </summary>
public sealed record QueryValidationDiagnostic(
    string Code,
    string Message,
    string? QueryName = null,
    string? Dataset = null,
    string? Column = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    QueryDiagnosticLocation? Location = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Function = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Construct = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Hint = null,
    bool BlocksExecution = false);

/// <summary>Line and column (1-based) of a statement diagnostic, as execution reports them.</summary>
public sealed record QueryDiagnosticLocation(int Line, int Column);

/// <summary>
/// Issue #79: An output column projected by one or more analyzed queries, with its catalog type and effective access level.
/// </summary>
public sealed record AnalyzedOutputColumn(
    string Dataset,
    string Column,
    string DataType,
    ColumnAccessLevel EffectiveAccessLevel)
{
    public bool IsMasked => EffectiveAccessLevel == ColumnAccessLevel.Mask;
}

/// <summary>A column that the caller gets masked, for every row or for some.</summary>
public sealed record QueryMaskedColumn(string Dataset, string Column);

/// <summary>
/// Issue #79: A deprecated field referenced by an analyzed query.
/// </summary>
public sealed record DeprecatedFieldReference(
    string Dataset,
    string Column,
    DateTimeOffset DeprecatedSince,
    DateTimeOffset SunsetDate,
    string? ReplacementField = null,
    string? Reason = null);

/// <summary>
/// Issue #79: Static query complexity/cost estimate compared against the gateway budget.
/// </summary>
public sealed record QueryCostEstimate(
    int EstimatedCost,
    int MaxAllowedCost,
    bool IsWithinCostLimit,
    IReadOnlyDictionary<string, int>? RootFieldCosts = null,
    int? EstimatedRows = null,
    int? RowsPerRequest = null,
    int? Requests = null,
    double? SecondsAtCurrentBucket = null,
    IReadOnlyList<QueryStatementCost>? Statements = null);

/// <summary>
/// The cost of one SQL statement of the batch, priced and admitted exactly as execution does it.
/// <see cref="PagingUnavailable"/> is a fixed vocabulary (<c>federated</c>, <c>statement_has_limit</c>, <c>order_by_required</c>, <c>unsupported</c>);
/// it is set when a page was requested but cannot be applied to the statement.
/// </summary>
public sealed record QueryStatementCost(
    string QueryName,
    int EstimatedCost,
    int MaxAllowedCost,
    bool IsWithinCostLimit,
    bool Paged,
    string? PagingUnavailable = null);

/// <summary>
/// Issue #79: Output 1 of static query analysis — validation report (syntax, schema, output columns, filter flags, cost, deprecations).
/// Never exposes row-filter SQL predicates or hidden table names.
/// </summary>
public sealed record QueryValidationReport(
    bool IsValid,
    IReadOnlyList<QueryValidationDiagnostic> Diagnostics,
    IReadOnlyList<AnalyzedOutputColumn> OutputColumns,
    bool HasRowFilters,
    bool HasMandatoryVirtualFilters,
    QueryCostEstimate CostEstimate,
    IReadOnlyList<DeprecatedFieldReference> DeprecatedFields,
    IReadOnlyDictionary<string, IReadOnlyList<string>>? PopulatedReferencedTables = null,
    IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? IndexHints = null)
{
    /// <summary>
    /// The columns the principal gets masked: output columns, and columns that a common table expression or a subquery of a SQL statement selects,
    /// which can reach the output under another name. Null when there is none.
    /// </summary>
    public IReadOnlyList<QueryMaskedColumn>? MaskedColumns { get; init; }

    public int EstimatedCost => CostEstimate.EstimatedCost;
    public int MaxAllowedCost => CostEstimate.MaxAllowedCost;
    public bool IsWithinCostLimit => CostEstimate.IsWithinCostLimit;
    public int? RowsPerRequest => CostEstimate.RowsPerRequest;
    public int? Requests => CostEstimate.Requests;
    public double? SecondsAtCurrentBucket => CostEstimate.SecondsAtCurrentBucket;
    public IReadOnlyDictionary<string, IReadOnlyList<string>> EffectivePopulatedReferencedTables =>
        PopulatedReferencedTables ?? new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// Issue #79: A missing table consent or a masked column for which a cleartext exception can be requested.
/// </summary>
public sealed record RequestableConsentItem(
    string Dataset,
    string? Column,
    string RequestedLevel,
    string SuggestedPurpose)
{
    /// <summary>False when the execution accepts the statement without the grant: it then returns the column masked.</summary>
    public bool IsRequired { get; init; } = true;
}

/// <summary>
/// Issue #79: Output 2 of static query analysis — access requirements report.
/// A dataset hidden from the principal is answered exactly like a name that does not exist (an <c>UNKNOWN_TABLE</c> diagnostic), so
/// <see cref="HiddenMissingDatasetsCount"/> is always 0 and <see cref="HiddenDatasetsHint"/> always null; both stay for contract stability.
/// </summary>
public sealed record QueryAccessRequirementsReport(
    IReadOnlyList<RequestableConsentItem> MissingConsents,
    bool IsBlockedByMandatoryFilter,
    int HiddenMissingDatasetsCount = 0,
    string? HiddenDatasetsHint = null)
{
    /// <summary>Whether the statement executes as it is. Columns that it returns masked do not stand against that.</summary>
    public bool IsFullyAuthorized =>
        !MissingConsents.Any(static m => m.IsRequired) &&
        HiddenMissingDatasetsCount == 0 &&
        !IsBlockedByMandatoryFilter;

    public IReadOnlyList<RequestableConsentItem> MissingTableGrants =>
        MissingConsents.Where(m => m.Column == null).ToList();

    public IReadOnlyList<RequestableConsentItem> MaskedColumnExceptions =>
        MissingConsents.Where(m => m.Column != null).ToList();
}

/// <summary>
/// Issue #122 / #123 / #124 / #132: Query federation, predicate pushdown, dynamic key-sets and co-located group analysis.
/// </summary>
/// <param name="Tables">The tables read on their own.</param>
/// <param name="KeySetPushdowns">The tables read by the keys of another one.</param>
/// <param name="Subtrees">Always absent: joins run in the gateway. The member stays for clients that read it.</param>
/// <param name="CoLocatedGroups">The co-located groups.</param>
public sealed record QueryFederationAnalysis(
    IReadOnlyList<AnalyzedFederatedTable> Tables,
    IReadOnlyList<AnalyzedKeySetPushdown>? KeySetPushdowns = null,
    IReadOnlyList<AnalyzedSubtree>? Subtrees = null,
    IReadOnlyList<CoLocatedGroupPlan>? CoLocatedGroups = null);

public sealed record AnalyzedKeySetPushdown(
    string DrivingTable,
    string DrivenTable,
    string TargetColumn,
    int? PushedKeyCount = null,
    int? EstimatedBatches = null);

/// <summary>
/// Issue #132: Co-located SQL Server group plan in query analysis.
/// </summary>
public sealed record CoLocatedGroupPlan(
    string GroupName,
    IReadOnlyList<string> Databases,
    IReadOnlyList<string> MemberTables,
    bool SingleStatementExecuted);

/// <summary>
/// A join that runs at its source as a part of a federated statement. No statement has one.
/// </summary>
public sealed record AnalyzedSubtree(
    string SubtreeId,
    string SourceName,
    IReadOnlyList<string> MemberTables,
    string GeneratedSql,
    IReadOnlyList<string> ProjectedColumns);

public sealed record AnalyzedFederatedTable(
    string Table,
    string DataSource,
    bool PushdownApplied,
    IReadOnlyList<AnalyzedPushedPredicate> PushedPredicates,
    IReadOnlyList<AnalyzedResidualPredicate> ResidualPredicates);

public sealed record AnalyzedPushedPredicate(string Column, string Operator);
public sealed record AnalyzedResidualPredicate(string Column, string Reason);

/// <summary>
/// Issue #175B: Active gateway governance ceilings surfaced in query analysis.
/// </summary>
public sealed record ActiveSystemCaps(
    int MaxAllowedComplexity,
    int MaxResponseRows,
    int MaxAllowedOffset,
    int MaxNestingDepth,
    int MaxAggregateRowBudget);

/// <summary>
/// Issue #175B: Caller quota and token bucket runtime state surfaced in query analysis.
/// </summary>
public sealed record CallerQuotaSummary(
    string ClientTier,
    CallerBucketState? BucketState,
    ActiveSystemCaps SystemCaps)
{
    [System.Text.Json.Serialization.JsonPropertyName("callerBucket")]
    public CallerBucketState? CallerBucket => BucketState;
}

/// <summary>
/// Issue #79 &amp; #175B: Combined result of zero-read static query analysis.
/// </summary>
public sealed record QueryAnalysisResult(
    QueryValidationReport ValidationReport,
    QueryAccessRequirementsReport AccessRequirements,
    int SourceDatabaseReadsExecuted = 0,
    QueryFederationAnalysis? Federation = null,
    CallerQuotaSummary? CallerQuota = null);

/// <summary>
/// Issue #79: Request to submit a bundled multi-table consent request derived from an access requirements report.
/// </summary>
public sealed record BundledConsentRequest(
    IReadOnlyList<RequestableConsentItem> Items,
    string Purpose,
    string? ConsumerReference = null,
    DateTimeOffset? RequestedUntilUtc = null);

/// <summary>
/// Issue #79: One per-Data-Owner consent approval ticket created by <see cref="BundledConsentRequestService"/>.
/// </summary>
public sealed record OwnerConsentTicket(
    Guid TicketId,
    string DataOwnerKey,
    string? DataOwnerDisplay,
    IReadOnlyList<string> Datasets,
    IReadOnlyList<RequestableConsentItem> Items,
    string? ConsumerReference,
    string Status,
    IReadOnlyList<Guid> UnderlyingConsentRequestIds);

/// <summary>
/// Issue #79: Result of submitting a bundled multi-table consent request split by Data Owner.
/// </summary>
public sealed record BundledConsentRequestResult(
    IReadOnlyList<OwnerConsentTicket> Tickets,
    string? ConsumerReference);

/// <summary>
/// Issue #79: Aggregate grant gap count for a single dataset across a group of principals (never exposes individual identities).
/// </summary>
public sealed record DatasetGrantGapSummary(
    string Dataset,
    int MembersMissingGrantCount,
    int TotalMembersEvaluated);
