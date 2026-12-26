namespace Autheris.Application.Sql.Interfaces;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;

/// <summary>
/// Transport names carried in <see cref="GovernedSqlQueryRequest.Transport"/>. Cross-source (federated) execution is only
/// allowed for transports listed in WebSql.CrossSource.AllowedTransports (default: WebSql, Trino; never Olap); every other
/// transport must be opted in explicitly.
/// </summary>
public static class SqlTransports
{
    public const string WebSql = "WebSql";
    public const string Trino = "Trino";
    public const string Rest = "Rest";
    public const string Mcp = "Mcp";

    /// <summary>Stage 1 of a data product, run as the product definer; never listed in the cross-source allowed transports, never settable by a client.</summary>
    public const string ProductLoad = "ProductLoad";
    public const string ArrowExport = "ArrowExport";
    public const string SqlEndpoints = "SqlEndpoints";
    public const string AsyncJob = "AsyncJob";

    /// <summary>The in-memory DuckDB OLAP endpoint (<c>POST /api/v1/olap/query</c>). Never part of the default allowed list.</summary>
    public const string Olap = "Olap";

    /// <summary>The Parquet export route; metered like WebSQL client SQL.</summary>
    public const string Parquet = "Parquet";

    /// <summary>
    /// Fail-closed: every value except the listed server-stamped transports (null, empty, unknown, WebSql, Trino, Mcp, Parquet)
    /// is metered by the statement cost gate of the executor. Rest (planned, bounded table reads) and SqlEndpoints (operator-declared
    /// statements) carry no client SQL and stay outside the cost bucket by policy. ArrowExport (client <c>sql</c>), AsyncJob and Olap meter client SQL at their ingress with
    /// <see cref="Autheris.Application.Sql.Cost.ClientSqlCostMeter"/>, so the executor does not charge them a second time.
    /// ProductLoad stays metered here; only the definer entry point <c>IProductDefinerExecutor.ExecuteAsync(ProductDefiner, ...)</c> bypasses the gate, by definer identity, never by transport string.
    /// </summary>
    public static bool IsCostMetered(string? transport) =>
        IngressChannels.MeteringOf(transport) == ChannelMetering.Executor;

    /// <summary>
    /// Issue #447: the federation transport name of a server-stamped ingress;<c>null</c> for an unset ingress.
    /// GraphQL and OData read through the planner like REST, so they are judged as <see cref="Rest"/>. Derived from <see cref="IngressChannels"/> (#1860).
    /// </summary>
    public static string? ForIngress(Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress) =>
        IngressChannels.FromIngress(ingress) is { } channel ? IngressChannels.Info(channel).FederationTransport : null;

    /// <summary>
    /// Every transport name that may be configured; <c>WebSql:CrossSource:AllowedTransports</c> entries are validated against it at start-up.
    /// Derived from <see cref="IngressChannels"/> (#1860), so a new channel cannot be missing here. <see cref="ProductLoad"/> is never listable.
    /// </summary>
    public static IReadOnlyList<string> All { get; } = IngressChannels.AllowListableTransportNames();
}

/// <summary>
/// Transports wired to governed write grant enforcement. Non-listed transports must reject DML fail-closed.
/// </summary>
public static class DmlTransports
{
    public static System.Collections.Frozen.FrozenSet<string> Allowed { get; } =
        System.Collections.Frozen.FrozenSet.ToFrozenSet([SqlTransports.WebSql], StringComparer.OrdinalIgnoreCase);

    public static bool IsAllowed(string? transport) =>
        !string.IsNullOrWhiteSpace(transport) && Allowed.Contains(transport);
}

/// <param name="PlannedTableRead">
/// True only for a table read whose SQL the gateway planned itself (OData, GraphQL, MCP, connectors). Such a read is not
/// client SQL and is therefore not gated by <c>WebSql:Enabled</c>; it still runs through the full governed pipeline.
/// Never set from client input.
/// </param>
public sealed record SqlPageWindow(long Offset, int Size, int Number);
public sealed record GovernedSqlPageResponse(int Number, long Offset, int Size);
public sealed record GovernedSqlPageOutcome(
    GovernedSqlPageResponse? Page,
    string? NextToken,
    string? PagingUnavailable,
    Func<int, string?>? ResumeAfter = null);

public sealed record GovernedSqlQueryRequest(
    string Sql,
    IReadOnlyDictionary<string, object?>? Parameters = null,
    string? DataSourceName = null,
    SqlRowLimit? RowLimit = null,
    string? Transport = null,
    bool PlannedTableRead = false,
    int? TimeoutSeconds = null,
    SqlPageWindow? Page = null,
    string? NextToken = null,
    Action<GovernedSqlPageOutcome>? OnPageOutcome = null,
    Action<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>>? OnIndexHints = null,
    bool ReadOnlyRequired = false)
{
    /// <summary>
    /// Issue #280: parameters whose names the gateway generated for a planned read (internal; never from client input). The setter is
    /// internal to <c>Autheris.Application</c>, so client-facing assemblies cannot set it and JSON binding never reaches it.
    /// </summary>
    internal IReadOnlyDictionary<string, object?>? GatewayParameters { get; init; }

    /// <summary>
    /// Issue #1860: the typed ingress channel, stamped by server code (internal; never from client input). Null derives the channel from
    /// <see cref="Transport"/> (<see cref="IngressChannels.Of"/>); a stamped channel must carry the same federation name as <see cref="Transport"/>.
    /// It decides the transport the decision point sees and the channel recorded in the query audit.
    /// </summary>
    internal IngressChannel? Channel { get; init; }

    /// <summary>
    /// True only for a read whose text the gateway composed from a fixed statement and a validated structured view (internal; never from
    /// client input). It admits <see cref="GatewayParameters"/> without being a planned table read: the statement stays client SQL for
    /// the quota, cost and audit paths.
    /// </summary>
    internal bool StructuredViewRead { get; init; }

    /// <summary>
    /// True when the planner composed this read from a table or data product query that entered through GraphQL (internal; never from
    /// client input). It lets the read pass the data product exemption of the federated transport gate while <see cref="Transport"/>
    /// keeps the name the quota, cost and audit paths see.
    /// </summary>
    internal bool PlannerComposedRead { get; init; }

    /// <summary>
    /// Pre-evaluated PDP access decisions for gateway-planned semantic queries (including metric-scoped or semantic-object consents).
    /// Internal to <c>Autheris.Application</c>; honored only when <see cref="PlannedTableRead"/> is true and every decision carries PDP provenance.
    /// </summary>
    internal IReadOnlyDictionary<Autheris.Domain.Common.TableIdentifier, Autheris.Domain.Interfaces.TableAccessDecision>? PlannedTableDecisions { get; init; }

    /// <summary>
    /// Optional minimum group size override resolved by a gateway-planned semantic query (internal; never from client input).
    /// </summary>
    internal int? PlannedMinGroupSize { get; init; }

    /// <summary>
    /// True when the gateway-planned semantic query selects the group count itself and suppresses small groups together with a complementary
    /// one. The metric view read then returns the small groups to it instead of dropping them, but only while
    /// <see cref="PlannedMinGroupSize"/> is not below the size the metric view requires.
    /// </summary>
    internal bool PlannedSmallGroupsReturned { get; init; }

    /// <summary>
    /// True only when a gateway-planned semantic query already verified caller row-level read access across all
    /// underlying non-personal tables and the target metric view carries no personal data or stricter catalog threshold.
    /// </summary>
    internal bool PlannedMetricViewRowReadEquivalent { get; init; }

    /// <summary>
    /// What happens to a select item that aggregates a masked column: refuse the statement (default) or return the item as a typed NULL. It is
    /// part of the page token, the step-up payload and the audit record.
    /// </summary>
    public TrinoSqlEngine.MaskedAggregateMode MaskedAggregates { get; init; }

    /// <summary>Optional HitL step-up approval ticket supplied by an HTTP ingress surface (#1458).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? StepUpTicketId { get; init; }

    /// <summary>The session of a Trino client: defaults of the metadata statements and the client name for the audit. Null on every other channel.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public TrinoSession? TrinoSession { get; init; }

    /// <summary>
    /// The form the result is delivered in (for example <c>parquet</c> or <c>materialization</c>); null is the plain row result. It is part of
    /// the step-up binding because the forms have different row limits.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? StepUpOutputKind { get; init; }

    /// <summary>
    /// The canonical step-up payload of this statement: text, client and gateway parameters, data source, transport and output kind (and the
    /// row limit of a job).
    /// Every surface that enforces step-up for a SQL statement uses it, so an approval covers exactly this statement and its output.
    /// </summary>
    public string StepUpPayload() =>
        Autheris.Application.Security.HitLStepUpOperationPayload.ForSql(
            Sql, Parameters, GatewayParameters, DataSourceName, Transport, StepUpOutputKind,
            string.Equals(Transport, SqlTransports.AsyncJob, StringComparison.Ordinal) ? RowLimit?.DefaultMaxRows : null,
            maskedAggregatesAsNull: MaskedAggregates == TrinoSqlEngine.MaskedAggregateMode.Null);

    /// <summary>
    /// Binds the request scope to this statement, so every execution of the request (the page and the count query of a structured view
    /// included) shares one approval. A statement whose parameters cannot be canonicalised is not bound here: it fails closed when a
    /// step-up table is read, and runs as before otherwise.
    /// </summary>
    public void BindStepUpOperation(Autheris.Application.Security.IHitLStepUpTicketContext? ticketContext)
    {
        if (ticketContext is null)
        {
            return;
        }

        string payload;
        try
        {
            payload = StepUpPayload();
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return;
        }

        ticketContext.BindOperation(Autheris.Application.Security.HitLStepUpEnforcer.SqlSurface, payload);
    }

    /// <summary>The name a set <see cref="MaskedAggregates"/> is bound under in a page token.</summary>
    internal const string MaskedAggregatesTokenKey = "__maskedAggregates";

    /// <summary>
    /// The parameters a page token binds: the client parameters plus the gateway-owned view values, so a token never continues a page
    /// under a different filter value. A set <see cref="MaskedAggregates"/> is bound under a name no client parameter can have; without it
    /// the bound values are the ones of earlier tokens.
    /// </summary>
    internal IReadOnlyDictionary<string, object?>? TokenBoundParameters
    {
        get
        {
            bool bindsMode = MaskedAggregates != TrinoSqlEngine.MaskedAggregateMode.Refuse;
            if (GatewayParameters is not { Count: > 0 } && !bindsMode)
            {
                return Parameters;
            }

            var merged = new Dictionary<string, object?>(Parameters ?? new Dictionary<string, object?>(), StringComparer.Ordinal);
            foreach (var (name, value) in GatewayParameters ?? new Dictionary<string, object?>())
            {
                merged[name] = value;
            }

            if (bindsMode)
            {
                merged[MaskedAggregatesTokenKey] = MaskedAggregatesOption.NullValue;
            }

            return merged;
        }
    }

    /// <summary>
    /// #398: byte budget for the string cells of a buffered read (planned aggregations with text group keys). Internal; never from client input.
    /// </summary>
    internal ResultByteBudget? ResultByteBudget { get; init; }

    internal Autheris.Application.Common.Quota.QueryCostAdmission? Admission { get; init; }
    /// <summary>The verified keyset continuation decoded from <see cref="NextToken"/> (internal; never bound from client input).</summary>
    internal Autheris.Application.Sql.Paging.WebSqlKeysetContinuation? Keyset { get; init; }

    /// <summary>
    /// Opt-in dataset facts: called once, right after the statement passed governance and before any row is read, with the
    /// access facts of every table the statement reads (read statements only). Null for every caller that did not ask.
    /// </summary>
    public Action<IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>>? OnDatasetFacts { get; init; }
    public Action<Autheris.Application.Usage.SourceExecutionStats>? OnSourceStats { get; init; }

    /// <summary>Called with the result description (including whether the database already applied the column masks) before the first row of a streamed read reaches the row writer.</summary>
    public Action<GovernedResultInfo>? OnResultInfo { get; init; }

    /// <summary>
    /// The table-level facts the calling channel already records itself (set by server code, never from client input). Every other read
    /// has them recorded by the governed executors: one audit entry and one usage fact per accessed table.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public CallerRecordedFacts CallerRecords { get; init; }

    /// <summary>Called once after a read statement completed successfully with the tables it read (internal; set by the execution facade for the usage facts).</summary>
    internal Action<StatementReadOutcome>? OnStatementRead { get; init; }

    /// <summary>WebSQL result cache participation. <c>null</c> means the request does not use the cache (every caller except WebSQL).</summary>
    public Autheris.Application.Sql.ResultCache.WebSqlResultCacheRequest? ResultCache { get; init; }

    /// <summary>Optional callback invoked when a WebSQL request executes against the semantic layer, carrying certification and backend metadata.</summary>
    public Action<Autheris.Application.Analytics.Semantic.SemanticExecutionMetadata>? OnSemanticMetadata { get; init; }
}

public sealed record GovernedSqlResult(
    string OriginalSql,
    IReadOnlyList<string> Columns,
    IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows,
    int RowCount,
    long ElapsedMilliseconds,
    bool Truncated = false,
    [property: System.Text.Json.Serialization.JsonIgnore] IReadOnlyList<SqlResultColumn>? ColumnDescriptions = null,
    [property: System.Text.Json.Serialization.JsonIgnore] bool InDbColumnMaskingExecuted = false,
    GovernedSqlPageResponse? Page = null,
    string? Next = null,
    string? PagingUnavailable = null,
    IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>? IndexHints = null,
    [property: System.Text.Json.Serialization.JsonIgnore] Autheris.Application.Usage.SourceExecutionStats SourceStats = default,
    [property: System.Text.Json.Serialization.JsonIgnore] System.Collections.Immutable.ImmutableArray<bool> MaskedColumns = default)
{
    /// <summary>Mints a signed continuation token that resumes after the first <c>k</c> rows of this page; null when none can be issued. Never serialized.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public Func<int, string?>? ResumeAfter { get; init; }

    /// <summary>True when the result has rows and the projection holds a policy-masked column; unknown column masks fall back to the in-database masking flag.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasPolicyMaskedValues =>
        Rows.Count > 0 && (MaskedColumns.IsDefault ? InDbColumnMaskingExecuted : MaskedColumns.Contains(true));
}

public interface IGovernedSqlExecutionService
{
    Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default) =>
        ExecuteGovernedQueryAsync(request, user, (reader, token) => rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), ImmutableArray<bool>.Empty), token), ct);

    Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Func<DbDataReader, CancellationToken, Task> rowWriter,
        CancellationToken ct = default) =>
        ExecuteGovernedQueryAsync(request, user, (reader, _, token) => rowWriter(reader, token), ct);

    Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default);

    /// <summary>
    /// Streams governed query rows asynchronously via<c>yield return</c> without buffering the entire result set in memory.
    /// Governance evaluation, AST compilation, and audit recording complete before rows are yielded.
    /// </summary>
    async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        var buffered = await ExecuteQueryBufferedAsync(request, user, ct).ConfigureAwait(false);
        foreach (var row in buffered.Rows)
        {
            ct.ThrowIfCancellationRequested();
            yield return row;
        }
    }

    /// <summary>G-6: validates a statement through the governed pipeline without executing it and without returning SQL text.</summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        CancellationToken ct = default);

    /// <summary>
    /// Dry run of the WebSQL pipeline for one data source (query analysis): the verdict execution would give, without a connection,
    /// cost admission, quota charge or deny audit. Implementations that cannot scope the dry run to a data source refuse it.
    /// </summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        CancellationToken ct = default) =>
        dataSourceName is null
            ? ValidateAsync(rawSql, user, ct)
            : throw new NotSupportedException("This SQL execution service cannot validate a statement for a named data source.");

    /// <summary>
    /// Dry run of the WebSQL pipeline for one data source (query analysis): returns execution index hints when valid and enforces
    /// read-only semantics when requested, without a connection, cost admission, quota charge or deny audit.
    /// </summary>
    async Task<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>> ValidateWithHintsAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        bool readOnlyRequired = false,
        CancellationToken ct = default)
    {
        await ValidateAsync(rawSql, user, dataSourceName, ct).ConfigureAwait(false);
        return Array.Empty<Autheris.Domain.Model.WebSqlIndexHint>();
    }

    /// <summary>
    /// The dry run of <see cref="ValidateWithHintsAsync(string, ClaimsPrincipal, string?, bool, CancellationToken)"/> with the request option
    /// <c>maskedAggregates</c>, so its verdict is the one of the execution with the same option. An implementation that does not know the option
    /// refuses it.
    /// </summary>
    Task<IReadOnlyList<Autheris.Domain.Model.WebSqlIndexHint>> ValidateWithHintsAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates,
        bool readOnlyRequired = false,
        CancellationToken ct = default)
    {
        MaskedAggregatesOption.EnsureNotRequested(maskedAggregates);
        return ValidateWithHintsAsync(rawSql, user, dataSourceName, readOnlyRequired, ct);
    }

    /// <summary>
    /// Dry run of the governed SQL pipeline with optional data source, client parameters, and transport parity.
    /// </summary>
    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        string? dataSourceName,
        IReadOnlyDictionary<string, object?>? parameters,
        string? transport = SqlTransports.WebSql,
        bool readOnlyRequired = false,
        CancellationToken ct = default) =>
        ValidateAsync(rawSql, user, dataSourceName, ct);
}
