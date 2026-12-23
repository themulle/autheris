using System.Globalization;
using System.Security;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

namespace Autheris.Application.Services;

/// <summary>
/// the governed table-read executor of SQL data sources. It replaces the former<c>SqlDataSourceExecutor</c>, which
/// built its own SQL text: the read intent is planned by <see cref="IGovernedTableReadPlanner"/> (Trino text plus client
/// parameters) and executed through <see cref="IGovernedSqlExecutionService"/>, so row policy, masks, limits and the audit
/// digest all come from the single compiler path. No SQL text is built here and no <c>DbCommand</c> is touched.
/// <para>
/// Two attestations are reported through <see cref="DataSourceExecutionContext.Attestation"/>: <see cref="ConnectorSecurityAttestation.RlsPushdownExecuted"/>
/// (the compiler applied the row policy) and <see cref="ConnectorSecurityAttestation.InDbColumnMaskingExecuted"/> (it applied the masks),
/// so the caller neither filters nor masks the rows a second time.
/// </para>
/// </summary>
public sealed class SqlTableReadExecutor : IDataSourceExecutor
{
    /// <summary>16 MB limit per binary column value.</summary>
    public const int MaxAllowedBinaryBytes = 16 * 1024 * 1024;

    internal const string SourceExecutionStatsKey = Autheris.Application.Usage.ISourceExecutionStatsProvider.ItemKey;

    private static readonly HashSet<string> SpatialTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "geometry", "geography", "spatial", "point", "polygon", "linestring", "multipolygon", "multipoint", "sdo_geometry", "hierarchyid"
    };

    private readonly IGovernedTableReadPlanner _planner;
    private readonly Func<IGovernedSqlExecutionService> _executionService;
    private readonly IOptions<GatewayOptions>? _options;
    private readonly Autheris.Application.DataSources.IIngressTransportContext? _ingress;

    /// <summary>the federation transport of a planned read comes from the server-stamped ingress, never a hard-coded name.</summary>
    private string FederationTransport(string fallback) =>
        (_ingress is null ? null : SqlTransports.ForIngress(_ingress.Current)) ?? fallback;

    /// <summary>#1860: the typed channel of a planned read: the server-stamped ingress when it carries <paramref name="transport"/>, else the canonical channel of that name.</summary>
    private IngressChannel? ChannelOf(string transport) =>
        _ingress is not null && IngressChannels.FromIngress(_ingress.Current) is { } stamped &&
        string.Equals(IngressChannels.Info(stamped).FederationTransport, transport, StringComparison.OrdinalIgnoreCase)
            ? stamped
            : IngressChannels.FromTransportName(transport);

    private GovernedSqlQueryRequest PlannedRead(string sql, IReadOnlyDictionary<string, object?> parameters, string transport, TableMetadata metadata, TableAccessDecision decision) =>
        PlannedReadRequests.Create(sql, parameters, transport, ChannelOf(transport), metadata, decision) with
        {
            // GatewayExecutionService (and the OLAP staging) record the table audit entry and the usage fact of these reads
            CallerRecords = CallerRecordedFacts.Both
        };

    /// <param name="planner">The shared table-read planner.</param>
    /// <param name="executionService">
    /// Resolved on first use. The governed execution service reaches the federated staging service, which enumerates the
    /// registered <see cref="IDataSourceExecutor"/>s (this one included); resolving it lazily keeps that cycle out of the
    /// constructor graph.
    /// </param>
    /// <param name="options">Gateway options (the masking kill switch).</param>
    public SqlTableReadExecutor(
        IGovernedTableReadPlanner planner,
        Func<IGovernedSqlExecutionService> executionService,
        IOptions<GatewayOptions>? options = null,
        Autheris.Application.DataSources.IIngressTransportContext? ingress = null)
    {
        _ingress = ingress;
        _planner = planner ?? throw new ArgumentNullException(nameof(planner));
        _executionService = executionService ?? throw new ArgumentNullException(nameof(executionService));
        _options = options;
    }

    public DataSourceType SupportedType => DataSourceType.Sql;

    public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
        DataSourceExecutionContext context,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        var metadata = context.Metadata;
        var decision = context.AccessDecision;

        // fail closed before any plan or connection.
        if (!decision.IsAllowed)
        {
            var reasons = decision.DeniedReasons.Count > 0 ? string.Join("; ", decision.DeniedReasons) : "Table is blocked by access policy.";
            throw new SecurityException($"Zero-Trust violation: Access to table '{metadata.Identifier}' denied: {reasons}");
        }

        // The same stage the other governed adapters run: the compiler keeps every role claim, so a non-canonical
        // GatewayAdmin claim must be refused here.
        GovernedQueryStages.EnsureCanonicalGatewayAdminClaim(context.Principal, metadata.Identifier);

        if (context.Items.TryGetValue("SubtreePlan", out var stObj) && stObj is Autheris.Application.Sql.Federation.Subtrees.SubtreeExecutionPlan subtreePlan)
        {
            // The subtree statement runs on its own source, bounded by the staging row limit of the read (never the WebSQL default).
            var subtreeLimit = context.Limit;
            if (subtreeLimit <= 0)
            {
                throw new GatewaySecurityException(
                    "The subtree read requires a positive row limit.", "ROW_LIMIT_EXCEEDED");
            }

            var subtreeService = _executionService();
            var subtreeResult = await subtreeService.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(
                    subtreePlan.Sql,
                    subtreePlan.Parameters,
                    DataSourceName: subtreePlan.SourceName,
                    RowLimit: new SqlRowLimit(subtreeLimit, subtreeLimit),
                    Transport: FederationTransport(SqlTransports.WebSql),
                    PlannedTableRead: true)
                {
                    // the cross-source statement this subtree belongs to records the tables and the usage
                    CallerRecords = CallerRecordedFacts.Both
                },
                context.Principal,
                ct).ConfigureAwait(false);

            // Fail closed: a row cap below the requested limit must never surface as a short subtree.
            if (subtreeResult.Truncated && subtreeResult.Rows.Count < subtreeLimit)
            {
                throw new GatewaySecurityException(
                    "The read exceeds the row limit of this data source; reduce the page size.", "ROW_LIMIT_EXCEEDED");
            }

            context.Attestation = new ConnectorSecurityAttestation(
                RlsPushdownExecuted: true,
                InDbColumnMaskingExecuted: true);
            if (subtreeResult.SourceStats != default)
            {
                context.Items[SourceExecutionStatsKey] = subtreeResult.SourceStats;
            }
            return subtreeResult.Rows;
        }

        var selected = ResolveSelectedColumns(context);
        RejectSpatialColumns(metadata, decision, selected);

        // #301/0 is an explicit zero-row page (the planner emits a bounded, unsatisfiable read); it never becomes 1 or a default.
        // Planner callers: this executor (ExecuteAsync/StreamAsync) and GovernedDataQueryService (REST/MCP). Out of #301 scope and
        // unchanged: GovernedTableReadPlanner.Keyset (stream slices), TableStreamEndpoints (slice limit) and LakehouseDataSourceExecutor.
        var limit = Math.Max(0, context.Limit);
        if (!context.Items.ContainsKey("SkipScopeRowClamp") &&
            Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var activeScopeLease) &&
            limit > 0)
        {
            limit = context.Items.ContainsKey("AllowScopeProbeRow") && activeScopeLease.MaxResultRows is > 0 and var scopedMax
                ? (int)Math.Min(limit, scopedMax + 1L)
                : activeScopeLease.ClampRows(limit);
        }
        var intent = new TableReadIntent(
            metadata.Identifier,
            selected,
            BuildFilter(context),
            context.Items.TryGetValue(TableQueryItems.OrderBy, out var order) && order is IReadOnlyList<TableOrderBy> orderBy ? orderBy : null,
            limit,
            Math.Max(0, context.Offset),
            FederationTransport(SqlTransports.Rest));

        var planned = PlanOrThrow(intent, metadata, decision);
        context.Items[TableQueryItems.Ordering] = planned.Ordering.ToString();
        var service = _executionService();

        var result = await service.ExecuteQueryBufferedAsync(
            PlannedRead(planned.Sql, planned.Parameters, intent.Transport!, metadata, decision),
            context.Principal,
            ct).ConfigureAwait(false);

        // Fail closed: a row cap below the requested page must never surface as a short page.
        if (result.Truncated && result.Rows.Count < limit)
        {
            throw new GatewaySecurityException(
                "The read exceeds the row limit of this data source; reduce the page size.", "ROW_LIMIT_EXCEEDED");
        }

        var rows = new List<IReadOnlyDictionary<string, object?>>(result.Rows.Count);
        foreach (var source in result.Rows)
        {
            var row = new Dictionary<string, object?>(planned.ColumnsToSelect.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var column in planned.ColumnsToSelect)
            {
                source.TryGetValue(column, out var raw);
                row[column] = NormalizeReadValue(raw, column);
            }

            rows.Add(row);
        }

        if (context.Items.TryGetValue(TableQueryItems.CountTotal, out var countRequested) && countRequested is true)
        {
            context.Items[TableQueryItems.TotalCount] = await CountAsync(service, intent, metadata, decision, context, ct).ConfigureAwait(false);
        }

        var inDbMaskingExecuted = !decision.MaskingDisabled &&
            planned.ColumnsToSelect.Any(c => decision.GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask);
        context.Attestation = new ConnectorSecurityAttestation(
            RlsPushdownExecuted: true,
            InDbColumnMaskingExecuted: inDbMaskingExecuted);
        if (result.SourceStats != default)
        {
            context.Items[SourceExecutionStatsKey] = result.SourceStats;
        }

        return rows;
    }

    public async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamAsync(
        DataSourceExecutionContext context,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        var metadata = context.Metadata;
        var decision = context.AccessDecision;

        if (!decision.IsAllowed)
        {
            var reasons = decision.DeniedReasons.Count > 0 ? string.Join("; ", decision.DeniedReasons) : "Table is blocked by access policy.";
            throw new SecurityException($"Zero-Trust violation: Access to table '{metadata.Identifier}' denied: {reasons}");
        }

        GovernedQueryStages.EnsureCanonicalGatewayAdminClaim(context.Principal, metadata.Identifier);
        var selected = ResolveSelectedColumns(context);
        RejectSpatialColumns(metadata, decision, selected);

        // #301/0 is an explicit zero-row page (the planner emits a bounded, unsatisfiable read); it never becomes 1 or a default.
        // Planner callers: this executor (ExecuteAsync/StreamAsync) and GovernedDataQueryService (REST/MCP). Out of #301 scope and
        // unchanged: GovernedTableReadPlanner.Keyset (stream slices), TableStreamEndpoints (slice limit) and LakehouseDataSourceExecutor.
        var limit = Math.Max(0, context.Limit);
        if (!context.Items.ContainsKey("SkipScopeRowClamp") &&
            Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var activeScopeLease) &&
            limit > 0)
        {
            limit = context.Items.ContainsKey("AllowScopeProbeRow") && activeScopeLease.MaxResultRows is > 0 and var scopedMax
                ? (int)Math.Min(limit, scopedMax + 1L)
                : activeScopeLease.ClampRows(limit);
        }
        var intent = new TableReadIntent(
            metadata.Identifier,
            selected,
            BuildFilter(context),
            context.Items.TryGetValue(TableQueryItems.OrderBy, out var order) && order is IReadOnlyList<TableOrderBy> orderBy ? orderBy : null,
            limit,
            Math.Max(0, context.Offset),
            FederationTransport(SqlTransports.Rest));

        var planned = PlanOrThrow(intent, metadata, decision);
        context.Items[TableQueryItems.Ordering] = planned.Ordering.ToString();
        var service = _executionService();

        var inDbMaskingExecuted = !decision.MaskingDisabled &&
            planned.ColumnsToSelect.Any(c => decision.GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask);
        context.Attestation = new ConnectorSecurityAttestation(
            RlsPushdownExecuted: true,
            InDbColumnMaskingExecuted: inDbMaskingExecuted);

        var request = PlannedRead(planned.Sql, planned.Parameters, intent.Transport!, metadata, decision) with
        {
            OnSourceStats = s => context.Items[SourceExecutionStatsKey] = s
        };

        await foreach (var source in service.StreamRowsAsync(request, context.Principal, ct).ConfigureAwait(false))
        {
            var row = new Dictionary<string, object?>(planned.ColumnsToSelect.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var column in planned.ColumnsToSelect)
            {
                source.TryGetValue(column, out var raw);
                row[column] = NormalizeReadValue(raw, column);
            }

            yield return row;
        }
    }

    /// <summary>A paged read without any possible order is a client error (400), not a server fault.</summary>
    private PlannedTableRead PlanOrThrow(TableReadIntent intent, TableMetadata metadata, TableAccessDecision decision)
    {
        try
        {
            return _planner.Plan(intent, metadata, decision);
        }
        catch (UnorderedPagingException ex)
        {
            throw new GatewayInvalidQueryException(ex.Message);
        }
    }

    private async Task<long> CountAsync(
        IGovernedSqlExecutionService service,
        TableReadIntent intent,
        TableMetadata metadata,
        TableAccessDecision decision,
        DataSourceExecutionContext context,
        CancellationToken ct)
    {
        var count = _planner.PlanCount(intent, metadata, decision);
        var result = await service.ExecuteQueryBufferedAsync(
            PlannedRead(count.Sql, count.Parameters, intent.Transport!, metadata, decision),
            context.Principal,
            ct).ConfigureAwait(false);

        if (result.Rows.Count == 0)
        {
            return 0;
        }

        var first = result.Rows[0];
        var value = first.TryGetValue(GovernedTableReadPlanner.CountColumnAlias, out var named) ? named : first.Values.FirstOrDefault();
        return Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }

    /// <summary>The requested columns without the denied ones (an empty request selects every accessible column in the planner).</summary>
    private static IReadOnlyList<string>? ResolveSelectedColumns(DataSourceExecutionContext context)
    {
        if (context.RequestedFields == null || context.RequestedFields.Count == 0)
        {
            return null;
        }

        var allowed = context.RequestedFields
            .Where(c => context.AccessDecision.GetEffectiveColumnAccess(c, context.Metadata) != ColumnAccessLevel.Deny)
            .ToList();
        if (allowed.Count == 0)
        {
            throw new UnauthorizedAccessException($"No accessible columns requested on table '{context.Metadata.Identifier.ToQualifiedName()}'.");
        }

        return allowed;
    }

    /// <summary>
    /// Spatial and hierarchy columns are not projected through the governed path (the driver value cannot be returned as a JSON
    /// scalar): fail closed with the stable unsupported-column error instead of returning a provider object.
    /// </summary>
    private static void RejectSpatialColumns(TableMetadata metadata, TableAccessDecision decision, IReadOnlyList<string>? selected)
    {
        var columns = selected == null
            ? metadata.Columns.Where(c => decision.GetEffectiveColumnAccess(c.ColumnName, metadata) != ColumnAccessLevel.Deny).ToList()
            : selected.Select(metadata.GetColumn).Where(c => c != null).Select(c => c!).ToList();
        foreach (var column in columns)
        {
            var type = column.DataType?.Trim();
            if (!string.IsNullOrEmpty(type) && SpatialTypes.Contains(type))
            {
                throw new GatewayUnsupportedColumnTypeException(column.ColumnName, type);
            }
        }
    }

    /// <summary>
    /// Equality arguments (GraphQL, MCP) and the pushed-down filter of <see cref="TableQueryItems.Filter"/> as one neutral
    /// clause. Values are client parameters; the planner authorizes every referenced column.
    /// </summary>
    internal static TableFilterClause? BuildFilter(DataSourceExecutionContext context)
    {
        var clauses = new List<TableFilterClause>();
        var index = 0;
        foreach (var (key, value) in context.Arguments)
        {
            if (string.Equals(key, "limit", StringComparison.OrdinalIgnoreCase) || string.Equals(key, "offset", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var column = context.Metadata.GetColumn(key);
            if (column == null || value == null)
            {
                continue;
            }

            var marker = '@' + "p_arg_" + (index++).ToString(CultureInfo.InvariantCulture);
            var name = column.ColumnName;
            clauses.Add(new TableFilterClause(
                $"{name} = {marker}",
                new Dictionary<string, object?> { [marker] = value },
                new[] { name })
            {
                ConstrainedColumns = new[] { name },
                TrinoSqlFactory = resolve => $"{DataApiFilterTranslator.QuoteIdentifier(resolve(name))} = {marker}"
            });
        }

        if (context.Items.TryGetValue(TableQueryItems.Filter, out var filterObj) && filterObj is TableFilterClause filter)
        {
            clauses.Add(filter);
        }

        if (clauses.Count == 0)
        {
            return null;
        }

        if (clauses.Count == 1)
        {
            return clauses[0];
        }

        var parameters = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var clause in clauses)
        {
            foreach (var (name, value) in clause.Parameters)
            {
                // a duplicate parameter name fails closed instead of letting one of two values win.
                if (!parameters.TryAdd(name, value))
                {
                    throw new SecurityException("A statement parameter name is bound twice (fail-closed).");
                }
            }
        }

        IReadOnlyList<string>? constrainedColumns = clauses.Any(c => c.ConstrainedColumns is not null)
            ? clauses.Where(c => c.ConstrainedColumns is not null)
                .SelectMany(c => c.ConstrainedColumns!)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList()
            : null;

        return new TableFilterClause(
            string.Join(" AND ", clauses.Select(c => "(" + c.SqlPredicate + ")")),
            parameters,
            clauses.SelectMany(c => c.ReferencedColumns).Distinct(StringComparer.OrdinalIgnoreCase).ToList())
        {
            ConstrainedColumns = constrainedColumns,
            TrinoSqlFactory = resolve => string.Join(" AND ", clauses.Select(c => "(" + c.GetTrinoPredicate(resolve) + ")")),
            PushdownPredicates = clauses.SelectMany(c => c.PushdownPredicates ?? Array.Empty<PushdownPredicateInfo>()).ToList()
        };
    }

    /// <summary>Culture-invariant normalization of a driver value (ISO dates in UTC, base64 binary).</summary>
    public static object? NormalizeReadValue(object? rawValue, string? columnName = null)
    {
        if (rawValue == null || rawValue is DBNull)
        {
            return null;
        }

        // LOH allocation defense & safe base64 representation for binary blobs
        if (rawValue is byte[] bytes)
        {
            if (bytes.Length > MaxAllowedBinaryBytes)
            {
                throw new SecurityException($"Binary column '{columnName ?? "unknown"}' exceeds the maximum allowed size of {MaxAllowedBinaryBytes / (1024 * 1024)} MB.");
            }

            return Convert.ToBase64String(bytes);
        }

        // Deterministic culture-invariant UTC normalization
        if (rawValue is DateTime dt)
        {
            if (dt.Kind == DateTimeKind.Unspecified)
            {
                dt = DateTime.SpecifyKind(dt, DateTimeKind.Utc);
            }

            return dt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        }

        if (rawValue is DateTimeOffset dto)
        {
            return dto.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        }

        if (rawValue is DateOnly d)
        {
            return d.ToString("O", CultureInfo.InvariantCulture);
        }

        if (rawValue is TimeOnly t)
        {
            return t.ToString("O", CultureInfo.InvariantCulture);
        }

        if (rawValue is TimeSpan ts)
        {
            return ts.ToString("c", CultureInfo.InvariantCulture);
        }

        // Defense in depth: normalize ISO strings from DB without explicit UTC indicator to canonical UTC 'Z'
        if (rawValue is string s && s.Length >= 19 && s[10] == 'T' && !s.EndsWith('Z', StringComparison.Ordinal) && !s.Contains('+', StringComparison.Ordinal) && s.IndexOf('-', 11, StringComparison.Ordinal) == -1)
        {
            return s + "Z";
        }

        // Defense in depth: spatial CLR objects the driver may hand back
        var typeName = rawValue.GetType().FullName;
        if (typeName != null && (typeName.Contains("Spatial", StringComparison.OrdinalIgnoreCase) ||
                                 typeName.Contains("Geometry", StringComparison.OrdinalIgnoreCase) ||
                                 typeName.Contains("Geography", StringComparison.OrdinalIgnoreCase)))
        {
            return rawValue.ToString();
        }

        return rawValue;
    }
}
