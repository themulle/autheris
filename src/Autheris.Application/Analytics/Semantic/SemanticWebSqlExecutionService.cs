namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Unified WebSQL execution service for the semantic layer (<c>POST /api/v1/sql</c> and MCP <c>query_sql</c>).
/// Routes semantic queries through <see cref="ISemanticMetricQueryService"/>, applies ad-hoc expressions and window
/// post-processing (<c>RANK</c>, <c>DENSE_RANK</c>, <c>ROW_NUMBER</c>, share of total), enforces outer <c>view</c>
/// clauses and paging, and emits certification and backend metadata.
/// </summary>
public sealed class SemanticWebSqlExecutionService : ISemanticWebSqlExecutionService
{
    private readonly ISemanticCatalogService _catalogService;
    private readonly ISemanticMetricQueryService _metricQueryService;
    private readonly SemanticTenancy _tenancy;

    public SemanticWebSqlExecutionService(
        ISemanticCatalogService catalogService,
        ISemanticMetricQueryService metricQueryService,
        IOptions<GatewayOptions>? gatewayOptions = null)
    {
        _catalogService = catalogService ?? throw new ArgumentNullException(nameof(catalogService));
        _metricQueryService = metricQueryService ?? throw new ArgumentNullException(nameof(metricQueryService));
        _tenancy = SemanticTenancy.FromOptions(gatewayOptions);
    }

    public bool CanHandle(string? sql) => SemanticWebSqlParser.IsSemanticQuery(sql);

    public async Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.Identity?.IsAuthenticated != true)
        {
            throw new GatewayUnauthorizedException("Authentication is required to validate semantic SQL.");
        }

        var (catalogMetrics, catalogModels, _, _) = await LoadTenantCatalogAsync(user, ct).ConfigureAwait(false);
        var parsed = SemanticWebSqlParser.Parse(new GovernedSqlQueryRequest(rawSql), catalogMetrics, catalogModels);
        if (parsed.RequestedMetrics.Count == 0)
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }
    }

    public async Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(rowWriter);

        var (columns, pageRows, hasMoreRows, metadata, datasetFacts, isOuterCount) =
            await ExecuteInternalAsync(request, user, tenantId, ct).ConfigureAwait(false);

        request.OnSemanticMetadata?.Invoke(metadata);
        if (!isOuterCount)
        {
            request.OnDatasetFacts?.Invoke(datasetFacts);
        }

        using var reader = new InMemorySemanticDataReader(columns, pageRows, hasMoreRows);
        var described = SqlResultColumns.Describe(reader);
        var masks = ImmutableArray.CreateRange(Enumerable.Repeat(false, described.Count));
        await rowWriter(reader, new GovernedResultInfo(described, masks), ct).ConfigureAwait(false);
    }

    public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);

        var sw = Stopwatch.StartNew();
        GovernedSqlPageOutcome? pageOutcome = null;
        if ((request.Page is not null || request.NextToken is not null) && request.OnPageOutcome is null)
        {
            request = request with { OnPageOutcome = outcome => pageOutcome = outcome };
        }

        var (columns, pageRows, hasMoreRows, metadata, datasetFacts, isOuterCount) =
            await ExecuteInternalAsync(request, user, tenantId, ct).ConfigureAwait(false);
        request.OnSemanticMetadata?.Invoke(metadata);
        if (!isOuterCount)
        {
            request.OnDatasetFacts?.Invoke(datasetFacts);
        }
        sw.Stop();

        var readonlyRows = pageRows
            .Select(r => (IReadOnlyDictionary<string, object?>)r)
            .ToList();

        using var descReader = new InMemorySemanticDataReader(columns, pageRows, hasMoreRows);
        var described = SqlResultColumns.Describe(descReader);
        var masks = ImmutableArray.CreateRange(Enumerable.Repeat(false, described.Count));

        return new GovernedSqlResult(
            OriginalSql: request.Sql,
            Columns: columns,
            Rows: readonlyRows,
            RowCount: readonlyRows.Count,
            ElapsedMilliseconds: sw.ElapsedMilliseconds,
            Truncated: hasMoreRows,
            ColumnDescriptions: described,
            InDbColumnMaskingExecuted: false,
            Page: pageOutcome?.Page,
            Next: pageOutcome?.NextToken,
            PagingUnavailable: pageOutcome?.PagingUnavailable,
            IndexHints: null,
            MaskedColumns: masks);
    }

    private async Task<(IReadOnlyList<string> Columns, List<Dictionary<string, object?>> PageRows, bool HasMoreRows, SemanticExecutionMetadata Metadata, IReadOnlyList<DatasetAccessFacts> DatasetFacts, bool IsOuterTotalCount)> ExecuteInternalAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct)
    {
        var (parsed, metricResult) = await PlanAndQueryAsync(request, user, planOnly: false, ct).ConfigureAwait(false);

        // Project columns, compute ad-hoc expressions & window post-processing (rank, dense_rank, row_number, share of total).
        var projectedRows = SemanticPostProcessor.ProjectAndPostProcess(
            metricResult.Groups,
            parsed.Projections,
            parsed.MergedParameters);

        // Apply inner HAVING and ORDER BY.
        if (parsed.Having is not null)
        {
            projectedRows = SemanticPostProcessor.ApplyFilter(projectedRows, parsed.Having, parsed.MergedParameters);
        }

        if (parsed.InnerOrderBy is not null)
        {
            projectedRows = SemanticPostProcessor.ApplyOrderBy(projectedRows, parsed.InnerOrderBy, parsed.MergedParameters);
        }

        if (parsed.InnerOffset is > 0 || parsed.InnerLimit is > 0)
        {
            projectedRows = SliceRows(projectedRows, parsed.InnerOffset ?? 0, parsed.InnerLimit);
        }

        // Apply outer view wrapper (WHERE, ORDER BY, or COUNT(*)).
        if (parsed.IsOuterViewWrapper)
        {
            if (parsed.OuterWhere is not null)
            {
                projectedRows = SemanticPostProcessor.ApplyFilter(projectedRows, parsed.OuterWhere, parsed.MergedParameters);
            }

            if (parsed.IsOuterTotalCount)
            {
                var countMeta = BuildMetadata(parsed, metricResult);
                var countRows = new List<Dictionary<string, object?>>
                {
                    new(StringComparer.OrdinalIgnoreCase) { ["total_count"] = (long)projectedRows.Count }
                };
                return (["total_count"], countRows, false, countMeta, [], true);
            }

            if (parsed.OuterOrderBy is not null)
            {
                projectedRows = SemanticPostProcessor.ApplyOrderBy(projectedRows, parsed.OuterOrderBy, parsed.MergedParameters);
            }
        }

        var outputColumns = parsed.Projections.Select(p => p.OutputName).ToList();
        var metadata = BuildMetadata(parsed, metricResult);

        var (finalRows, truncated) = ApplyPagingAndLimits(projectedRows, request, parsed);
        return (outputColumns, finalRows, truncated, metadata, metricResult.DatasetFacts ?? [], false);
    }

    /// <summary>
    /// The WebSQL dry run of a semantic statement: the statement is parsed and planned on the execution path (catalog, consent, column access,
    /// masking, negated-filter guard, backend routing) with <see cref="MetricQueryRequest.PlanOnly"/>, so a refusal is the exception the
    /// execution throws and no source, result cache or time spine is read.
    /// </summary>
    public async Task<SemanticWebSqlDryRunResult> DryRunAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);

        var (parsed, metricResult) = await PlanAndQueryAsync(request, user, planOnly: true, ct).ConfigureAwait(false);
        return new SemanticWebSqlDryRunResult(EstimateCost(parsed), BuildMetadata(parsed, metricResult));
    }

    /// <summary>
    /// The static cost of a semantic statement, priced like a governed aggregation (<see cref="AggregationCostCalculator"/>): the base weight,
    /// one weight per grouping dimension and one per requested metric.
    /// </summary>
    internal static int EstimateCost(ParsedSemanticWebSql parsed)
    {
        double cost = AggregationOptions.DefaultAggregateFieldCostWeight +
                      (parsed.GroupByDimensions.Count * AggregationCostCalculator.GroupByColumnWeight) +
                      (Math.Max(1, parsed.RequestedMetrics.Count) * AggregationCostCalculator.AggregateSelectionWeight);
        return (int)Math.Ceiling(cost);
    }

    private async Task<(ParsedSemanticWebSql Parsed, MetricQueryResult MetricResult)> PlanAndQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        bool planOnly,
        CancellationToken ct)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            throw new GatewayUnauthorizedException("Authentication is required to query the semantic layer.");
        }

        var (catalogMetrics, catalogModels, _, catalogTenant) = await LoadTenantCatalogAsync(user, ct).ConfigureAwait(false);
        var parsed = SemanticWebSqlParser.Parse(request, catalogMetrics, catalogModels);

        // Enforce aggregate-only semantic surface: raw row reads without metrics are refused with the same indistinguishable error.
        if (parsed.RequestedMetrics.Count == 0)
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }

        // The full form semantic.<tenant schema>.<model> is accepted with the caller's own tenant schema only; any other schema answers like an unknown model.
        if (parsed.ExplicitTenantSchema is { } tenantSchema &&
            (catalogTenant is not { } ownTenant ||
             !string.Equals(tenantSchema, SemanticVirtualTables.TenantSchema(ownTenant), StringComparison.OrdinalIgnoreCase)))
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }

        // If an explicit model was named (semantic.<model>), verify it exists in the tenant's semantic catalog (no existence oracle).
        if (!string.IsNullOrWhiteSpace(parsed.ExplicitModelName) &&
            !catalogModels.Any(m => string.Equals(m.Name, parsed.ExplicitModelName, StringComparison.OrdinalIgnoreCase)))
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }

        // Execute (or, for a dry run, only plan) the governed semantic metric query (enforces consent, RLS, masking, minimum group size, joins, backend pushdown, result cache, audit).
        MetricQueryResult metricResult;
        try
        {
            var metricRequest = new MetricQueryRequest(
                Metrics: parsed.RequestedMetrics,
                GroupBy: parsed.GroupByDimensions.Count > 0 ? parsed.GroupByDimensions : null,
                Where: parsed.InnerWhere,
                TimeGranularity: parsed.TimeGranularity,
                OrderBy: parsed.InnerPushableOrderBy,
                Limit: parsed.InnerPushableLimit)
            {
                ResultCache = planOnly ? null : request.ResultCache,
                PreferredBackend = parsed.PreferredBackend,
                PlanOnly = planOnly
            };

            metricResult = await _metricQueryService.QueryMetricsAsync(user, metricRequest, ct).ConfigureAwait(false);
        }
        catch (SemanticTimeGrainNotAllowedException ex)
        {
            throw new WebSqlPolicyException(ex.Message, SemanticWebSqlParser.TimeGrainNotAllowedCode);
        }
        catch (GatewayInvalidQueryException ex)
        {
            throw new WebSqlPolicyException(ex.Message, ex.ErrorCode);
        }
        catch (Exception ex) when (ex is KeyNotFoundException or GatewayForbiddenException or TableNotFoundException)
        {
            // No existence oracle: unknown metric, missing backing table, and denied access return one indistinguishable refusal.
            throw new WebSqlTableDeniedException("Access denied.");
        }
        catch (MaskedAggregationException ex)
        {
            throw new WebSqlPolicyException(ex.Message, MaskedAggregationException.ErrorCodeConst);
        }

        return (parsed, metricResult);
    }

    private static (List<Dictionary<string, object?>> PageRows, bool Truncated) ApplyPagingAndLimits(
        IReadOnlyList<Dictionary<string, object?>> allRows,
        GovernedSqlQueryRequest request,
        ParsedSemanticWebSql parsed)
    {
        long offset = 0;
        int? size = null;
        int pageNumber = 1;

        if (!string.IsNullOrWhiteSpace(request.NextToken) && TryDecodeOffsetToken(request.NextToken, out var tokenOffset, out var tokenSize))
        {
            offset = tokenOffset;
            size = tokenSize;
            pageNumber = (int)((offset / Math.Max(1, tokenSize)) + 1);
        }
        else if (request.Page is not null)
        {
            offset = request.Page.Offset;
            size = request.Page.Size;
            pageNumber = request.Page.Number;
        }
        else if (parsed.OuterLimit is not null || parsed.OuterOffset is not null)
        {
            offset = parsed.OuterOffset ?? 0;
            size = parsed.OuterLimit;
        }

        if (request.RowLimit is { MaxAllowedRows: > 0 } rl && (!size.HasValue || size.Value > rl.MaxAllowedRows))
        {
            size = (int)Math.Min(int.MaxValue, rl.MaxAllowedRows);
        }

        int skip = (int)Math.Clamp(offset, 0, int.MaxValue);
        List<Dictionary<string, object?>> pageRows;
        bool hasMore;

        if (size is > 0)
        {
            pageRows = allRows.Skip(skip).Take(size.Value).ToList();
            hasMore = allRows.Count > skip + size.Value;
        }
        else
        {
            pageRows = skip > 0 ? allRows.Skip(skip).ToList() : allRows.ToList();
            hasMore = false;
        }

        if (request.Page is not null || !string.IsNullOrWhiteSpace(request.NextToken))
        {
            int effectiveSize = size ?? pageRows.Count;
            string? nextToken = hasMore && effectiveSize > 0
                ? EncodeOffsetToken(offset + pageRows.Count, effectiveSize)
                : null;
            request.OnPageOutcome?.Invoke(new GovernedSqlPageOutcome(
                Page: new GovernedSqlPageResponse(pageNumber, offset, effectiveSize),
                NextToken: nextToken,
                PagingUnavailable: null));
        }

        return (pageRows, hasMore);
    }

    private static List<Dictionary<string, object?>> SliceRows(List<Dictionary<string, object?>> rows, long offset, int? limit)
    {
        int skip = (int)Math.Clamp(offset, 0, int.MaxValue);
        IEnumerable<Dictionary<string, object?>> seq = skip > 0 ? rows.Skip(skip) : rows;
        if (limit is > 0)
        {
            seq = seq.Take(limit.Value);
        }

        return seq.ToList();
    }

    private static string EncodeOffsetToken(long offset, int size)
    {
        var raw = $"sem_v1:{offset}:{size}";
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
    }

    private static bool TryDecodeOffsetToken(string token, out long offset, out int size)
    {
        offset = 0;
        size = 0;
        try
        {
            var raw = Encoding.UTF8.GetString(Convert.FromBase64String(token));
            var parts = raw.Split(':');
            if (parts.Length == 3 &&
                parts[0] == "sem_v1" &&
                long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out offset) &&
                int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out size) &&
                offset >= 0 && size > 0)
            {
                return true;
            }
        }
        catch (FormatException)
        {
        }

        return false;
    }

    private async Task<(IReadOnlyDictionary<string, DbtMetric> Metrics, IReadOnlyList<DbtSemanticModel> Models, string ManifestVersion, TenantId? Tenant)> LoadTenantCatalogAsync(
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var catalogTenant = _tenancy.ResolveCallerTenant(user);
        if (catalogTenant is null)
        {
            return (new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase), [], "1.0", null);
        }

        var metricsList = await _catalogService.ListMetricsAsync(null, catalogTenant.Value, ct).ConfigureAwait(false);
        var modelsList = await _catalogService.ListSemanticModelsAsync(catalogTenant.Value, ct).ConfigureAwait(false);
        var version = await _catalogService.GetManifestVersionAsync(catalogTenant.Value, ct).ConfigureAwait(false);

        var metricsDict = metricsList.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        return (metricsDict, modelsList, version, catalogTenant.Value);
    }

    private static SemanticExecutionMetadata BuildMetadata(ParsedSemanticWebSql parsed, MetricQueryResult result) =>
        new(
            Certified: parsed.Certified,
            Backend: result.Backend ?? SemanticBackendKind.SqlEngine,
            Enforcement: result.Enforcement ?? SemanticEnforcementMode.AutherisGateway,
            UncertifiedColumns: parsed.UncertifiedColumns,
            Suppressed: result.Suppressed,
            SuppressedGroupsCount: result.SuppressedGroupsCount,
            MinimumGroupSize: result.MinimumGroupSize,
            ManifestVersion: result.ManifestVersion);
}
