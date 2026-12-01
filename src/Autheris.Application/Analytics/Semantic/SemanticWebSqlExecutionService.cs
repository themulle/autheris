namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

/// <summary>
/// Unified WebSQL execution service for the semantic layer (<c>POST /api/v1/sql</c> and MCP <c>query_sql</c>).
/// Routes semantic queries through <see cref="ISemanticMetricQueryService"/>, applies ad-hoc expressions and window
/// post-processing (<c>RANK</c>, <c>DENSE_RANK</c>, <c>ROW_NUMBER</c>, share of total), enforces outer <c>view</c>
/// clauses, paging, and result caching, and emits certification and backend metadata.
/// </summary>
public sealed class SemanticWebSqlExecutionService : ISemanticWebSqlExecutionService
{
    private sealed record CachedSemanticExecution(
        IReadOnlyList<string> Columns,
        IReadOnlyList<Dictionary<string, object?>> AllRows,
        SemanticExecutionMetadata Metadata,
        DateTimeOffset StoredAt);

    private readonly ISemanticCatalogService _catalogService;
    private readonly ISemanticMetricQueryService _metricQueryService;
    private readonly SemanticTenancy _tenancy;
    private readonly IMemoryCache? _cache;
    private readonly TimeSpan _cacheTtl;
    private readonly TimeProvider _timeProvider;

    public SemanticWebSqlExecutionService(
        ISemanticCatalogService catalogService,
        ISemanticMetricQueryService metricQueryService,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IMemoryCache? memoryCache = null,
        TimeProvider? timeProvider = null)
    {
        _catalogService = catalogService ?? throw new ArgumentNullException(nameof(catalogService));
        _metricQueryService = metricQueryService ?? throw new ArgumentNullException(nameof(metricQueryService));
        _tenancy = SemanticTenancy.FromOptions(gatewayOptions);
        _cache = memoryCache;
        _cacheTtl = TimeSpan.FromSeconds(60);
        _timeProvider = timeProvider ?? TimeProvider.System;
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

        var (catalogMetrics, catalogModels, _) = await LoadTenantCatalogAsync(user, ct).ConfigureAwait(false);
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

        var (columns, pageRows, hasMoreRows, metadata) = await ExecuteInternalAsync(request, user, tenantId, ct).ConfigureAwait(false);

        request.OnSemanticMetadata?.Invoke(metadata);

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

        var (columns, pageRows, hasMoreRows, metadata) = await ExecuteInternalAsync(request, user, tenantId, ct).ConfigureAwait(false);
        request.OnSemanticMetadata?.Invoke(metadata);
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

    private async Task<(IReadOnlyList<string> Columns, List<Dictionary<string, object?>> PageRows, bool HasMoreRows, SemanticExecutionMetadata Metadata)> ExecuteInternalAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct)
    {
        if (user.Identity?.IsAuthenticated != true)
        {
            throw new GatewayUnauthorizedException("Authentication is required to query the semantic layer.");
        }

        var (catalogMetrics, catalogModels, manifestVersion) = await LoadTenantCatalogAsync(user, ct).ConfigureAwait(false);
        var parsed = SemanticWebSqlParser.Parse(request, catalogMetrics, catalogModels);

        // Enforce aggregate-only semantic surface: raw row reads without metrics are refused with the same indistinguishable error.
        if (parsed.RequestedMetrics.Count == 0)
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }

        // If an explicit model was named (semantic.<model>), verify it exists in the tenant's semantic catalog (no existence oracle).
        if (!string.IsNullOrWhiteSpace(parsed.ExplicitModelName) &&
            !catalogModels.Any(m => string.Equals(m.Name, parsed.ExplicitModelName, StringComparison.OrdinalIgnoreCase)))
        {
            throw new WebSqlTableDeniedException("Access denied.");
        }

        // Check WebSQL result cache (#1163) when requested.
        string? cacheKey = null;
        bool cacheParticipating = request.ResultCache is not null && _cache is not null;
        if (cacheParticipating)
        {
            cacheKey = BuildCacheKey(user, tenantId, manifestVersion, request.Sql, parsed.MergedParameters);
            if (request.ResultCache!.Mode == WebSqlResultCacheMode.Default &&
                _cache!.TryGetValue<CachedSemanticExecution>(cacheKey, out var cached) &&
                cached is not null)
            {
                int ageSeconds = (int)Math.Max(0, (_timeProvider.GetUtcNow() - cached.StoredAt).TotalSeconds);
                request.ResultCache.OnOutcome?.Invoke(new WebSqlResultCacheOutcome(WebSqlResultCacheStatus.Hit, ageSeconds));
                var (hitRows, hitTruncated) = ApplyPagingAndLimits(cached.AllRows, request, parsed);
                return (cached.Columns, hitRows, hitTruncated, cached.Metadata);
            }
        }

        // Execute governed semantic metric query (enforces consent, RLS, masking, minimum group size, joins, backend pushdown, audit).
        MetricQueryResult metricResult;
        try
        {
            var metricRequest = new MetricQueryRequest(
                Metrics: parsed.RequestedMetrics,
                GroupBy: parsed.GroupByDimensions.Count > 0 ? parsed.GroupByDimensions : null,
                Where: parsed.InnerWhere);

            metricResult = await _metricQueryService.QueryMetricsAsync(user, metricRequest, ct).ConfigureAwait(false);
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
                return (["total_count"], countRows, false, countMeta);
            }

            if (parsed.OuterOrderBy is not null)
            {
                projectedRows = SemanticPostProcessor.ApplyOrderBy(projectedRows, parsed.OuterOrderBy, parsed.MergedParameters);
            }
        }

        var outputColumns = parsed.Projections.Select(p => p.OutputName).ToList();
        var metadata = BuildMetadata(parsed, metricResult);

        // Store in result cache and report cache outcome.
        if (cacheParticipating && cacheKey is not null)
        {
            var entry = new CachedSemanticExecution(outputColumns, projectedRows, metadata, _timeProvider.GetUtcNow());
            _cache!.Set(cacheKey, entry, _cacheTtl);
            var status = request.ResultCache!.Mode == WebSqlResultCacheMode.Bypass
                ? WebSqlResultCacheStatus.Bypass
                : WebSqlResultCacheStatus.Store;
            request.ResultCache.OnOutcome?.Invoke(new WebSqlResultCacheOutcome(status));
        }

        var (finalRows, truncated) = ApplyPagingAndLimits(projectedRows, request, parsed);
        return (outputColumns, finalRows, truncated, metadata);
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

    private async Task<(IReadOnlyDictionary<string, DbtMetric> Metrics, IReadOnlyList<DbtSemanticModel> Models, string ManifestVersion)> LoadTenantCatalogAsync(
        ClaimsPrincipal user,
        CancellationToken ct)
    {
        var catalogTenant = _tenancy.ResolveCallerTenant(user);
        if (catalogTenant is null)
        {
            return (new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase), [], "1.0");
        }

        var metricsList = await _catalogService.ListMetricsAsync(null, catalogTenant.Value, ct).ConfigureAwait(false);
        var modelsList = await _catalogService.ListSemanticModelsAsync(catalogTenant.Value, ct).ConfigureAwait(false);
        var version = await _catalogService.GetManifestVersionAsync(catalogTenant.Value, ct).ConfigureAwait(false);

        var metricsDict = metricsList.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        return (metricsDict, modelsList, version);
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

    private static string BuildCacheKey(
        ClaimsPrincipal user,
        TenantId tenantId,
        string manifestVersion,
        string sql,
        IReadOnlyDictionary<string, object?> parameters)
    {
        var sb = new StringBuilder();
        sb.Append(tenantId.Value ?? string.Empty).Append('|');
        sb.Append(user.GetUserSid()?.Value ?? string.Empty).Append('|');
        sb.Append(string.Join(',', user.GetUserRoles().OrderBy(r => r, StringComparer.OrdinalIgnoreCase))).Append('|');
        sb.Append(manifestVersion).Append('|');
        sb.Append(sql.Trim()).Append('|');
        foreach (var (k, v) in parameters.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append(k).Append('=').Append(JsonSerializer.Serialize(v)).Append(';');
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return "sem_websql:" + Convert.ToHexStringLower(hash);
    }
}
