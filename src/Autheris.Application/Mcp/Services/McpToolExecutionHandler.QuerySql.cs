namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Paging;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Application.Tenancy;
using TrinoSqlEngine.Ast.Emit;

public sealed partial class McpToolExecutionHandler
{
    private async Task<string> ExecuteQuerySqlAsync(
        McpToolDefinition tool,
        JsonElement root,
        McpSessionContext sessionContext,
        ClaimsPrincipal userPrincipal,
        TenantId tenantId,
        CancellationToken ct)
    {
        var sql = root.TryGetProperty("sql", out var sqlProp) && sqlProp.ValueKind == JsonValueKind.String ? sqlProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(sql))
        {
            return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing required argument 'sql'.");
        }

        string? dataSource = null;
        if (root.TryGetProperty("dataSource", out var dataSourceProp) && dataSourceProp.ValueKind != JsonValueKind.Null)
        {
            if (dataSourceProp.ValueKind != JsonValueKind.String)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'dataSource' must be a string.");
            }

            dataSource = dataSourceProp.GetString();
        }

        var webSqlOptions = _gatewayOptions?.WebSql ?? new WebSqlOptions();
        var (cap, boundedRowLimit, maxAllowedRows) = McpRowCap.ResolveSqlRowBounds(_gatewayOptions?.Mcp, webSqlOptions);

        int? requestedSize = null;
        var pageGiven = false;
        if (root.TryGetProperty("page", out var pageProp) && pageProp.ValueKind != JsonValueKind.Null)
        {
            if (pageProp.ValueKind != JsonValueKind.Object)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'page' must be an object.");
            }

            pageGiven = true;
            if (!pageProp.TryGetProperty("size", out var sizeProp)
                || sizeProp.ValueKind != JsonValueKind.Number
                || !sizeProp.TryGetInt32(out var parsedSize)
                || parsedSize < 1
                || parsedSize > maxAllowedRows)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Page size must be between 1 and the WebSQL maximum page size (WebSql:MaxAllowedRows).");
            }

            requestedSize = parsedSize;
        }

        string? next = null;
        if (root.TryGetProperty("next", out var nextProp) && nextProp.ValueKind != JsonValueKind.Null)
        {
            if (nextProp.ValueKind != JsonValueKind.String)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'next' must be a string.");
            }

            next = nextProp.GetString();
            if (string.IsNullOrWhiteSpace(next) || next.Length > Autheris.Application.Sql.Paging.WebSqlPageTokenCodec.MaxTokenLength)
            {
                return McpToolError.FailSql(new SqlPagingTokenInvalidException()).ContentJson;
            }
        }

        var datasetFacts = false;
        if (root.TryGetProperty("datasetFacts", out var factsProp) && factsProp.ValueKind != JsonValueKind.Null)
        {
            if (factsProp.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "'datasetFacts' must be a boolean.");
            }

            datasetFacts = factsProp.ValueKind == JsonValueKind.True;
        }

        if (!McpSqlParameters.TryRead(root, out var parameters))
        {
            return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, McpSqlParameters.InvalidMessage);
        }

        // The optional structured view narrows and sorts the result of the fixed statement; a refused view never reaches the pipeline.
        Autheris.Application.Sql.View.WebSqlViewPlan? viewPlan = null;
        if (root.TryGetProperty("view", out var viewProp) && viewProp.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined))
        {
            // Issue #1295: per-scope disable (reuses #1198 TableRootsOnlyScopes) — rejected before view composition.
            if (Autheris.Application.Sql.View.WebSqlViewScopePolicy.IsViewDisabled(userPrincipal, _gatewayOptions?.GraphQL?.TableRootsOnlyScopes))
            {
                return CreateMcpError(
                    sessionContext.TenantId,
                    tool.Name,
                    Autheris.Application.Sql.View.WebSqlViewException.ViewNotAllowedCode,
                    Autheris.Application.Sql.View.WebSqlViewScopePolicy.RefusalMessage);
            }

            var effectiveViewDataSource = dataSource ?? webSqlOptions.DefaultDataSourceName;
            bool viewPagingRequested = pageGiven || next is not null;
            try
            {
                viewPlan = await Autheris.Application.Sql.View.WebSqlViewComposer.PlanAsync(
                    sql,
                    viewProp,
                    (parts, token) => Autheris.Application.Sql.View.WebSqlViewCatalogColumnResolver.ResolveAsync(
                        _metadataRepo,
                        _accessDecisionPoint,
                        userPrincipal,
                        tenantId,
                        Autheris.Application.Policy.Pdp.AccessTransport.Mcp,
                        effectiveViewDataSource,
                        parts,
                        ct: token),
                    viewPagingRequested
                        ? (parts, token) => Autheris.Application.Sql.View.WebSqlViewCatalogColumnResolver.ResolvePrimaryKeyAsync(
                            _metadataRepo,
                            _accessDecisionPoint,
                            userPrincipal,
                            tenantId,
                            Autheris.Application.Policy.Pdp.AccessTransport.Mcp,
                            effectiveViewDataSource,
                            parts,
                            ct: token)
                        : null,
                    ct).ConfigureAwait(false);
            }
            catch (Autheris.Application.Sql.View.WebSqlViewException)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Invalid view specification.");
            }
        }

        GovernedSqlQueryRequest WithView(GovernedSqlQueryRequest request) => viewPlan is null ? request : viewPlan.Apply(request);

        // The executed page size: never above Mcp:MaxResultRows, the WebSQL maximum or the scope clamp, and never above what was asked.
        var executedSize = Math.Min(requestedSize ?? cap, cap);
        var sizeReduced = requestedSize is { } asked && executedSize < asked;

        var paging = pageGiven || next is not null;
        IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>? accessFacts = null;
        Action<IReadOnlyList<Autheris.Application.Sql.Tree.DatasetAccessFacts>>? onFacts = datasetFacts ? f => accessFacts = f : null;
        try
        {
            // The count is its own governed statement over the same fixed statement and filter (never the page window).
            long? totalCount = null;
            if (viewPlan?.ApplyCount(new GovernedSqlQueryRequest(sql, Parameters: parameters, DataSourceName: dataSource, RowLimit: boundedRowLimit, Transport: SqlTransports.Mcp)) is { } countRequest)
            {
                var countResult = await _sqlExecutionService.ExecuteQueryBufferedAsync(countRequest, userPrincipal, tenantId, ct).ConfigureAwait(false);
                totalCount = countResult.Rows.Count == 1 && countResult.Rows[0].Count == 1
                    ? Convert.ToInt64(countResult.Rows[0].Values.First(), System.Globalization.CultureInfo.InvariantCulture)
                    : throw new InvalidOperationException("The total count statement returned no single value.");
            }

            GovernedSqlResult sqlResult;
            var pagedRequest = WithView(new GovernedSqlQueryRequest(
                sql,
                Parameters: parameters,
                DataSourceName: dataSource,
                RowLimit: boundedRowLimit,
                Transport: SqlTransports.Mcp,
                // A token request without page.size lets the executor take size and offset from the verified token, as POST /api/v1/sql does.
                Page: next is not null && requestedSize is null ? null : new SqlPageWindow(0, executedSize, 1),
                NextToken: next)
            {
                OnDatasetFacts = onFacts,
            });
            var fallbackTruncated = false;
            try
            {
                sqlResult = await _sqlExecutionService.ExecuteQueryBufferedAsync(pagedRequest, userPrincipal, tenantId, ct).ConfigureAwait(false);
            }
            catch (SqlPagingUnsupportedException) when (!paging)
            {
                sqlResult = await _sqlExecutionService.ExecuteQueryBufferedAsync(
                    WithView(new GovernedSqlQueryRequest(sql, Parameters: parameters, DataSourceName: dataSource, RowLimit: boundedRowLimit, Transport: SqlTransports.Mcp)
                    {
                        OnDatasetFacts = onFacts,
                    }),
                    userPrincipal,
                    tenantId,
                    ct).ConfigureAwait(false);
                fallbackTruncated = sqlResult.Truncated && cap < maxAllowedRows;
            }

            // A token minted under a larger cap (or scope clamp) than the current one never returns a larger page.
            if (next is not null && requestedSize is null && sqlResult.Page is { } tokenPage && tokenPage.Size > executedSize)
            {
                return McpToolError.FailSql(new SqlPagingTokenInvalidException()).ContentJson;
            }

            McpResultMasking.Report(sqlResult.HasPolicyMaskedValues);
            McpRowContinuation.Offer(sqlResult.ResumeAfter);

            // No later trim exists: a result above the executed size is cut here and no continuation is offered.
            if (sqlResult.Rows.Count > executedSize)
            {
                sqlResult = sqlResult with
                {
                    Rows = sqlResult.Rows.Take(executedSize).ToList().AsReadOnly(),
                    RowCount = executedSize,
                    Truncated = true,
                    Next = null,
                    ResumeAfter = null
                };
            }

            if (sizeReduced || fallbackTruncated)
            {
                McpRowContinuation.ReportPageSizeCapped();
            }

            IReadOnlyDictionary<string, object?>? factsResponse = null;
            if (datasetFacts)
            {
                var tables = await Autheris.Application.Sql.Tree.SqlDatasetFacts.ResolveAsync(
                    _catalogVisibility,
                    new Autheris.Application.Catalog.Interfaces.CatalogCaller(userPrincipal, tenantId, Autheris.Application.Catalog.Interfaces.CatalogChannel.Mcp),
                    accessFacts,
                    ct).ConfigureAwait(false);
                factsResponse = Autheris.Application.Sql.Tree.SqlDatasetFacts.ToResponse(tables, sqlResult.Truncated);
            }

            return Autheris.Application.Sql.WebSqlResultJson.Serialize(sqlResult, factsResponse, totalCount);
        }
        catch (Exception ex) when (ex is SqlPagingTokenInvalidException or SqlPagingUnsupportedException)
        {
            return McpToolError.FailSql(ex).ContentJson;
        }
        catch (ArgumentException ex) when (!SqlCompilerErrorMapper.TryMap(ex, out _))
        {
            return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, McpSqlParameters.InvalidValueMessage);
        }
        catch (UnauthorizedAccessException)
        {
            return McpToolError.Serialize(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied, string.Empty);
        }
    }

    private static bool TryReadQueryDatasetRequest(
        JsonElement root,
        string tenantId,
        string toolName,
        out DatasetQueryRequest? request,
        out string? errorJson)
    {
        request = null;
        errorJson = null;

        if (!root.TryGetProperty("dataset", out var dsProp) || dsProp.ValueKind != JsonValueKind.String)
        {
            errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Missing or invalid required argument 'dataset'.");
            return false;
        }

        var dataset = dsProp.GetString();
        if (string.IsNullOrWhiteSpace(dataset) || !McpDatasetCatalog.TryParseDatasetId(dataset, out var tableId))
        {
            errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Missing or invalid required argument 'dataset'.");
            return false;
        }

        IReadOnlyList<string>? select = null;
        if (root.TryGetProperty("select", out var selProp) && selProp.ValueKind != JsonValueKind.Null)
        {
            if (selProp.ValueKind != JsonValueKind.Array)
            {
                errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'select': expected an array of strings.");
                return false;
            }

            var list = new List<string>();
            foreach (var elem in selProp.EnumerateArray())
            {
                if (elem.ValueKind != JsonValueKind.String)
                {
                    errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'select': expected an array of strings.");
                    return false;
                }

                var col = elem.GetString();
                if (!string.IsNullOrEmpty(col))
                {
                    list.Add(col);
                }
            }

            select = list;
        }

        string? filter = null;
        if (root.TryGetProperty("filter", out var fProp) && fProp.ValueKind != JsonValueKind.Null)
        {
            if (fProp.ValueKind != JsonValueKind.String)
            {
                errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'filter': expected a string.");
                return false;
            }

            filter = fProp.GetString();
        }

        string? orderBy = null;
        if (root.TryGetProperty("orderBy", out var oProp) && oProp.ValueKind != JsonValueKind.Null)
        {
            if (oProp.ValueKind != JsonValueKind.String)
            {
                errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'orderBy': expected a string.");
                return false;
            }

            orderBy = oProp.GetString();
        }

        var limit = 50;
        if (root.TryGetProperty("limit", out var lProp) && lProp.ValueKind != JsonValueKind.Null)
        {
            if (lProp.ValueKind != JsonValueKind.Number || !lProp.TryGetInt32(out limit))
            {
                errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'limit': expected an integer.");
                return false;
            }
        }

        if (Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.TryGetCurrent(out var activeScope) && limit > 0)
        {
            limit = activeScope.ClampRows(limit);
        }

        var offset = 0;
        if (root.TryGetProperty("offset", out var offProp) && offProp.ValueKind != JsonValueKind.Null)
        {
            if (offProp.ValueKind != JsonValueKind.Number || !offProp.TryGetInt32(out offset))
            {
                errorJson = CreateMcpError(tenantId, toolName, InvalidParamsCode, "Invalid argument 'offset': expected an integer.");
                return false;
            }
        }

        request = new DatasetQueryRequest(tableId, select, filter, orderBy, limit, offset, SqlTransports.Mcp);
        return true;
    }
}
