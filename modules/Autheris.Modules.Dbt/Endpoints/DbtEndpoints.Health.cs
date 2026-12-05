namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;

internal static partial class DbtEndpoints
{
    internal static async Task<IResult> HandleGetHealthAsync(
        [FromServices] IModuleRequestContext requestContext,
        HttpContext context,
        [FromServices] IDbtHealthCircuitBreaker circuitBreaker,
        [FromServices] IDbtTestTargetMap? testTargetMap = null)
    {
        if (!TryAuthorizeHealthAccess(context, requestContext, out var isGlobalAdmin))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var reqTenant = requestContext.GetRequestTenant(context);

        if (context.Request.Query.TryGetValue("table", out var tableValues) && !string.IsNullOrWhiteSpace(tableValues))
        {
            if (!TryResolveAuthorizedHealthTable(
                    context,
                    requestContext,
                    testTargetMap,
                    isGlobalAdmin,
                    reqTenant,
                    tableValues,
                    out var tableId,
                    out var errorResult))
            {
                return errorResult!;
            }

            var health = await circuitBreaker.GetTableHealthAsync(tableId, context.RequestAborted);
            return Results.Ok(health);
        }

        // Intended: a caller that is not a global governance admin only sees its own request tenant. The tenant is forced on the single-table read, the list and the reset,
        // so a DbtAdmin of one tenant cannot read or reset another tenant's health.
        var allStates = await circuitBreaker.GetAllHealthStatesAsync(context.RequestAborted);
        var visibleStates = new Dictionary<string, DbtHealthState>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, state) in allStates)
        {
            if (!isGlobalAdmin &&
                (!string.Equals(key.Domain, reqTenant.Value, StringComparison.OrdinalIgnoreCase) ||
                 !string.Equals(state.Table.Domain, reqTenant.Value, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            visibleStates[key.ToString()] = state;
        }

        return Results.Ok(visibleStates);
    }

    internal static async Task<IResult> HandleResetHealthAsync(
        [FromServices] IModuleRequestContext requestContext,
        HttpContext context,
        [FromServices] IDbtHealthCircuitBreaker circuitBreaker,
        [FromServices] IDbtTestTargetMap? testTargetMap = null)
    {
        if (!TryAuthorizeHealthAccess(context, requestContext, out var isGlobalAdmin))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (context.Request.Query.TryGetValue("table", out var tableValues) && !string.IsNullOrWhiteSpace(tableValues))
        {
            var reqTenant = requestContext.GetRequestTenant(context);
            if (!TryResolveAuthorizedHealthTable(
                    context,
                    requestContext,
                    testTargetMap,
                    isGlobalAdmin,
                    reqTenant,
                    tableValues,
                    out var tableId,
                    out var errorResult))
            {
                return errorResult!;
            }

            await circuitBreaker.ResetTableHealthAsync(tableId, context.RequestAborted);
            return Results.Ok(new { message = $"Table '{tableId}' health reset to healthy." });
        }

        // Intended: reset-all has no tenant filter, so it needs a global governance admin; a tenant-scoped DbtAdmin can only reset a single table of its tenant.
        // Resetting all health states is a global action reserved to canonical ClusterAdmin.
        if (!isGlobalAdmin)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        await circuitBreaker.ResetAllAsync(context.RequestAborted);
        return Results.Ok(new { message = "All table health states reset to healthy." });
    }

    private static bool TryAuthorizeHealthAccess(
        HttpContext context,
        IModuleRequestContext requestContext,
        out bool isGlobalAdmin)
    {
        isGlobalAdmin = requestContext.IsGlobalGovernanceAdmin(context.User);
        var isDbtAdmin = context.User?.IsInRole("DbtAdmin") == true;
        return isGlobalAdmin || isDbtAdmin;
    }

    private static bool TryResolveAuthorizedHealthTable(
        HttpContext context,
        IModuleRequestContext requestContext,
        IDbtTestTargetMap? testTargetMap,
        bool isGlobalAdmin,
        TenantId reqTenant,
        StringValues tableValues,
        out TableIdentifier tableId,
        out IResult? errorResult)
    {
        tableId = default;
        errorResult = null;

        if (tableValues.Count != 1)
        {
            errorResult = requestContext.BadRequest(
                "INVALID_QUERY_PARAMETER",
                "Query parameter 'table' must not be specified multiple times.",
                context);
            return false;
        }

        var tableName = tableValues.ToString().Trim();
        var hasDatabaseQuery = context.Request.Query.TryGetValue("database", out var dbValues) &&
                               !string.IsNullOrWhiteSpace(dbValues);

        if (!isGlobalAdmin)
        {
            if (hasDatabaseQuery &&
                (dbValues.Count != 1 ||
                 !string.Equals(dbValues.ToString().Trim(), reqTenant.Value, StringComparison.OrdinalIgnoreCase)))
            {
                errorResult = Results.StatusCode(StatusCodes.Status403Forbidden);
                return false;
            }

            if (!TryReadOptionalSingleQueryValue(context, requestContext, "schema", out var hasSchemaQuery, out var requestedSchema, out errorResult))
            {
                return false;
            }

            var effectiveSchema = hasSchemaQuery ? requestedSchema! : "default";
            if (testTargetMap != null && testTargetMap.TryResolveModel(reqTenant, tableName, out var resolvedId))
            {
                if (string.IsNullOrWhiteSpace(resolvedId.Domain) ||
                    !string.Equals(resolvedId.Domain, reqTenant.Value, StringComparison.OrdinalIgnoreCase))
                {
                    errorResult = Results.StatusCode(StatusCodes.Status403Forbidden);
                    return false;
                }

                if (!hasSchemaQuery || string.Equals(resolvedId.Schema, effectiveSchema, StringComparison.OrdinalIgnoreCase))
                {
                    tableId = resolvedId;
                    return true;
                }
            }

            return TryCreateValidatedTableIdentifier(reqTenant.Value, effectiveSchema, tableName, requestContext, context, out tableId, out errorResult);
        }

        if (!TryReadOptionalSingleQueryValue(context, requestContext, "database", out hasDatabaseQuery, out var requestedDb, out errorResult) ||
            !TryReadOptionalSingleQueryValue(context, requestContext, "schema", out var hasGlobalSchema, out var requestedGlobalSchema, out errorResult))
        {
            return false;
        }

        var targetDb = hasDatabaseQuery ? requestedDb! : reqTenant.Value;
        var targetSchema = hasGlobalSchema ? requestedGlobalSchema! : "default";

        if (!hasGlobalSchema && testTargetMap != null)
        {
            if (hasDatabaseQuery)
            {
                if (TenantId.TryParse(targetDb, out var targetTenant) &&
                    testTargetMap.TryResolveModel(targetTenant, tableName, out var targetResolved) &&
                    string.Equals(targetResolved.Domain, targetDb, StringComparison.OrdinalIgnoreCase))
                {
                    tableId = targetResolved;
                    return true;
                }

                if (testTargetMap.TryResolveModel(reqTenant, tableName, out var reqResolved) &&
                    string.Equals(reqResolved.Domain, targetDb, StringComparison.OrdinalIgnoreCase))
                {
                    tableId = reqResolved;
                    return true;
                }
            }
            else if (testTargetMap.TryResolveModel(reqTenant, tableName, out var resolvedId))
            {
                tableId = resolvedId;
                return true;
            }
        }
        else if (!hasDatabaseQuery && hasGlobalSchema && testTargetMap != null &&
                 testTargetMap.TryResolveModel(reqTenant, tableName, out var schemaResolved) &&
                 string.Equals(schemaResolved.Schema, targetSchema, StringComparison.OrdinalIgnoreCase))
        {
            tableId = schemaResolved;
            return true;
        }

        return TryCreateValidatedTableIdentifier(targetDb, targetSchema, tableName, requestContext, context, out tableId, out errorResult);
    }

    private static bool TryReadOptionalSingleQueryValue(
        HttpContext context,
        IModuleRequestContext requestContext,
        string paramName,
        out bool hasValue,
        out string? value,
        out IResult? errorResult)
    {
        errorResult = null;
        if (context.Request.Query.TryGetValue(paramName, out var rawValues) && !string.IsNullOrWhiteSpace(rawValues))
        {
            if (rawValues.Count != 1)
            {
                hasValue = false;
                value = null;
                errorResult = requestContext.BadRequest(
                    "INVALID_QUERY_PARAMETER",
                    $"Query parameter '{paramName}' must not be specified multiple times.",
                    context);
                return false;
            }

            hasValue = true;
            value = rawValues.ToString().Trim();
            return true;
        }

        hasValue = false;
        value = null;
        return true;
    }

    private static bool TryCreateValidatedTableIdentifier(
        string database,
        string schema,
        string tableName,
        IModuleRequestContext requestContext,
        HttpContext context,
        out TableIdentifier tableId,
        out IResult? errorResult)
    {
        if (!TableIdentifier.TryCreate(database, schema, tableName, out tableId))
        {
            errorResult = requestContext.BadRequest(
                "INVALID_TABLE_IDENTIFIER",
                "Query parameters do not form a valid table identifier.",
                context);
            return false;
        }

        errorResult = null;
        return true;
    }
}
