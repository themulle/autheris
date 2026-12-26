namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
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
        if (!TryAuthorizeHealthAccess(context, requestContext, out _))
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        if (context.Request.Query.TryGetValue("table", out var tableValues) && !string.IsNullOrWhiteSpace(tableValues))
        {
            await (testTargetMap?.RefreshAsync(context.RequestAborted) ?? Task.CompletedTask);
            if (!TryResolveHealthTable(
                    context,
                    requestContext,
                    testTargetMap,
                    tableValues,
                    out var tableId,
                    out var errorResult))
            {
                return errorResult!;
            }

            var health = await circuitBreaker.GetTableHealthAsync(tableId, context.RequestAborted);
            return Results.Ok(health);
        }

        var allStates = await circuitBreaker.GetAllHealthStatesAsync(context.RequestAborted);
        var visibleStates = new Dictionary<string, DbtHealthState>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, state) in allStates)
        {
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
            await (testTargetMap?.RefreshAsync(context.RequestAborted) ?? Task.CompletedTask);
            if (!TryResolveHealthTable(
                    context,
                    requestContext,
                    testTargetMap,
                    tableValues,
                    out var tableId,
                    out var errorResult))
            {
                return errorResult!;
            }

            await circuitBreaker.ResetTableHealthAsync(tableId, context.RequestAborted);
            return Results.NoContent();
        }

        // Intended: resetting all health states is a global action reserved to a global governance admin; a DbtAdmin resets single tables.
        if (!isGlobalAdmin)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        await circuitBreaker.ResetAllAsync(context.RequestAborted);
        return Results.NoContent();
    }

    private static bool TryAuthorizeHealthAccess(
        HttpContext context,
        IModuleRequestContext requestContext,
        out bool isGlobalAdmin)
    {
        isGlobalAdmin = requestContext.IsGlobalGovernanceAdmin(context.User);
        var isDbtAdmin = Autheris.Application.Security.ControlPlanePrivileges.IsDbtAdministrator(context.User);
        return isGlobalAdmin || isDbtAdmin;
    }

    private static bool TryResolveHealthTable(
        HttpContext context,
        IModuleRequestContext requestContext,
        IDbtTestTargetMap? testTargetMap,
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
        if (!TryReadOptionalSingleQueryValue(context, requestContext, "database", out var hasDatabaseQuery, out var requestedDb, out errorResult) ||
            !TryReadOptionalSingleQueryValue(context, requestContext, "schema", out var hasSchemaQuery, out var requestedSchema, out errorResult))
        {
            return false;
        }

        var targetSchema = hasSchemaQuery ? requestedSchema! : "default";
        if (testTargetMap != null &&
            testTargetMap.TryResolveModel(tableName, out var resolvedId) &&
            (!hasDatabaseQuery || string.Equals(resolvedId.Domain, requestedDb, StringComparison.OrdinalIgnoreCase)) &&
            (!hasSchemaQuery || string.Equals(resolvedId.Schema, targetSchema, StringComparison.OrdinalIgnoreCase)))
        {
            tableId = resolvedId;
            return true;
        }

        if (!hasDatabaseQuery)
        {
            errorResult = requestContext.BadRequest(
                "INVALID_QUERY_PARAMETER",
                "Query parameter 'database' is required for a table that is not a known dbt model.",
                context);
            return false;
        }

        return TryCreateValidatedTableIdentifier(requestedDb!, targetSchema, tableName, requestContext, context, out tableId, out errorResult);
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
