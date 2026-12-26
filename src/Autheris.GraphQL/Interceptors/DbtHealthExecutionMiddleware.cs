namespace Autheris.GraphQL.Interceptors;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Security;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.Extensions.DependencyInjection;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;
using RequestContext = HotChocolate.Execution.RequestContext;

public sealed partial class DbtHealthExecutionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IDbtHealthCircuitBreaker _circuitBreaker;

    public DbtHealthExecutionMiddleware(RequestDelegate next, IDbtHealthCircuitBreaker circuitBreaker)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _circuitBreaker = circuitBreaker ?? throw new ArgumentNullException(nameof(circuitBreaker));
    }

    public async ValueTask InvokeAsync(RequestContext context)
    {
        DocumentNode? doc = context.OperationDocumentInfo?.Document;
        if (doc == null && context.Request.Document is IOperationDocumentNodeProvider nodeProvider)
        {
            doc = nodeProvider.Document;
        }

        if (doc == null && context.Request.Document is not null)
        {
            try
            {
                var docStr = context.Request.Document.ToString();
                if (!string.IsNullOrWhiteSpace(docStr))
                {
                    doc = Utf8GraphQLParser.Parse(docStr);
                }
            }
            catch
            {
                // Ignore parse errors, let downstream pipeline handle them
            }
        }

        if (doc == null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        Microsoft.AspNetCore.Http.HttpContext? httpContext = null;
        if (context.ContextData.TryGetValue("HttpContext", out var hcObj) && hcObj is Microsoft.AspNetCore.Http.HttpContext hc)
        {
            httpContext = hc;
        }
        else
        {
            var accessor = context.RequestServices.GetService<Microsoft.AspNetCore.Http.IHttpContextAccessor>();
            httpContext = accessor?.HttpContext;
        }

        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.ResolveOrNull(context, httpContext);

        // GQL-12: Do not disclose dbt quarantine status before authentication
        if (principal == null || principal.Identity?.IsAuthenticated != true)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var accessResolver = context.RequestServices.GetService<ITableAccessResolver>();
        var tableRepo = context.RequestServices.GetService<ITableMetadataRepository>();
        var ownershipRepo = context.RequestServices.GetService<IContainerOwnership>();

        var targetMap = context.RequestServices.GetService<IDbtTestTargetMap>();

        // 1. Collect the tables the operation reads: catalog root fields and registered relations resolve to their real table ids;
        // other root fields and name/table arguments stay model names. Columns and other nested fields are never models.
        System.Text.Json.JsonElement? rawVariables = (context.Request as OperationRequest)?.VariableValues?.Document.RootElement;
        var referenced = ReferencedTableCollector.Collect(doc, context.Schema, context.VariableValues, rawVariables);
        var degradedModels = new List<DbtHealthState>();

        // 2. Check health for each referenced table or model
        foreach (var candidate in BuildHealthCandidates(referenced, targetMap))
        {
            // The first key that is not healthy decides; otherwise the first key's (healthy) state stands.
            DbtHealthState? health = null;
            var tableId = default(TableIdentifier);
            foreach (var key in candidate.HealthKeys)
            {
                var state = await _circuitBreaker.GetTableHealthAsync(key, context.RequestAborted).ConfigureAwait(false);
                if (health is null || state.Status != DbtModelHealthStatus.Healthy)
                {
                    health = state;
                    tableId = key;
                }

                if (state.Status != DbtModelHealthStatus.Healthy)
                {
                    break;
                }
            }

            if (health is null)
            {
                continue;
            }

            var modelName = candidate.Label;
            bool isPrivileged = false;
            if (health.Status == DbtModelHealthStatus.Quarantined || health.Status == DbtModelHealthStatus.Degraded)
            {
                var targetTable = candidate.Table
                    ?? await ResolveTargetTableAsync(tableRepo, tableId, modelName, context.RequestAborted).ConfigureAwait(false);
                bool isGlobalAdmin = Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasGatewayRole(principal, Autheris.Domain.Security.GatewayRole.GovernanceAdmin) ||
                                     Autheris.Domain.Security.GatewayAdminPolicy.IsGatewayAdmin(principal);
                bool isTableOwner = false;
                if (!isGlobalAdmin && ownershipRepo != null && principal.GetUserSid() is { } userSid)
                {
                    try
                    {
                        isTableOwner = await ownershipRepo.IsAuthorizedApproverForTableAsync(targetTable, userSid, context.RequestAborted).ConfigureAwait(false);
                    }
                    catch
                    {
                        isTableOwner = false;
                    }
                }

                isPrivileged = isGlobalAdmin || isTableOwner;
                if (!isPrivileged)
                {
                    if (accessResolver == null)
                    {
                        // Do not disclose quarantine or degraded status if access cannot be verified; pass through to downstream
                        continue;
                    }

                    try
                    {
                        var access = await accessResolver.ResolveTableAccessAsync(principal, targetTable, null, null, context.RequestAborted).ConfigureAwait(false);
                        if (!access.Decision.IsAllowed && !TableQuarantine.Denies(access.Decision))
                        {
                            // Do not disclose quarantine or degraded status to unauthorized callers; pass through to downstream pipeline
                            continue;
                        }
                    }
                    catch
                    {
                        // Table unknown or unresolvable; pass through to downstream
                        continue;
                    }
                }
            }

            if (health.Status == DbtModelHealthStatus.Quarantined)
            {
                var errBuilder = ErrorBuilder.New()
                    .SetMessage(GraphQlGateErrorCodes.FixedMessage(GraphQlGateErrorCodes.TableInQuarantine))
                    .SetCode(GraphQlGateErrorCodes.TableInQuarantine)
                    .SetExtension("table", modelName)
                    .SetExtension("dbtHealthStatus", "Quarantined")
                    .SetExtension("httpStatusCode", 400);

                if (isPrivileged)
                {
                    errBuilder.SetExtension("activeFailures", health.ActiveFailures.Select(f => new
                    {
                        testName = f.TestName,
                        columnName = f.ColumnName,
                        severity = f.Severity,
                        message = f.Message,
                        failedRowsCount = f.FailedRowsCount
                    }).ToList());
                }

                if (httpContext != null)
                {
                    HttpResponseGuard.SetStatus(httpContext, Microsoft.AspNetCore.Http.StatusCodes.Status400BadRequest);
                }
                context.Result = OperationResult.FromError(errBuilder.Build());
                return;
            }

            if (health.Status == DbtModelHealthStatus.Degraded)
            {
                degradedModels.Add(health);
            }
        }

        // 3. Execute downstream pipeline
        await _next(context).ConfigureAwait(false);

        // 4. Enrich result with health warnings if any models were degraded
        if (degradedModels.Count > 0 && context.Result is OperationResult opResult)
        {
            var healthWarning = new Dictionary<string, object?>
            {
                ["status"] = "DEGRADED",
                ["degradedModelsCount"] = degradedModels.Count,
                ["warnings"] = degradedModels.Select(d => new
                {
                    table = d.Table.TableName,
                    failures = d.ActiveFailures.Select(f => f.TestName).ToList()
                }).ToList()
            };

            var extensions = opResult.Extensions ?? HotChocolate.Collections.Immutable.ImmutableOrderedDictionary<string, object?>.Empty;
            opResult.Extensions = extensions.SetItem("dbt_health", healthWarning);
        }
    }

    private static async Task<TableIdentifier> ResolveTargetTableAsync(
        ITableMetadataRepository? tableRepo,
        TableIdentifier fallback,
        string modelName,
        System.Threading.CancellationToken ct)
    {
        if (tableRepo == null)
        {
            return fallback;
        }

        try
        {
            if (TableIdentifier.TryParse(modelName, out var parsedTable))
            {
                var exact = await tableRepo.GetTableMetadataAsync(parsedTable, ct).ConfigureAwait(false);
                if (exact != null)
                {
                    return exact.Identifier;
                }
            }
            else if (!string.IsNullOrWhiteSpace(modelName) &&
                     modelName.AsSpan().IndexOfAny('\0', '\r', '\n') < 0)
            {
                var prefix = modelName.Length <= Autheris.Application.Catalog.CatalogTableQuery.MaxFilterLength
                    ? modelName
                    : modelName[..Autheris.Application.Catalog.CatalogTableQuery.MaxFilterLength];
                var match = await Autheris.Application.Catalog.CatalogTablePageReader.FindFirstAsync(
                    tableRepo,
                    new Autheris.Application.Catalog.CatalogTableQuery(
                        NamePrefix: prefix,
                        Limit: Autheris.Application.Catalog.CatalogTableQuery.MaxLimit),
                    t => string.Equals(t.Identifier.TableName, modelName, StringComparison.OrdinalIgnoreCase),
                    ct: ct).ConfigureAwait(false);
                if (match != null)
                {
                    return match.Identifier;
                }
            }
        }
        catch
        {
            // Ignore catalog lookup error
        }

        return fallback;
    }
}
