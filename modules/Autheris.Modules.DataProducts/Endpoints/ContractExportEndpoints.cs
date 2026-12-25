namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Audit;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Export;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>The ODCS export route of a table contract.</summary>
internal static class ContractExportEndpoints
{
    internal const string CatalogReadPolicy = "CatalogRead";

    public static void Map(RouteGroupBuilder group)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapGet("/contracts/{datasetId}/export", ExportAsync)
            .RequireAuthorization(CatalogReadPolicy)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.ContractExported);
    }

    internal static async Task<IResult> ExportAsync(HttpContext context, string datasetId, [FromServices] OdcsExporter exporter, [FromServices] IModuleRequestContext requestContext, CancellationToken ct)
    {
        try
        {
            var yaml = await exporter.ExportAsync(datasetId, context.User, ct).ConfigureAwait(false);

            // A table that does not exist, is hidden from the caller or has no contract gives one and the same answer.
            return yaml is null ? requestContext.NotFound("The contract was not found.", context) : Results.Content(yaml, "application/yaml; charset=utf-8");
        }
        catch (DiscoveryStatusException ex)
        {
            context.Response.Headers.RetryAfter = (ex.RetryAfterSeconds ?? 1).ToString(CultureInfo.InvariantCulture);
            return requestContext.Problem(StatusCodes.Status429TooManyRequests, ModuleErrorCodes.RateLimitExceeded, "Catalog discovery rate limit exceeded. Retry later.", context);
        }
    }
}
