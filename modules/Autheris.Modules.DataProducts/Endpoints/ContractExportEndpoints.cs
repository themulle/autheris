namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Threading;
using System.Threading.Tasks;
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
        var yaml = await exporter.ExportAsync(datasetId, context.User, ct).ConfigureAwait(false);

        // A table that does not exist, is hidden from the caller or has no contract gives one and the same answer.
        return yaml is null ? requestContext.NotFound("The contract was not found.", context) : Results.Content(yaml, "application/yaml; charset=utf-8");
    }
}
