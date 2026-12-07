using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Autheris.Modules.Dbt;

internal static partial class DbtEndpoints
{
    internal const string ProposalsRouteId = "dbt.proposals.list";

    /// <summary>
    /// Lists the pending dbt metadata proposals as one page of the common list envelope. The global gate runs first; the proposals
    /// are ordered by id and sliced only afterwards.
    /// </summary>
    internal static async Task<IResult> ListProposalsAsync(
        [FromServices] IModuleRequestContext requestContext,
        [FromServices] IDbtMetadataIngestionService dbtService,
        HttpContext context)
    {
        // Review E-7: dbt state is global and carries no table ownership; a plain DataOwner role may not read it.
        var isPrivileged = requestContext.IsGlobalGovernanceAdmin(context.User);
        if (!isPrivileged)
        {
            return requestContext.Forbidden(context);
        }

        if (!requestContext.TryReadListPage(context, ProposalsRouteId, out var page, out var problem))
        {
            return problem!;
        }

        TableIdentifier? table = null;
        if (context.Request.Query.TryGetValue("database", out var db) &&
            context.Request.Query.TryGetValue("schema", out var schema) &&
            context.Request.Query.TryGetValue("table", out var tableName))
        {
            table = new TableIdentifier(db!, schema!, tableName!);
        }

        var proposals = await dbtService.GetPendingProposalsAsync(table, ModuleListPage.RowCeiling + 1, context.RequestAborted);
        return requestContext.OkListPage(context, page!, proposals, static p => p.Id.ToString("D"));
    }
}
