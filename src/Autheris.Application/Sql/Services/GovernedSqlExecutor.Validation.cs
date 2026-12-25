namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ListParameters;
using Autheris.Domain.Common;

public sealed partial class GovernedSqlExecutor
{
    internal async Task ValidateAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);

        string? requestedDs = !string.IsNullOrWhiteSpace(request.DataSourceName)
            ? _dataSourceResolver.ResolveAllowedDataSource(request.DataSourceName)
            : null;

        GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);

        var bindNames = GovernedSqlExecutionService.MergeGatewayParameters(request);
        string sqlForRewrite = GovernedSqlExecutionService.NormalizeClientParameters(request.Sql, bindNames, request.GatewayParameters, out var referencedNames);

        var referenced = referencedNames as IReadOnlySet<string> ?? new HashSet<string>(referencedNames, StringComparer.OrdinalIgnoreCase);
        var clientValues = BuildClientValues(request, referenced);
        var shapes = ClientListParameters.Shapes(clientValues, referenced);
        var nullShapes = ClientListParameters.NullShapes(clientValues, referenced);

        await _rewriter.RewriteCoreAsync(
            sqlForRewrite,
            user,
            requestedDs,
            dmlContext: null,
            ct,
            request.RowLimit,
            probeExtraRow: false,
            plannedTableRead: request.PlannedTableRead,
            gatewayLikePatternParameters: GovernedSqlExecutionService.GatewayParameterAliases(request.GatewayParameters),
            clientLists: shapes,
            clientNulls: nullShapes,
            page: request.Page,
            readOnlyRequired: request.ReadOnlyRequired,
            transport: request.Transport,
            plannedTableDecisions: request.PlannedTableDecisions,
            plannedMinGroupSize: request.PlannedMinGroupSize,
            plannedSmallGroupsReturned: request.PlannedSmallGroupsReturned,
            plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent,
            enforceStepUp: false,
            maskedAggregates: request.MaskedAggregates).ConfigureAwait(false);
    }
}
