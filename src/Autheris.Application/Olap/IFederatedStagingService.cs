namespace Autheris.Application.Olap;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Domain.Model;
using TrinoSqlEngine.Analysis;

/// <summary>
/// Issue #124: Key-set pushdown plan for cross-source equi-join dependency. <see cref="BindsHttpArgument"/> (#1924): the driven table is a
/// declarative HTTP table and <see cref="DrivenKeyColumn"/> is the operation argument the driving keys are bound to.
/// </summary>
public sealed record KeySetPlanInfo(
    string DrivingStagingName,
    TableIdentifier DrivingTableIdentifier,
    string DrivingKeyColumn,
    string DrivenKeyColumn,
    bool BindsHttpArgument = false);

public sealed record StagingTableRequest(
    TableAccessTarget Reference,
    TableMetadata Metadata,
    TableAccessDecision Decision,
    string StagingName,
    IReadOnlyList<string> Projection,
    TableFilterClause? PushdownFilter = null,
    VirtualFilterTablePlan? VirtualFilterPlan = null,
    PushedParameterAudit? ParameterAudit = null,
    KeySetPlanInfo? KeySetPlan = null,
    Autheris.Application.Sql.Federation.Subtrees.SubtreeExecutionPlan? Subtree = null,
    IReadOnlyDictionary<string, object?>? HttpOperationArguments = null);

public sealed record FederationBudget(
    int MaxTableCount,
    int MaxStagedRowsPerTable,
    int MaxTotalStagedRows,
    long MaxStagedBytesPerTable,
    long MaxTotalStagedBytes,
    int TimeoutSeconds,
    int MaxParallelSourceReads,
    string? AuditCorrelationId = null);

public interface IFederatedStagingService
{
    Task<IReadOnlyList<OlapTableSource>> StageAsync(
        IReadOnlyList<StagingTableRequest> tables,
        ClaimsPrincipal user,
        FederationBudget budget,
        CancellationToken ct = default);
}
