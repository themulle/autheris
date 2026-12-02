namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;

/// <summary>
/// Executes WebSQL queries targeting the semantic layer (<c>semantic.metrics</c>, <c>semantic.&lt;model&gt;</c>,
/// or <c>semantic.&lt;tenant_schema&gt;.&lt;model&gt;</c>) with full WebSQL and governance parity
/// (bound parameters, optional filters, <c>view</c>, result cache, paging, aggregate-only grants, RLS, masking,
/// minimum group size, audit, and ad-hoc/post-processing certification tracking).
/// </summary>
public interface ISemanticWebSqlExecutionService
{
    bool CanHandle(string? sql);

    Task ExecuteGovernedQueryAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
        CancellationToken ct = default);

    Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default);

    Task ValidateAsync(
        string rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default);
}
