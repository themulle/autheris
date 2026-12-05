namespace Autheris.Application.Sql.Functions;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using TrinoSqlEngine.Functions;

/// <summary>Lists the WebSQL functions permitted for a set of visible data sources.</summary>
public interface IWebSqlFunctionReferenceService
{
    /// <summary>
    /// Resolves the function set for <paramref name="sources"/> (none = core only). Any unknown, invisible, malformed or surplus source
    /// throws one <see cref="WebSqlTableDeniedException"/> with a fixed message.
    /// </summary>
    Task<SqlFunctionSet> ResolveAsync(IReadOnlyList<string> sources, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct);

    /// <summary>Answers a <c>SHOW FUNCTIONS</c> statement as a result set.</summary>
    Task<GovernedSqlResult> ShowAsync(string sql, ClaimsPrincipal user, TenantId tenantId, int? rowLimit, CancellationToken ct);
}
