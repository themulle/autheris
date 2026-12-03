namespace Autheris.Application.Procedures.Interfaces;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Optional pre-filters and pre-loaded table metadata snapshot used to narrow procedure visibility evaluation.
/// </summary>
public sealed record ProcedureVisibilityQuery(
    string? Domain = null,
    string? Name = null,
    ProcedureMode? Mode = null,
    IReadOnlyDictionary<TableIdentifier, TableMetadata>? KnownTables = null,
    bool RestrictToKnownTables = false,
    bool ExcludeProjectedProductProcedures = false);

/// <summary>
/// The single visibility path to registered procedures: only Active procedures the caller may see are returned.
/// Unknown, inactive and invisible procedures are indistinguishable (<c>null</c>).
/// </summary>
public interface IProcedureCatalog
{
    Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct);

    Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        ProcedureVisibilityQuery? query,
        CancellationToken ct) =>
        ListVisibleAsync(user, tenantId, ct);

    Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct);

    Task<RegisteredProcedure?> FindVisibleAsync(
        string name,
        ClaimsPrincipal user,
        TenantId tenantId,
        ProcedureVisibilityQuery? query,
        CancellationToken ct) =>
        FindVisibleAsync(name, user, tenantId, ct);
}
