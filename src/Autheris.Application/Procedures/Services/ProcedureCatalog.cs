namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Visible Active procedures; an evaluation failure omits that procedure and never reaches the caller.</summary>
public sealed class ProcedureCatalog(IProcedureRegistry registry, IProcedureExecutionService execution) : IProcedureCatalog
{
    public async Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct)
    {
        var visible = new List<RegisteredProcedure>();
        foreach (var registered in registry.GetAll())
        {
            if (await IsVisibleAsync(registered, user, tenantId, ct).ConfigureAwait(false))
            {
                visible.Add(registered);
            }
        }

        return visible;
    }

    public async Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
        registry.TryGet(tenantId, name, out var registered) && registered != null && await IsVisibleAsync(registered, user, tenantId, ct).ConfigureAwait(false)
            ? registered
            : null;

    /// <summary>
    /// Returns all active read-only registered procedures in stable ordinal name order for global schema generation
    /// (such as GraphQL). Caller visibility and consent remain enforced per request at execution time.
    /// </summary>
    public static IReadOnlyList<RegisteredProcedure> ListActiveReadOnly(IProcedureRegistry? registry)
    {
        if (registry is null)
        {
            return [];
        }

        var result = new List<RegisteredProcedure>();
        foreach (var registered in registry.GetAll())
        {
            if (registered.State == ProcedureState.Active && registered.Definition.Mode == ProcedureMode.Read)
            {
                result.Add(registered);
            }
        }

        result.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.Definition.Name, b.Definition.Name));
        return result;
    }

    private async Task<bool> IsVisibleAsync(RegisteredProcedure registered, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct)
    {
        if (registered.State != ProcedureState.Active)
        {
            return false;
        }

        if (registered.Definition.TenantId is { } procTenant &&
            !string.Equals(procTenant, tenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            return await execution.IsVisibleAsync(registered, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}
