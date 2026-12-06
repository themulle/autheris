namespace Autheris.Application.Products;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using System.Threading;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Carries the decisions of one product definer load to the per-source reads of that load. The federation path authorizes the base objects once
/// (as the product); the per-source read runs deeper in the call chain and would otherwise decide the same tables again for the product principal,
/// which holds no grant. The scope is entered only by the definer path, matches the definer principal by instance, never outlives the load and is
/// consulted only by the SQL rewriter for planned SELECT reads of declared base objects.
/// </summary>
internal sealed class ProductDefinerReadScope : IDisposable
{
    private static readonly AsyncLocal<ProductDefinerReadScope?> Current = new();

    private readonly ProductDefiner _definer;
    private readonly FrozenDictionary<TableIdentifier, TableAccessDecision> _decisions;
    private volatile bool _disposed;

    private ProductDefinerReadScope(ProductDefiner definer, FrozenDictionary<TableIdentifier, TableAccessDecision> decisions)
    {
        _definer = definer;
        _decisions = decisions;
    }

    internal static bool IsActive => Current.Value is { _disposed: false };

    internal static ProductDefinerReadScope Enter(ProductDefiner definer, IReadOnlyDictionary<TableIdentifier, TableAccessDecision> decisions)
    {
        ArgumentNullException.ThrowIfNull(definer);
        ArgumentNullException.ThrowIfNull(decisions);
        if (Current.Value is { _disposed: false })
        {
            throw new InvalidOperationException("A product definer read scope is already active.");
        }

        var kept = new Dictionary<TableIdentifier, TableAccessDecision>();
        foreach (var decision in decisions.Values)
        {
            if (decision.EvaluatedAsProductDefiner && IsDeclaredBaseObject(definer, decision.Table))
            {
                kept[decision.Table] = decision;
            }
        }

        var scope = new ProductDefinerReadScope(definer, kept.ToFrozenDictionary());
        Current.Value = scope;
        return scope;
    }

    internal static bool TryGetDecision(ClaimsPrincipal user, TenantId tenantId, TableMetadata table, [NotNullWhen(true)] out TableAccessDecision? decision)
    {
        decision = null;
        var scope = Current.Value;
        if (scope is null || scope._disposed || table is null)
        {
            return false;
        }

        var definer = scope._definer;
        if (!ReferenceEquals(user, definer.Principal) || tenantId != definer.Tenant)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(table.OwnerTenantId) &&
            !string.Equals(table.OwnerTenantId, definer.Tenant.Value, StringComparison.Ordinal))
        {
            return false;
        }

        if (ProductSource.IsProductSource(table.Identifier.Domain))
        {
            return false;
        }

        return scope._decisions.TryGetValue(table.Identifier, out decision);
    }

    public void Dispose()
    {
        _disposed = true;
        if (ReferenceEquals(Current.Value, this))
        {
            Current.Value = null;
        }
    }

    private static bool IsDeclaredBaseObject(ProductDefiner definer, TableIdentifier identifier)
    {
        foreach (var b in definer.Product.BaseObjects)
        {
            if (string.Equals(b.Domain, identifier.Domain, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.Schema, identifier.Schema, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.TableName, identifier.TableName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
