namespace Autheris.Application.Services;

using Autheris.Application.Catalog.Semantic;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// F-CONS-04 / MCP-1: which catalog tables and columns a non-admin subject may discover. Shared by the GraphQL
/// <c>catalog</c> query and the MCP resources so both apply the same rules:
/// a table is visible with at least one active Allow consent of the subject and no unconditional Deny;
/// a column is visible when no Deny consent denies it and an Allow consent grants it (or grants the whole table).
/// </summary>
public static class CatalogVisibility
{
    public static string ComputeAccessStatus(
        TableIdentifier table,
        IEnumerable<Consent> activeConsents,
        IEnumerable<ConsentRequest>? pendingRequests = null,
        bool isAdmin = false)
    {
        if (isAdmin)
        {
            return "GRANTED";
        }

        var hasAllow = activeConsents.Any(c =>
            c.TableIdentifier == table &&
            c.Effect == ConsentEffect.Allow &&
            (c.WriteRules.Count == 0 || c.ColumnRules.Count > 0));

        var hasUnconditionalDeny = activeConsents.Any(c =>
            c.TableIdentifier == table &&
            c.Effect == ConsentEffect.Deny &&
            c.RowFilters.Count == 0 &&
            c.ColumnRules.Count == 0);

        if (hasAllow && !hasUnconditionalDeny)
        {
            return "GRANTED";
        }

        if (pendingRequests != null && pendingRequests.Any(r =>
            r.TableIdentifier == table &&
            (r.Status.StartsWith("PENDING", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(r.Status, "ESCALATED", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(r.Status, "SUBMITTED", StringComparison.OrdinalIgnoreCase))))
        {
            return "PENDING";
        }

        return "NONE";
    }

    /// <summary>
    /// Tables a non-admin subject may reach through data access. A table with an active Allow consent (and no unconditional Deny) takes the
    /// consent path (<see cref="CatalogView.Granted"/>, columns per consent); a table without Allow consent is dropped. Every returned row
    /// carries an explicit <see cref="CatalogView"/>. Authorized discovery has its own decision path and does not use this filter.
    /// </summary>
    public static IReadOnlyList<TableMetadata> FilterForSubject(
        IEnumerable<TableMetadata> allTables,
        IEnumerable<Consent> activeConsents,
        IReadOnlySet<string>? callerScopes = null)
    {
        ArgumentNullException.ThrowIfNull(allTables);
        ArgumentNullException.ThrowIfNull(activeConsents);

        // #112 A1-13 (defence in depth): a virtual table outside the domain schema is dropped before any consent or tier is looked at.
        allTables = DropForeignVirtualTables(allTables);

        var consents = activeConsents.ToList();

        var allowedTableIds = consents
            .Where(c => c.Effect == ConsentEffect.Allow && (c.WriteRules.Count == 0 || c.ColumnRules.Count > 0))
            .Select(c => c.TableIdentifier)
            .ToHashSet();

        var unconditionallyDeniedTableIds = consents
            .Where(c => c.Effect == ConsentEffect.Deny && c.RowFilters.Count == 0 && c.ColumnRules.Count == 0)
            .Select(c => c.TableIdentifier)
            .ToHashSet();

        var consentsByTable = consents
            .GroupBy(c => c.TableIdentifier)
            .ToDictionary(g => g.Key, g => g.ToList());

        var visible = new List<TableMetadata>();
        foreach (var table in allTables)
        {
            var isAllowed = allowedTableIds.Contains(table.Identifier) && !unconditionallyDeniedTableIds.Contains(table.Identifier);
            if (!isAllowed)
            {
                continue;
            }

            var tableConsents = consentsByTable.TryGetValue(table.Identifier, out var tc) ? tc : [];
            var tableAllows = tableConsents.Where(c => c.Effect == ConsentEffect.Allow && (c.WriteRules.Count == 0 || c.ColumnRules.Count > 0)).ToList();

            // Issue #127: scope-aware like the data path. A Deny column rule of any consent (SR15-52: also of an Allow consent) hides the
            // column only for callers it applies to (unscoped, or one of its scopes is held); an Allow consent shows it when its resolved level is not Deny.
            // callerScopes null or empty = base rules only (scope-only grants stay hidden, issue #116).
            var deniedColumns = tableConsents
                .SelectMany(c => c.ColumnRules)
                .Where(cr => cr.AccessLevel == ColumnAccessLevel.Deny && ConsentResolutionService.RuleAppliesToScopes(cr, callerScopes))
                .Select(cr => cr.ColumnName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (table.ColumnMaskingRules != null)
            {
                foreach (var (colName, rule) in table.ColumnMaskingRules)
                {
                    if (string.Equals(rule.RuleType, "DENY", StringComparison.OrdinalIgnoreCase))
                    {
                        deniedColumns.Add(colName);
                    }
                }
            }

            var visibleColumns = table.Columns
                .Where(c => !deniedColumns.Contains(c.ColumnName) &&
                            tableAllows.Any(a => ConsentResolutionService.ResolveConsentColumnLevel(a, c.ColumnName, callerScopes) != ColumnAccessLevel.Deny))
                .ToList();

            var withheld = visibleColumns.Count == table.Columns.Count
                ? table.WithheldColumns
                : [.. table.WithheldColumns, .. table.Columns.Except(visibleColumns).Select(c => c.ColumnName)];
            visible.Add(table with { Columns = visibleColumns, WithheldColumns = withheld, CatalogView = CatalogView.Granted });
        }

        return visible;
    }

    /// <summary>
    /// #112 A1-13 (-22, -23): a table of the semantic catalog domain (the virtual tables a manifest import creates) stays only
    /// when it lives in the domain schema; every other one, including a malformed or empty schema, is dropped. The one place that
    /// recognises a virtual table is <see cref="SemanticVirtualTables"/>.
    /// </summary>
    public static IReadOnlyList<TableMetadata> DropForeignVirtualTables(IEnumerable<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        return tables
            .Where(t => !SemanticVirtualTables.IsInSemanticDomain(t.Identifier) || SemanticVirtualTables.BelongsToDomain(t))
            .ToList();
    }

    public static IReadOnlyList<TableMetadata> FilterByContract(
        IEnumerable<TableMetadata> tables,
        Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract,
        IReadOnlyDictionary<TableIdentifier, Autheris.Domain.Security.ProtectionClass>? tableClasses = null)
    {
        if (contract == null)
        {
            return tables.ToList();
        }

        return tables.Where(t =>
        {
            if (contract.AllowedTables.Count > 0 &&
                !contract.AllowedTables.Contains(t.Identifier.ToString()) &&
                !contract.AllowedTables.Contains(t.Identifier.TableName))
            {
                return false;
            }

            var tableClass = tableClasses is not null && tableClasses.TryGetValue(t.Identifier, out var cls)
                ? Autheris.Domain.Security.ProtectionClassExtensions.NormalizeOrConfidential(cls)
                : Autheris.Domain.Security.ProtectionClass.Confidential;

            if (contract.ExcludedClasses.Count > 0 &&
                contract.ExcludedClasses.Contains(tableClass))
            {
                return false;
            }

            if (contract.IncludedClasses.Count > 0 &&
                !contract.IncludedClasses.Contains(tableClass))
            {
                return false;
            }

            return true;
        }).ToList();
    }

    /// <summary>
    /// Tables <paramref name="principal"/> may discover. The caller class comes from <see cref="CallerScopeResolver"/>: the GatewayAdmin
    /// sees every table, the GovernanceAdmin every physical table (virtual tables outside the domain schema dropped), everybody else only
    /// tables passing <see cref="FilterForSubject"/>. Without a SID or without a consent repository nothing is visible (fail-closed).
    /// Slices results by <paramref name="contract"/> if specified.
    /// </summary>
    public static Task<IReadOnlyList<TableMetadata>> VisibleTablesAsync(
        IReadOnlyList<TableMetadata> allTables,
        ClaimsPrincipal principal,
        IConsentRepository? consentRepository,
        CancellationToken ct = default)
        => VisibleTablesAsync(allTables, principal, consentRepository, contract: null, tableClasses: null, ct);

    /// <summary>The data-access visibility: admins and consented tables only (fail closed).</summary>
    public static Task<IReadOnlyList<TableMetadata>> VisibleTablesAsync(
        IReadOnlyList<TableMetadata> allTables,
        ClaimsPrincipal principal,
        IConsentRepository? consentRepository,
        Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract,
        CancellationToken ct = default)
        => VisibleTablesAsync(allTables, principal, consentRepository, contract, tableClasses: null, ct);

    /// <summary>The data-access visibility: admins and consented tables only (fail closed).</summary>
    public static async Task<IReadOnlyList<TableMetadata>> VisibleTablesAsync(
        IReadOnlyList<TableMetadata> allTables,
        ClaimsPrincipal principal,
        IConsentRepository? consentRepository,
        Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract,
        IReadOnlyDictionary<TableIdentifier, Autheris.Domain.Security.ProtectionClass>? tableClasses,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(allTables);
        ArgumentNullException.ThrowIfNull(principal);

        switch (CallerScopeResolver.Resolve(principal))
        {
            case CallerScope.None:
                return Array.Empty<TableMetadata>();
            case CallerScope.Global:
                return FilterByContract(allTables, contract, tableClasses);
            case CallerScope.CatalogOwner:
                // DT-A-7 / DT-SC-08: the whole physical catalog; virtual tables only from the domain schema.
                return FilterByContract(DropForeignVirtualTables(allTables), contract, tableClasses);
        }

        // Subject: virtual tables outside the domain schema are dropped before any consent is evaluated.
        allTables = DropForeignVirtualTables(allTables);

        var roles = principal.GetUserRoles();
        var userSid = principal.GetUserSid() ?? (!string.IsNullOrWhiteSpace(principal.Identity?.Name) ? new Sid(principal.Identity.Name) : (Sid?)null);
        if (userSid == null || consentRepository == null)
        {
            return Array.Empty<TableMetadata>();
        }

        var subjects = principal.GetGroupSids().Append(userSid.Value).ToList();
        var activeConsents = await consentRepository.GetAllActiveConsentsForSubjectsAsync(
            subjects, roles, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);

        // Scopes from the claims overload, as the data path (TableAccessPolicy) reads them.
        var visible = FilterForSubject(
            allTables, activeConsents, Autheris.Domain.Security.TokenAccessScope.GetScopeSet(principal.Claims));
        return FilterByContract(visible, contract, tableClasses);
    }
}
