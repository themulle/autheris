namespace Autheris.Application.Sql.View;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Resolves caller-visible active catalog column names for a single governed base table when a stored statement uses
/// <c>SELECT *</c> or <c>SELECT t.*</c> with a structured <c>view</c>. Evaluates table and column authorization via
/// <see cref="IAccessDecisionPoint"/> and returns <see langword="null"/> when the table cannot be resolved, is denied,
/// or exposes no visible columns (fail closed).
/// </summary>
public static class WebSqlViewCatalogColumnResolver
{
    public static async Task<IReadOnlyList<string>?> ResolveAsync(
        ITableMetadataRepository? metadataRepository,
        IAccessDecisionPoint? decisionPoint,
        ClaimsPrincipal? user,
        TenantId tenantId,
        AccessTransport accessTransport,
        string? defaultDataSource,
        IReadOnlyList<string> tableNameParts,
        IPAddress? clientIp = null,
        CancellationToken ct = default)
    {
        var authorized = await ResolveAuthorizedMetadataAsync(
            metadataRepository,
            decisionPoint,
            user,
            tenantId,
            accessTransport,
            defaultDataSource,
            tableNameParts,
            clientIp,
            ct).ConfigureAwait(false);
        if (authorized is null)
        {
            return null;
        }

        var (metadata, decision) = authorized.Value;
        var visibleColumns = metadata.Columns
            .Where(c => !string.IsNullOrWhiteSpace(c.ColumnName)
                        && !c.DiscoveryHidden
                        && decision.GetEffectiveColumnAccess(c.ColumnName, metadata) != ColumnAccessLevel.Deny)
            .Select(static c => c.ColumnName)
            .ToList();

        return visibleColumns.Count == 0 ? null : visibleColumns;
    }

    /// <summary>
    /// Resolves the declared primary key columns of a single authorized active catalog base table so paged views can append
    /// deterministic tie-break columns and continue beyond <c>Paging:MaxOffset</c> via keyset paging.
    /// </summary>
    public static async Task<IReadOnlyList<string>?> ResolvePrimaryKeyAsync(
        ITableMetadataRepository? metadataRepository,
        IAccessDecisionPoint? decisionPoint,
        ClaimsPrincipal? user,
        TenantId tenantId,
        AccessTransport accessTransport,
        string? defaultDataSource,
        IReadOnlyList<string> tableNameParts,
        IPAddress? clientIp = null,
        CancellationToken ct = default)
    {
        var authorized = await ResolveAuthorizedMetadataAsync(
            metadataRepository,
            decisionPoint,
            user,
            tenantId,
            accessTransport,
            defaultDataSource,
            tableNameParts,
            clientIp,
            ct).ConfigureAwait(false);
        if (authorized is null)
        {
            return null;
        }

        var (metadata, decision) = authorized.Value;
        var keyColumns = Services.GovernedSqlRewriter.TryResolveDefaultKeysetKeyColumns(metadata);
        if (keyColumns is null || keyColumns.Count == 0)
        {
            return null;
        }

        foreach (var col in keyColumns)
        {
            if (decision.GetEffectiveColumnAccess(col, metadata) == ColumnAccessLevel.Deny)
            {
                return null;
            }
        }

        return keyColumns;
    }

    private static async Task<(TableMetadata Metadata, TableAccessDecision Decision)?> ResolveAuthorizedMetadataAsync(
        ITableMetadataRepository? metadataRepository,
        IAccessDecisionPoint? decisionPoint,
        ClaimsPrincipal? user,
        TenantId tenantId,
        AccessTransport accessTransport,
        string? defaultDataSource,
        IReadOnlyList<string>? tableNameParts,
        IPAddress? clientIp,
        CancellationToken ct)
    {
        if (metadataRepository is null || decisionPoint is null || user is null || tableNameParts is null || tableNameParts.Count == 0)
        {
            return null;
        }

        TableIdentifier? identifier = tableNameParts.Count switch
        {
            3 => new TableIdentifier(tableNameParts[0], tableNameParts[1], tableNameParts[2]),
            2 when !string.IsNullOrWhiteSpace(defaultDataSource) => new TableIdentifier(defaultDataSource.Trim(), tableNameParts[0], tableNameParts[1]),
            _ => null
        };

        if (identifier is null)
        {
            return null;
        }

        var metadata = await metadataRepository.GetTableMetadataAsync(identifier.Value, ct).ConfigureAwait(false);
        if (metadata is null || !metadata.Table.IsActive || metadata.Columns.Count == 0)
        {
            return null;
        }

        var colList = metadata.Columns
            .Where(static c => !string.IsNullOrWhiteSpace(c.ColumnName))
            .Select(static c => c.ColumnName)
            .ToList();
        if (colList.Count == 0)
        {
            return null;
        }

        var secContext = SecurityPrincipalContext.FromPrincipal(user, tenantId, clientIp: clientIp);
        var accessRequest = new AccessRequest(
            secContext,
            metadata,
            AccessOperation.Read,
            accessTransport,
            Columns: colList);
        var decision = await decisionPoint.DecideAsync(accessRequest, ct).ConfigureAwait(false);
        if (!decision.IsAllowed)
        {
            return null;
        }

        return (metadata, decision);
    }
}
