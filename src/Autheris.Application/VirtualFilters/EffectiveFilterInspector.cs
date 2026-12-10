namespace Autheris.Application.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Default <see cref="IEffectiveFilterInspector"/>. Audit failures propagate (fail closed).</summary>
public sealed class EffectiveFilterInspector(
    MandatoryRowFilterResolver resolver,
    ITableMetadataRepository catalog,
    IAuditWriter audit) : IEffectiveFilterInspector
{
    public async Task<EffectiveFilterInspection> InspectAsync(SecurityPrincipalContext caller, EffectiveFilterQuery query, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(query);

        if (!caller.HasRole(GatewayRole.FilterAdmin) && !caller.HasRole(GatewayRole.GovernanceAdmin) && !caller.HasRole(GatewayRole.SecurityAuditor))
        {
            await audit.RecordRequiredAsync(new AuditLogEntry
            {
                EventType = "VIRTUAL_FILTER_ADMIN_DENIED",
                TargetTable = "effective-filters",
                ActorSid = caller.UserSid,
                TenantId = caller.TenantId,
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new { error = "Forbidden: missing required role for effective-filters" }),
                OccurredAt = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);
            return new EffectiveFilterInspection { Kind = EffectiveFilterInspectionKind.Forbidden };
        }

        string? user = query.User;
        if (string.IsNullOrWhiteSpace(user))
        {
            return BadRequest("The query parameter 'user' (SID) is required.");
        }

        // The request tenant: the caller's own, or the one a ClusterAdmin selected with the tenant header.
        var tenant = caller.TenantId;

        static HashSet<T> List<T>(string? value, Func<string, T> create) =>
            (value ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(create).ToHashSet();
        var groups = List<Sid>(query.Groups, v => new Sid(v));
        var roles = List<string>(query.Roles, v => v);
        MandatoryFilterQuery For(TableMetadata table) => new(new Sid(user), groups, roles, tenant, table);

        string? tableName = query.Table;
        if (!string.IsNullOrWhiteSpace(tableName))
        {
            if (!TableIdentifier.TryParse(tableName, out var id))
            {
                return BadRequest("The query parameter 'table' must be domain.schema.table.");
            }

            var table = await catalog.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
            if (table == null)
            {
                return new EffectiveFilterInspection
                {
                    Kind = EffectiveFilterInspectionKind.NotFound,
                    Error = $"The table '{tableName}' is not in the catalog."
                };
            }

            var explanation = await resolver.ExplainAsync(For(table), ct).ConfigureAwait(false);

            await audit.RecordRequiredAsync(new AuditLogEntry
            {
                EventType = "VIRTUAL_FILTER_EFFECTIVE_INSPECTED",
                TargetTable = table.Identifier.ToString(),
                ActorSid = caller.UserSid,
                TenantId = tenant,
                Decision = "ALLOW",
                DetailsJson = JsonSerializer.Serialize(new { user, table = table.Identifier.ToString() }),
                OccurredAt = DateTimeOffset.UtcNow
            }, ct).ConfigureAwait(false);

            return new EffectiveFilterInspection
            {
                Kind = EffectiveFilterInspectionKind.SingleTable,
                User = user,
                Table = table,
                Explanation = explanation
            };
        }

        if (query.Limit < 1)
        {
            return BadRequest("The page size must be positive.");
        }

        // Keyset page over the catalog in ordinal identifier order: only the tables of this page are explained.
        var tables = (await Autheris.Application.Catalog.CatalogTablePageReader.ReadAllAsync(
                catalog,
                new Autheris.Application.Catalog.CatalogTableQuery(Limit: Autheris.Application.Catalog.CatalogTableQuery.MaxLimit),
                ct: ct).ConfigureAwait(false))
            .Select(t => (Key: t.Identifier.ToString(), Table: t))
            .Where(t => query.After is null || string.CompareOrdinal(t.Key, query.After) > 0)
            .OrderBy(t => t.Key, StringComparer.Ordinal)
            .Take(query.Limit + 1)
            .ToList();
        var hasMore = tables.Count > query.Limit;
        var items = new List<EffectiveFilterListItem>(Math.Min(tables.Count, query.Limit));
        foreach (var (key, table) in tables.Take(query.Limit))
        {
            var explanation = await resolver.ExplainAsync(For(table), ct).ConfigureAwait(false);
            items.Add(new EffectiveFilterListItem(
                key,
                explanation.Decision,
                explanation.Outcome.AppliedFilters,
                explanation.Outcome.DenyReason));
        }

        await audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = "VIRTUAL_FILTER_EFFECTIVE_INSPECTED",
            TargetTable = "all_tables",
            ActorSid = caller.UserSid,
            TenantId = tenant.Value,
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new { user, count = items.Count }),
            OccurredAt = DateTimeOffset.UtcNow
        }, ct).ConfigureAwait(false);

        return new EffectiveFilterInspection
        {
            Kind = EffectiveFilterInspectionKind.Page,
            User = user,
            Items = items,
            NextPosition = hasMore ? items[^1].Table : null
        };
    }

    private static EffectiveFilterInspection BadRequest(string error) =>
        new() { Kind = EffectiveFilterInspectionKind.BadRequest, Error = error };
}
