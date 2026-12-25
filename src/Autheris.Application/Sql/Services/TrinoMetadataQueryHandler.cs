namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

/// <summary>
/// Answers the metadata statements of Trino clients (<c>SHOW</c>, <c>DESCRIBE</c>, <c>USE</c>, <c>information_schema</c>, <c>system.jdbc</c>,
/// <c>system.metadata</c> and queries without a table) strictly from the caller's governed catalog visibility.
/// </summary>
public static partial class TrinoMetadataQueryHandler
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// Executes a Trino wire-protocol metadata statement against the caller's visible catalog objects and decision point. Every listing
    /// (<c>SHOW</c>, <c>DESCRIBE</c>, <c>information_schema</c>, <c>system</c>) intersects with <paramref name="visibility"/>. Null: the
    /// statement reads no metadata and belongs to the governed pipeline.
    /// </summary>
    public static async Task<GovernedSqlResult?> TryExecuteAsync(
        string? rawSql,
        ClaimsPrincipal user,
        ITableMetadataRepository? metadataRepository,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        IConsentResolutionService? consentResolver,
        TrinoMetadataVisibility visibility,
        int? rowLimit = null,
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null,
        TrinoSession? session = null,
        IReadOnlyDictionary<string, object?>? parameters = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(visibility);
        ArgumentNullException.ThrowIfNull(visibility.Discovery);
        ArgumentNullException.ThrowIfNull(visibility.DecisionPoint);

        if (string.IsNullOrWhiteSpace(rawSql) || metadataRepository == null)
        {
            return null;
        }

        var normalized = NormalizeSql(rawSql);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return null;
        }

        // the reads and the evaluation share one time limit
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, (gatewayOptions?.WebSql ?? new WebSqlOptions()).ExecutionTimeoutSeconds)));
        try
        {
            if (TryParseShowFunctions(normalized, out var functionSources, out var functionLike))
            {
                return await ShowFunctionsAsync(
                    rawSql, functionSources, functionLike, user, metadataRepository, consentRepository, gatewayOptions, visibility, timeZoneState, rowLimit, budget.Token).ConfigureAwait(false);
            }

            // The statement is checked before any data is read; an unsupported shape never gets further than this line.
            var plan = Plan(rawSql, session ?? TrinoSession.Empty, parameters);
            if (plan is null)
            {
                // A metadata relation outside the supported shapes is refused here; it must never reach a source.
                return TrinoJdbcMetadataShapes.ReferencesMetadataRelation(rawSql) || TrinoJdbcMetadataShapes.ReferencesMetadataRelation(normalized)
                    ? throw TrinoJdbcMetadataShapes.NotSupported()
                    : null;
            }

            var context = new ReadContext(
                user, metadataRepository, gatewayOptions, visibility,
                query => CatalogTablePageReader.ReadAllAsync(metadataRepository, query, static t => t.Table.IsActive, ct: budget.Token), budget.Token)
            {
                ConsentRepository = consentRepository,
                ConsentResolver = consentResolver
            };
            return await RunAsync(rawSql, plan, context, rowLimit).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (budget.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new TimeoutException("The metadata statement exceeded the execution time limit.", ex);
        }
    }

    private static async Task<GovernedSqlResult> RunAsync(string rawSql, MetadataPlan plan, ReadContext context, int? rowLimit)
    {
        var sw = Stopwatch.StartNew();
        switch (plan)
        {
            case TablePlan { AsStatement: true } create:
                var ddl = CreateTableText(create, await DescribeAsync(create, context).ConfigureAwait(false));
                return BuildResult(rawSql, TextColumns("Create Table"), [new Dictionary<string, object?> { ["Create Table"] = ddl }], sw.ElapsedMilliseconds, rowLimit);
            case TablePlan table:
                var described = await DescribeAsync(table, context).ConfigureAwait(false);
                var rows = described
                    .Where(c => table.Like is null || table.Like.IsMatch(c.Name))
                    .Select(static c => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["Column"] = c.Name,
                        ["Type"] = c.Type,
                        ["Extra"] = string.Empty,
                        ["Comment"] = c.Comment
                    })
                    .ToList();
                return BuildResult(rawSql, TextColumns(DescribeColumns), rows, sw.ElapsedMilliseconds, rowLimit);
            case UsePlan use:
                await EnsureSchemaVisibleAsync(use, context).ConfigureAwait(false);
                return BuildResult(rawSql, [], [], sw.ElapsedMilliseconds, rowLimit);
            default:
                var select = (SelectPlan)plan;
                return ToResult(rawSql, select.Query, await RowsAsync(select, context).ConfigureAwait(false), sw, rowLimit, context.Ct);
        }
    }

    private static SqlResultColumn[] TextColumns(params string[] names) => [.. names.Select(static n => new SqlResultColumn(n, null, DataTypeName: "varchar"))];

    private static GovernedSqlResult ToResult(string rawSql, TrinoMetadataSelect query, IEnumerable<object?[]> rows, Stopwatch sw, int? rowLimit, CancellationToken ct)
    {
        var columns = query.Columns;
        var result = query.Apply(rows, rowLimit, ct);
        var named = new List<IReadOnlyDictionary<string, object?>>(result.Count);
        foreach (var row in result)
        {
            var values = new Dictionary<string, object?>(columns.Count, StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < columns.Count; i++)
            {
                values[columns[i].Name] = row[i];
            }

            named.Add(values);
        }

        return BuildResult(rawSql, columns, named, sw.ElapsedMilliseconds, rowLimit);
    }

    /// <summary>
    /// The caller's visible tables among <paramref name="activeTables"/> (consent visibility, discovery intersection, ambiguity drop)
    /// and the discovery objects they were matched against.
    /// </summary>
    private static async Task<(List<TableMetadata> VisibleTables, Dictionary<string, DiscoveryObject> Discovered)> LoadVisibleTablesAsync(
        IReadOnlyList<TableMetadata> activeTables,
        ClaimsPrincipal user,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        TrinoMetadataVisibility visibility,
        CancellationToken ct)
    {
        var (_, ambiguousMetadata) = IndexActiveMetadata(activeTables);
        var visibleTables = await CatalogVisibility.VisibleTablesAsync(activeTables, user, consentRepository, ct).ConfigureAwait(false);

        var discovered = await LoadVisibleObjectsAsync(visibility, user, ct).ConfigureAwait(false);
        var visible = visibleTables
            .Where(t =>
            {
                var key = VisibleKey(t.Identifier.Domain, t.Identifier.Schema, t.Identifier.TableName);
                return !ambiguousMetadata.Contains(key) &&
                    discovered.TryGetValue(key, out var item) &&
                    MatchesOrdinal(item, t);
            })
            .ToList();
        return (visible, discovered);
    }

    /// <summary>The caller's consent subjects and their active consents grouped by table (input of the column filter).</summary>
    private sealed record ColumnSubjects(
        Sid UserSid,
        IReadOnlySet<Sid> GroupSids,
        IReadOnlySet<string> Roles,
        IReadOnlyDictionary<TableIdentifier, List<Consent>> ConsentsByTable);

    private static async Task<ColumnSubjects?> LoadColumnSubjectsAsync(
        ClaimsPrincipal user,
        IConsentRepository? consentRepository,
        IIndividualGrantLimits grantLimits,
        CancellationToken ct)
    {
        // Same subject set as CatalogVisibility.VisibleTablesAsync: user SID (or identity name), group SIDs and roles.
        var userSid = user.GetUserSid() ?? (!string.IsNullOrWhiteSpace(user.Identity?.Name) ? new Sid(user.Identity.Name) : (Sid?)null);
        if (consentRepository == null || userSid == null)
        {
            return null;
        }

        var groupSids = user.GetGroupSids();
        var roles = user.GetUserRoles();
        var now = DateTimeOffset.UtcNow;
        var consents = await consentRepository.GetAllActiveConsentsForSubjectsAsync(
            groupSids.Append(userSid.Value).ToList(), roles, now, ct).ConfigureAwait(false);

        var byTable = consents
            .Where(c => c.IsActive(now, grantLimits))
            .GroupBy(c => c.TableIdentifier)
            .ToDictionary(g => g.Key, g => g.ToList());

        return new ColumnSubjects(userSid.Value, groupSids, roles, byTable);
    }

    /// <summary>
    /// Columns to hide: every Deny column rule of a consent applicable to the caller's subjects and, when the data-path
    /// resolver allows the table, every column it resolves to <see cref="ColumnAccessLevel.Deny"/> (only ever lowers).
    /// </summary>
    private static HashSet<string> ResolveDeniedColumns(
        TableMetadata table,
        ColumnSubjects subjects,
        IConsentResolutionService resolver,
        IReadOnlySet<string>? callerScopes)
    {
        if (!subjects.ConsentsByTable.TryGetValue(table.Identifier, out var tableConsents) || tableConsents.Count == 0)
        {
            if (table.Table.ObjectKind != DiscoveryObjectKind.MetricView)
            {
                return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            }

            return table.Columns
                .Where(static c => c.DiscoveryHidden || c.Role != MetricViewColumnRole.Dimension)
                .Select(static c => c.ColumnName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        var denied = tableConsents
            .SelectMany(c => c.ColumnRules ?? [])
            .Where(cr => cr.AccessLevel == ColumnAccessLevel.Deny)
            .Select(cr => cr.ColumnName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var decision = (tableConsents.Any(static c => c.IsPatternGrant) || table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
            ? resolver.ResolveAccess(
                subjects.UserSid, subjects.GroupSids, subjects.Roles, table.Identifier, tableConsents, table.Dialect, allUserSids: null, callerScopes, table)
            : resolver.ResolveAccess(
                subjects.UserSid, subjects.GroupSids, subjects.Roles, table.Identifier, tableConsents, table.Dialect, allUserSids: null, callerScopes);
        if (decision is { IsAllowed: true })
        {
            foreach (var column in table.Columns)
            {
                if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView &&
                    (column.DiscoveryHidden || column.Role is null))
                {
                    denied.Add(column.ColumnName);
                    continue;
                }

                if (decision.GetEffectiveColumnAccess(column.ColumnName, table) == ColumnAccessLevel.Deny)
                {
                    denied.Add(column.ColumnName);
                }
            }
        }
        else if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            foreach (var column in table.Columns)
            {
                if (column.DiscoveryHidden || column.Role != MetricViewColumnRole.Dimension)
                {
                    denied.Add(column.ColumnName);
                }
            }
        }

        return denied;
    }

    private static string NormalizeSql(string sql)
    {
        var lines = sql.Split('\n')
            .Select(line =>
            {
                var idx = line.IndexOf("--", StringComparison.Ordinal);
                return idx >= 0 ? line[..idx] : line;
            });
        return string.Join(' ', lines).Trim().TrimEnd(';').Trim();
    }

    private static string Unquote(string identifier) =>
        identifier.Trim().Trim('"');

    private static string? SanitizeQueryFilter(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Length > CatalogTableQuery.MaxFilterLength ||
        value.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0
            ? null
            : value;
}
