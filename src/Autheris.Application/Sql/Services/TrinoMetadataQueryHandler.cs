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
/// Handles Trino wire-protocol metadata introspection queries (<c>SHOW CATALOGS</c>, <c>SHOW SCHEMAS</c>,
/// <c>SHOW TABLES</c>, and <c>information_schema.schemata</c> / <c>tables</c> / <c>columns</c>) enforced
/// strictly through the caller's governed catalog visibility.
/// </summary>
public static partial class TrinoMetadataQueryHandler
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly Regex ShowCatalogsRegex = new(
        @"^SHOW\s+CATALOGS(?:\s+LIKE\s+'([^']*)')?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ShowSchemasRegex = new(
        @"^SHOW\s+SCHEMAS(?:\s+FROM\s+([A-Za-z0-9_""]+))?(?:\s+LIKE\s+'([^']*)')?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ShowTablesRegex = new(
        @"^SHOW\s+TABLES(?:\s+FROM\s+([A-Za-z0-9_.""]+))?(?:\s+LIKE\s+'([^']*)')?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex InfoSchemaRegex = new(
        @"^SELECT\s+.+?\s+FROM\s+(?:[A-Za-z0-9_""]+\.)?information_schema\.(columns|tables|schemata)\b(.*)$",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex WhereEqualityRegex = new(
        @"\b(table_catalog|table_schema|table_name|catalog_name|schema_name)\s*=\s*'([^']*)'",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        RegexTimeout);

    /// <summary>
    /// Executes a Trino wire-protocol metadata query against the caller's visible catalog objects and decision point.
    /// Every listing (<c>SHOW</c>, <c>information_schema</c>, <c>system.jdbc</c>) intersects with <paramref name="visibility"/>.
    /// </summary>
    public static async Task<GovernedSqlResult?> TryExecuteAsync(
        string? rawSql,
        ClaimsPrincipal user,
        TenantId tenantId,
        ITableMetadataRepository? metadataRepository,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        IConsentResolutionService? consentResolver,
        TrinoMetadataVisibility visibility,
        int? rowLimit = null,
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null,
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

        if (TryParseShowFunctions(normalized, out var functionSources, out var functionLike))
        {
            return await ShowFunctionsAsync(
                rawSql, functionSources, functionLike, user, tenantId, metadataRepository, consentRepository, gatewayOptions, visibility, timeZoneState, rowLimit, ct).ConfigureAwait(false);
        }

        var showCatalogsMatch = ShowCatalogsRegex.Match(normalized);
        var showSchemasMatch = !showCatalogsMatch.Success ? ShowSchemasRegex.Match(normalized) : Match.Empty;
        var showTablesMatch = !showCatalogsMatch.Success && !showSchemasMatch.Success ? ShowTablesRegex.Match(normalized) : Match.Empty;
        var infoSchemaMatch = !showCatalogsMatch.Success && !showSchemasMatch.Success && !showTablesMatch.Success
            ? InfoSchemaRegex.Match(normalized)
            : Match.Empty;

        if (!showCatalogsMatch.Success && !showSchemasMatch.Success && !showTablesMatch.Success && !infoSchemaMatch.Success)
        {
            var jdbcMatch = TrinoJdbcMetadataShapes.JdbcStatementRegex.Match(normalized);
            if (jdbcMatch.Success)
            {
                return await ExecuteJdbcAsync(rawSql, jdbcMatch, user, tenantId, metadataRepository, visibility, rowLimit, ct).ConfigureAwait(false);
            }

            // A metadata relation outside the handler grammar is refused here; it must never reach a source.
            if (TrinoJdbcMetadataShapes.ReferencesMetadataRelation(rawSql) || TrinoJdbcMetadataShapes.ReferencesMetadataRelation(normalized))
            {
                throw TrinoJdbcMetadataShapes.NotSupported();
            }

            return null;
        }

        if (infoSchemaMatch.Success)
        {
            TrinoJdbcMetadataShapes.EnsureNotMixed(normalized[6..]);
        }

        var sw = Stopwatch.StartNew();
        var catalogQuery = BuildCatalogQuery(showSchemasMatch, showTablesMatch);
        var activeTables = await CatalogTablePageReader.ReadAllAsync(
            metadataRepository,
            catalogQuery,
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        var (visibleTables, discovered) = await LoadVisibleTablesAsync(
            activeTables, user, tenantId, consentRepository, gatewayOptions, visibility, ct).ConfigureAwait(false);

        if (showCatalogsMatch.Success)
        {
            var likePattern = showCatalogsMatch.Groups[1].Success ? showCatalogsMatch.Groups[1].Value : null;
            var catalogs = visibleTables
                .Select(t => t.Identifier.Domain)
                .Append("system")
                .Where(d => !string.IsNullOrWhiteSpace(d) && MatchesLike(d, likePattern))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var rows = catalogs
                .Select(c => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["Catalog"] = c })
                .ToList();

            return BuildResult(rawSql, ["Catalog"], rows, sw.ElapsedMilliseconds, rowLimit);
        }

        if (showSchemasMatch.Success)
        {
            var catalogFilter = showSchemasMatch.Groups[1].Success ? Unquote(showSchemasMatch.Groups[1].Value) : null;
            var likePattern = showSchemasMatch.Groups[2].Success ? showSchemasMatch.Groups[2].Value : null;

            var filteredTables = string.IsNullOrWhiteSpace(catalogFilter)
                ? visibleTables
                : visibleTables.Where(t => string.Equals(t.Identifier.Domain, catalogFilter, StringComparison.OrdinalIgnoreCase)).ToList();

            var schemas = filteredTables
                .Select(t => t.Identifier.Schema)
                .Append("information_schema")
                .Where(s => !string.IsNullOrWhiteSpace(s) && MatchesLike(s, likePattern))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var rows = schemas
                .Select(s => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["Schema"] = s })
                .ToList();

            return BuildResult(rawSql, ["Schema"], rows, sw.ElapsedMilliseconds, rowLimit);
        }

        if (showTablesMatch.Success)
        {
            var fromClause = showTablesMatch.Groups[1].Success ? showTablesMatch.Groups[1].Value : null;
            var likePattern = showTablesMatch.Groups[2].Success ? showTablesMatch.Groups[2].Value : null;

            string? catalogFilter = null;
            string? schemaFilter = null;
            if (!string.IsNullOrWhiteSpace(fromClause))
            {
                var parts = fromClause.Split('.', StringSplitOptions.RemoveEmptyEntries).Select(Unquote).ToArray();
                if (parts.Length >= 2)
                {
                    catalogFilter = parts[0];
                    schemaFilter = parts[1];
                }
                else if (parts.Length == 1)
                {
                    schemaFilter = parts[0];
                }
            }

            var tables = visibleTables
                .Where(t => string.IsNullOrWhiteSpace(catalogFilter) || string.Equals(t.Identifier.Domain, catalogFilter, StringComparison.OrdinalIgnoreCase))
                .Where(t => string.IsNullOrWhiteSpace(schemaFilter) || string.Equals(t.Identifier.Schema, schemaFilter, StringComparison.OrdinalIgnoreCase))
                .Select(t => t.Identifier.TableName)
                .Where(n => !string.IsNullOrWhiteSpace(n) && MatchesLike(n, likePattern))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var rows = tables
                .Select(t => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["Table"] = t })
                .ToList();

            return BuildResult(rawSql, ["Table"], rows, sw.ElapsedMilliseconds, rowLimit);
        }

        var viewName = infoSchemaMatch.Groups[1].Value.ToLowerInvariant();
        var trailingSql = infoSchemaMatch.Groups[2].Success ? infoSchemaMatch.Groups[2].Value : string.Empty;
        var filters = ParseWhereFilters(trailingSql);

        if (viewName == "schemata")
        {
            var pairs = visibleTables
                .Select(t => (Catalog: t.Identifier.Domain, Schema: t.Identifier.Schema))
                .Concat(visibleTables.Select(t => (Catalog: t.Identifier.Domain, Schema: "information_schema")))
                .Distinct()
                .Where(p => MatchesFilter(filters, "catalog_name", p.Catalog) && MatchesFilter(filters, "schema_name", p.Schema))
                .OrderBy(p => p.Catalog, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.Schema, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var rows = pairs
                .Select(p => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["catalog_name"] = p.Catalog,
                    ["schema_name"] = p.Schema
                })
                .ToList();

            return BuildResult(rawSql, ["catalog_name", "schema_name"], rows, sw.ElapsedMilliseconds, rowLimit);
        }

        if (viewName == "tables")
        {
            var matchedTables = visibleTables
                .Where(t => MatchesFilter(filters, "table_catalog", t.Identifier.Domain) &&
                            MatchesFilter(filters, "table_schema", t.Identifier.Schema) &&
                            MatchesFilter(filters, "table_name", t.Identifier.TableName))
                .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var rows = matchedTables
                .Select(t => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["table_catalog"] = t.Identifier.Domain,
                    ["table_schema"] = t.Identifier.Schema,
                    ["table_name"] = t.Identifier.TableName,
                    // the same helper as the visibility engine; never a schema string alone.
                    ["table_type"] = t.Table.ObjectKind == DiscoveryObjectKind.MetricView || Autheris.Application.Catalog.Semantic.SemanticVirtualTables.IsVirtualTable(t) ? "VIEW" : "BASE TABLE"
                })
                .ToList();

            return BuildResult(rawSql, ["table_catalog", "table_schema", "table_name", "table_type"], rows, sw.ElapsedMilliseconds, rowLimit);
        }

        // information_schema.columns
        var colRows = new List<IReadOnlyDictionary<string, object?>>();
        var columnTables = visibleTables
            .Where(t => MatchesFilter(filters, "table_catalog", t.Identifier.Domain) &&
                        MatchesFilter(filters, "table_schema", t.Identifier.Schema) &&
                        MatchesFilter(filters, "table_name", t.Identifier.TableName))
            .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Security review: Deny columns must be hidden for every subject the data path evaluates (user SID, group SIDs and
        // roles), not only for consents issued directly to the user. The subject set is gathered exactly like
        // CatalogVisibility does and loaded in one batch call for all tables (no per-table query).
        var columnSubjects = columnTables.Count > 0 ? await LoadColumnSubjectsAsync(user, tenantId, consentRepository, visibility.GrantLimits, ct).ConfigureAwait(false) : null;
        var decisions = columnTables.Count > 0
            ? await TryDecideManyAsync(visibility.DecisionPoint, user, tenantId, columnTables, ct).ConfigureAwait(false)
            : null;
        var resolver = consentResolver ?? new ConsentResolutionService(individualGrantLimits: visibility.GrantLimits);
        var callerScopes = CatalogColumnAccessResolver.ForResolver(Autheris.Domain.Security.TokenAccessScope.GetScopeSet(user.Claims));

        if (columnTables.Count > 0 && decisions != null)
        {
            for (var tIdx = 0; tIdx < columnTables.Count; tIdx++)
            {
                var table = columnTables[tIdx];
                var decision = decisions[tIdx];
                if (decision is null || !decision.IsAllowed)
                {
                    continue;
                }

                var key = VisibleKey(table.Identifier.Domain, table.Identifier.Schema, table.Identifier.TableName);
                if (!discovered.TryGetValue(key, out var discoveryObj))
                {
                    continue;
                }

                var visibleDiscoveryCols = DiscoveryColumnVisibility.VisibleColumns(discoveryObj)
                    .Select(static c => c.Name)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                var deniedColumns = columnSubjects != null
                    ? ResolveDeniedColumns(table, columnSubjects, resolver, callerScopes)
                    : null;

                int pos = 1;
                for (int i = 0; i < table.Columns.Count; i++)
                {
                    var col = table.Columns[i];
                    if ((deniedColumns != null && deniedColumns.Contains(col.ColumnName)) ||
                        (deniedColumns == null && table.Table.ObjectKind == DiscoveryObjectKind.MetricView &&
                         (col.DiscoveryHidden || col.Role != MetricViewColumnRole.Dimension)) ||
                        !visibleDiscoveryCols.Contains(col.ColumnName) ||
                        decision.GetEffectiveColumnAccess(col.ColumnName, table) == ColumnAccessLevel.Deny)
                    {
                        continue;
                    }

                    colRows.Add(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["table_catalog"] = table.Identifier.Domain,
                        ["table_schema"] = table.Identifier.Schema,
                        ["table_name"] = table.Identifier.TableName,
                        ["column_name"] = col.ColumnName,
                        ["ordinal_position"] = pos++,
                        ["is_nullable"] = "YES",
                        ["data_type"] = string.IsNullOrWhiteSpace(col.DataType) ? "varchar" : col.DataType
                    });
                }
            }
        }

        string[] colNames = ["table_catalog", "table_schema", "table_name", "column_name", "ordinal_position", "is_nullable", "data_type"];
        return BuildResult(rawSql, colNames, colRows, sw.ElapsedMilliseconds, rowLimit);
    }

    /// <summary>
    /// The caller's visible tables among <paramref name="activeTables"/> (consent visibility, discovery intersection, ambiguity drop)
    /// and the discovery objects they were matched against.
    /// </summary>
    private static async Task<(List<TableMetadata> VisibleTables, Dictionary<string, DiscoveryObject> Discovered)> LoadVisibleTablesAsync(
        IReadOnlyList<TableMetadata> activeTables,
        ClaimsPrincipal user,
        TenantId tenantId,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        TrinoMetadataVisibility visibility,
        CancellationToken ct)
    {
        var (_, ambiguousMetadata) = IndexActiveMetadata(activeTables);
        var visibleTables = await CatalogVisibility.VisibleTablesAsync(activeTables, user, tenantId, consentRepository, contract: null, Autheris.Application.Tenancy.TenantResolver.EffectiveDefaultOf(gatewayOptions?.Tenancy), gatewayOptions?.Catalog.SharedTables, ct).ConfigureAwait(false);

        var discovered = await LoadVisibleObjectsAsync(visibility, user, tenantId, ct).ConfigureAwait(false);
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
        TenantId tenantId,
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
            groupSids.Append(userSid.Value).ToList(), roles, now, tenantId, ct).ConfigureAwait(false);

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

    private static bool MatchesLike(string value, string? likePattern)
    {
        if (string.IsNullOrEmpty(likePattern))
        {
            return true;
        }

        var regexPattern = "^" + Regex.Escape(likePattern).Replace("%", ".*", StringComparison.Ordinal).Replace("_", ".", StringComparison.Ordinal) + "$";
        return Regex.IsMatch(value, regexPattern, RegexOptions.IgnoreCase, RegexTimeout);
    }

    private static Dictionary<string, string> ParseWhereFilters(string trailingSql)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(trailingSql))
        {
            return dict;
        }

        foreach (Match m in WhereEqualityRegex.Matches(trailingSql))
        {
            dict[m.Groups[1].Value] = m.Groups[2].Value;
        }

        return dict;
    }

    private static bool MatchesFilter(IReadOnlyDictionary<string, string> filters, string key, string candidate) =>
        !filters.TryGetValue(key, out var expected) || string.Equals(candidate, expected, StringComparison.OrdinalIgnoreCase);

    private static CatalogTableQuery BuildCatalogQuery(Match showSchemasMatch, Match showTablesMatch)
    {
        if (showSchemasMatch.Success)
        {
            var catalogFilter = showSchemasMatch.Groups[1].Success ? SanitizeQueryFilter(Unquote(showSchemasMatch.Groups[1].Value)) : null;
            return new CatalogTableQuery(DataSource: catalogFilter, IncludeInactive: false);
        }

        if (showTablesMatch.Success && showTablesMatch.Groups[1].Success)
        {
            var parts = showTablesMatch.Groups[1].Value.Split('.', StringSplitOptions.RemoveEmptyEntries).Select(Unquote).ToArray();
            if (parts.Length >= 2)
            {
                return new CatalogTableQuery(DataSource: SanitizeQueryFilter(parts[0]), Schema: SanitizeQueryFilter(parts[1]), IncludeInactive: false);
            }

            if (parts.Length == 1)
            {
                return new CatalogTableQuery(Schema: SanitizeQueryFilter(parts[0]), IncludeInactive: false);
            }
        }

        return new CatalogTableQuery(IncludeInactive: false);
    }

    private static string? SanitizeQueryFilter(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Length > CatalogTableQuery.MaxFilterLength ||
        value.AsSpan().IndexOfAny('\0', '\r', '\n') >= 0
            ? null
            : value;
}
