namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Functions;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;

/// <summary><c>SHOW FUNCTIONS [FROM source[, source...]] [LIKE 'pattern']</c> and the source visibility lookup behind it.</summary>
public static partial class TrinoMetadataQueryHandler
{
    /// <summary>Most sources one request may name.</summary>
    public const int MaxFunctionSources = 16;

    /// <summary>Longest source name accepted.</summary>
    public const int MaxFunctionSourceNameLength = 128;

    private const int MaxShowFunctionsRawLength = 8192;

    /// <summary>The one message of every source refusal (unknown, invisible, malformed, over limit); never carries a source name.</summary>
    public const string FunctionSourceDeniedMessage = "Access to the data source is denied or the data source is not registered in the governance catalog.";

    private static readonly Regex ShowFunctionsRegex = new(
        @"^SHOW\s+FUNCTIONS(?:\s+FROM\s+([A-Za-z0-9_""-]+(?:\s*,\s*[A-Za-z0-9_""-]+){0,15}))?(?:\s+LIKE\s+'([^']{0,256})')?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        RegexTimeout);

    /// <summary>The visible tables of one source reduced to what the function listing needs.</summary>
    /// <param name="SqlDialects">Executable SQL dialects of the visible tables.</param>
    /// <param name="HasOtherTables">A visible table is not an executable SQL table (HTTP source or unsupported dialect).</param>
    public sealed record VisibleSourceShape(IReadOnlySet<TargetSqlDialect> SqlDialects, bool HasOtherTables);

    /// <summary>True when <paramref name="sql"/> is exactly a <c>SHOW FUNCTIONS</c> statement.</summary>
    public static bool IsShowFunctions(string? sql) =>
        sql is not null && StartsLikeShow(sql) && TryParseShowFunctions(NormalizeSql(sql), out _, out _);

    /// <summary>Allocation-free pre-guard: bounded length and first token (after whitespace and <c>--</c> lines) is SHOW.</summary>
    private static bool StartsLikeShow(string sql)
    {
        if (sql.Length > MaxShowFunctionsRawLength)
        {
            return false;
        }

        var span = sql.AsSpan();
        while (true)
        {
            span = span.TrimStart();
            if (!span.StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            var newline = span.IndexOf('\n');
            if (newline < 0)
            {
                return false;
            }

            span = span[(newline + 1)..];
        }

        return span.StartsWith("SHOW", StringComparison.OrdinalIgnoreCase);
    }

    internal static string NormalizeForFunctions(string sql) => NormalizeSql(sql);

    /// <summary>Splits a normalized statement into its raw source tokens and LIKE literal. A regex timeout is "not this statement".</summary>
    internal static bool TryParseShowFunctions(string normalized, out IReadOnlyList<string> sources, out string? like)
    {
        sources = [];
        like = null;
        if (normalized.Length > 4096)
        {
            return false;
        }

        try
        {
            var match = ShowFunctionsRegex.Match(normalized);
            if (!match.Success)
            {
                return false;
            }

            if (match.Groups[1].Success)
            {
                sources = [.. match.Groups[1].Value.Split(',').Select(static t => t.Trim())];
            }

            like = match.Groups[2].Success ? match.Groups[2].Value : null;
            return true;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static async Task<GovernedSqlResult> ShowFunctionsAsync(
        string rawSql,
        IReadOnlyList<string> sources,
        string? like,
        ClaimsPrincipal user,
        TenantId tenantId,
        ITableMetadataRepository metadataRepository,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        TrinoMetadataVisibility visibility,
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState,
        int? rowLimit,
        CancellationToken ct)
    {
        var shapes = await ResolveVisibleSourcesAsync(sources, user, tenantId, metadataRepository, consentRepository, gatewayOptions, visibility, ct).ConfigureAwait(false);
        var set = WebSqlFunctionReferenceService.BuildSet(sources, shapes, gatewayOptions?.WebSql?.AdditionalAllowedFunctions, timeZoneState);
        return ShowFunctionsResult(rawSql, set, like, rowLimit);
    }

    /// <summary>
    /// Resolves each named source through the same visibility pipeline as SHOW TABLES. A visible table counts only when its source is enabled
    /// (<paramref name="liveEnablement"/>, when wired, as discovery applies it) and, for a SQL table, allowed for the tenant
    /// (<c>WebSql:TenantDataSourceAllowlist</c>), as a statement on it would be. Any source that is malformed, unknown, invisible, not usable or
    /// without a counted table fails the whole request with one fixed refusal; the reads run for every well-formed source either way.
    /// </summary>
    internal static async Task<IReadOnlyDictionary<string, VisibleSourceShape>> ResolveVisibleSourcesAsync(
        IReadOnlyList<string> sources,
        ClaimsPrincipal user,
        TenantId tenantId,
        ITableMetadataRepository metadataRepository,
        IConsentRepository? consentRepository,
        GatewayOptions? gatewayOptions,
        TrinoMetadataVisibility visibility,
        CancellationToken ct,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null)
    {
        var result = new Dictionary<string, VisibleSourceShape>(StringComparer.OrdinalIgnoreCase);
        var denied = sources.Count > MaxFunctionSources;
        var names = new List<string>(Math.Min(sources.Count, MaxFunctionSources));
        foreach (var token in sources.Take(MaxFunctionSources))
        {
            var name = Unquote(token);
            if (!IsWellFormedSourceName(name))
            {
                denied = true;
                continue;
            }

            if (!names.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                names.Add(name);
            }
        }

        foreach (var name in names)
        {
            var sourceTables = await CatalogTablePageReader.ReadDataSourceAsync(metadataRepository, name, ct: ct).ConfigureAwait(false);
            var (visible, _) = await LoadVisibleTablesAsync(
                sourceTables, user, tenantId, consentRepository, gatewayOptions, visibility, ct).ConfigureAwait(false);

            var dialects = new HashSet<TargetSqlDialect>();
            var hasOther = false;
            var count = 0;
            foreach (var table in Autheris.Application.DataSources.TransportDiscoveryFilter.ApplyEnablement(liveEnablement, visible))
            {
                if (!string.Equals(table.Identifier.Domain, name, StringComparison.OrdinalIgnoreCase) ||
                    !IsAllowedForTenant(table, gatewayOptions, tenantId))
                {
                    continue;
                }

                count++;
                if (table.Table.DataSourceType == DataSourceType.Sql &&
                    DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect) &&
                    SqlDialectMapper.IsExecutable(dialect))
                {
                    dialects.Add(SqlDialectMapper.ToTargetDialect(dialect));
                }
                else
                {
                    hasOther = true;
                }
            }

            if (count == 0)
            {
                denied = true;
                continue;
            }

            result[name] = new VisibleSourceShape(dialects, hasOther);
        }

        if (denied)
        {
            throw new WebSqlTableDeniedException(FunctionSourceDeniedMessage);
        }

        return result;
    }

    // A SQL table counts only when a statement on its source would pass the tenant data source allowlist.
    private static bool IsAllowedForTenant(TableMetadata table, GatewayOptions? gatewayOptions, TenantId tenantId) =>
        table.Table.DataSourceType != DataSourceType.Sql ||
        GovernedSqlExecutionService.IsDataSourceAllowedForTenant(
            gatewayOptions?.WebSql ?? new WebSqlOptions(), tenantId, Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(table));

    internal static bool IsWellFormedSourceName(string name)
    {
        if (name.Length is 0 or > MaxFunctionSourceNameLength)
        {
            return false;
        }

        foreach (var c in name)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    internal static GovernedSqlResult ShowFunctionsResult(string rawSql, SqlFunctionSet set, string? like, int? rowLimit)
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        foreach (var f in set.Functions)
        {
            if (!MatchesWildcard(f.Name, like))
            {
                continue;
            }

            var kind = f.Kind switch { SqlFunctionKind.Aggregate => "aggregate", SqlFunctionKind.Window => "window", _ => "scalar" };
            var scope = f.Scope == SqlFunctionScope.Core ? "core" : "source";
            if (f.Signatures.IsDefaultOrEmpty)
            {
                rows.Add(FunctionRow(f, string.Empty, string.Empty, kind, scope));
                continue;
            }

            foreach (var sig in f.Signatures)
            {
                rows.Add(FunctionRow(f, sig.Returns, string.Join(", ", sig.Args), kind, scope));
            }
        }

        string[] columns = ["Function", "Return Type", "Argument Types", "Function Type", "Deterministic", "Description", "Scope", "Example"];
        return BuildResult(rawSql, columns, rows, 0, rowLimit);
    }

    private static Dictionary<string, object?> FunctionRow(ResolvedSqlFunction f, string returns, string args, string kind, string scope) =>
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["Function"] = f.Name,
            ["Return Type"] = returns,
            ["Argument Types"] = args,
            ["Function Type"] = kind,
            ["Deterministic"] = f.Deterministic,
            ["Description"] = f.Description,
            ["Scope"] = scope,
            ["Example"] = f.Example
        };

    /// <summary>
    /// LIKE matcher for function names: <c>%</c> matches any run, <c>_</c> one character, everything else is literal (no regex, no escape
    /// character). Greedy single-backtrack matching, bounded by pattern length times name length.
    /// </summary>
    internal static bool MatchesWildcard(string value, string? pattern)
    {
        if (string.IsNullOrEmpty(pattern))
        {
            return true;
        }

        int v = 0, p = 0, star = -1, mark = 0;
        while (v < value.Length)
        {
            if (p < pattern.Length && pattern[p] == '%')
            {
                star = p++;
                mark = v;
            }
            else if (p < pattern.Length && (pattern[p] == '_' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(value[v])))
            {
                p++;
                v++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                v = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '%')
        {
            p++;
        }

        return p == pattern.Length;
    }
}
