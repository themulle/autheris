namespace TrinoSqlEngine.Functions;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

/// <summary>The sources a function listing is computed for.</summary>
public abstract record SqlFunctionContext
{
    private SqlFunctionContext()
    {
    }

    /// <summary>No source: only the functions every statement may use.</summary>
    public sealed record CoreOnly : SqlFunctionContext;

    /// <summary>One SQL source of the given dialect (single-source statements, configured additional functions apply).</summary>
    public sealed record SingleSource(TargetSqlDialect Dialect) : SqlFunctionContext;

    /// <summary>Several sources (federated statement); an empty list means sources without a SQL dialect only.</summary>
    public sealed record Combination(IReadOnlyList<TargetSqlDialect> SqlDialects) : SqlFunctionContext;
}

/// <summary>Whether a function works everywhere or only for some sources.</summary>
public enum SqlFunctionScope
{
    /// <summary>Permitted on every source, also in federated statements.</summary>
    Core,

    /// <summary>Permitted only for some sources (single-source statements or a subset of dialects).</summary>
    Source,
}

/// <summary>A function permitted in the resolved context, with its documentation.</summary>
public sealed record ResolvedSqlFunction(
    string Name,
    SqlFunctionKind Kind,
    SqlFunctionScope Scope,
    ImmutableArray<TargetSqlDialect> Dialects,
    bool Federated,
    bool Instance,
    bool Translated,
    bool Deterministic,
    string Description,
    ImmutableArray<SqlFunctionSignature> Signatures,
    string? Example);

/// <summary>The resolved function listing; <see cref="ETag"/> depends only on its content.</summary>
public sealed record SqlFunctionSet(ImmutableArray<ResolvedSqlFunction> Functions, ImmutableArray<SqlConstructEntry> Constructs, string ETag);

/// <summary>
/// Computes the functions a statement may call. The result is derived from the allowlists and the compiler map only: the signature has no
/// caller, tenant or source-name input, so the answer cannot differ between callers or reveal anything about a source.
/// Dialects are put in a fixed order, so the order the caller passes them in changes neither the listing nor its ETag.
/// </summary>
public static class SqlFunctionScopeResolver
{
    private const int MaxInstanceNameLength = 64;
    private const int MaxCachedSets = 64;
    private const string InstanceDescription = "Function permitted by this gateway's configuration.";

    // The result is a pure function of the key, so identical requests share one immutable set. Bounded: cleared when full.
    private static readonly ConcurrentDictionary<string, SqlFunctionSet> Cache = new(StringComparer.Ordinal);

    /// <summary>
    /// Resolves the listing for <paramref name="context"/>. <paramref name="timeZoneConversionAvailable"/> is the runtime proof that
    /// <c>convert_timezone</c> can run; without it the function is not listed.
    /// </summary>
    public static SqlFunctionSet Resolve(
        SqlFunctionContext context,
        IReadOnlyList<TargetSqlDialect> admittedDialects,
        IReadOnlyCollection<string>? additionalAllowedFunctions,
        bool timeZoneConversionAvailable)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(admittedDialects);

        var admitted = admittedDialects.Distinct().Order().ToArray();
        // Configured names only matter for a single source; the other contexts ignore them.
        var additional = context is SqlFunctionContext.SingleSource ? NormalizeAdditional(additionalAllowedFunctions) : [];
        var key = BuildKey(context, admitted, additional, timeZoneConversionAvailable);
        if (Cache.TryGetValue(key, out var cached)) return cached;

        var set = Compute(context, admitted, additional, timeZoneConversionAvailable);
        if (Cache.Count >= MaxCachedSets) Cache.Clear();
        Cache[key] = set;
        return set;
    }

    private static string BuildKey(SqlFunctionContext context, TargetSqlDialect[] admitted, List<string> additional, bool timeZone)
    {
        var sb = new StringBuilder();
        switch (context)
        {
            case SqlFunctionContext.CoreOnly: sb.Append("core"); break;
            case SqlFunctionContext.SingleSource s: sb.Append("single:").Append((int)s.Dialect); break;
            case SqlFunctionContext.Combination c:
                sb.Append("combo:").AppendJoin(',', c.SqlDialects.Distinct().Order().Select(static d => (int)d));
                break;
            default: throw new ArgumentOutOfRangeException(nameof(context));
        }

        sb.Append("|a:").AppendJoin(',', admitted.Select(static d => (int)d)).Append("|x:").AppendJoin(',', additional).Append("|t:").Append(timeZone ? '1' : '0');
        return sb.ToString();
    }

    private static SqlFunctionSet Compute(SqlFunctionContext context, TargetSqlDialect[] admitted, List<string> additional, bool timeZoneConversionAvailable)
    {
        var federated = SqlFunctionAllowlists.Federated;
        var baseSets = new IReadOnlySet<string>[admitted.Length];
        for (int i = 0; i < admitted.Length; i++) baseSets[i] = SqlFunctionAllowlists.EffectiveWebSql(admitted[i], null);

        var core = new HashSet<string>(federated, StringComparer.OrdinalIgnoreCase);
        foreach (var set in baseSets) core.IntersectWith(set);
        if (admitted.Length == 0) core.Clear();

        IReadOnlySet<string>[] dialectSets = baseSets;
        IReadOnlySet<string>? singleBase = null;
        IEnumerable<string> candidates;
        switch (context)
        {
            case SqlFunctionContext.CoreOnly:
                candidates = core;
                break;
            case SqlFunctionContext.SingleSource s:
                singleBase = SqlFunctionAllowlists.EffectiveWebSql(s.Dialect, null);
                dialectSets = new IReadOnlySet<string>[admitted.Length];
                for (int i = 0; i < admitted.Length; i++) dialectSets[i] = SqlFunctionAllowlists.EffectiveWebSql(admitted[i], additional);
                candidates = SqlFunctionAllowlists.EffectiveWebSql(s.Dialect, additional);
                break;
            case SqlFunctionContext.Combination c:
                {
                    var set = new HashSet<string>(federated, StringComparer.OrdinalIgnoreCase);
                    foreach (var d in c.SqlDialects.Distinct()) set.IntersectWith(SqlFunctionAllowlists.EffectiveWebSql(d, null));
                    candidates = set;
                    break;
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(context));
        }

        var catalog = SqlFunctionCatalog.Functions;
        var resolved = new List<ResolvedSqlFunction>();
        foreach (var name in candidates)
        {
            if (SqlFunctionPolicy.IsDeniedByDefault(name)
                || (SqlFunctionAllowlists.IsTimeZoneFunctionName(name) && name != "convert_timezone")
                || name == "measure"
                || (name == "convert_timezone" && !timeZoneConversionAvailable))
            {
                continue;
            }

            var dialects = ImmutableArray.CreateBuilder<TargetSqlDialect>(admitted.Length);
            for (int i = 0; i < admitted.Length; i++)
            {
                if (dialectSets[i].Contains(name)) dialects.Add(admitted[i]);
            }

            bool instance = singleBase is not null && !singleBase.Contains(name);
            bool isFederated = federated.Contains(name);
            bool translated = SqlFunctionAllowlists.TranslatedFunctionNames.Contains(name);
            var scope = core.Contains(name) ? SqlFunctionScope.Core : SqlFunctionScope.Source;

            if (catalog.TryGetValue(name, out var entry))
            {
                // A single source documents the function in its own dialect; every other context keeps the shared text.
                var (description, signatures, example) = entry.For((context as SqlFunctionContext.SingleSource)?.Dialect);
                resolved.Add(new ResolvedSqlFunction(name, entry.Kind, scope, dialects.ToImmutable(), isFederated, instance, translated,
                    !SqlFunctionVolatility.IsVolatile(name), description, signatures, example));
            }
            else if (instance)
            {
                resolved.Add(new ResolvedSqlFunction(name, SqlFunctionKind.Scalar, scope, dialects.ToImmutable(), isFederated, true, translated,
                    false, InstanceDescription, [], null));
            }
            else
            {
                throw new InvalidOperationException($"The function catalog has no entry for the permitted function '{name}'.");
            }
        }

        var ordered = resolved
            .OrderBy(static f => f.Scope)
            .ThenBy(static f => f.Name, StringComparer.OrdinalIgnoreCase)
            .ToImmutableArray();
        var constructs = SqlFunctionCatalog.Constructs;
        return new SqlFunctionSet(ordered, constructs, ComputeETag(ordered, constructs));
    }

    // Lower-case, trimmed, bounded, distinct, sorted and plain identifier characters only; anything else could never match a compiler rule.
    private static List<string> NormalizeAdditional(IReadOnlyCollection<string>? names)
    {
        var result = new SortedSet<string>(StringComparer.Ordinal);
        if (names is null) return [];
        foreach (var raw in names)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var name = raw.Trim().ToLowerInvariant();
            if (name.Length > MaxInstanceNameLength || !name.All(static c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_')) continue;
            result.Add(name);
        }

        return [.. result];
    }

    private static string ComputeETag(ImmutableArray<ResolvedSqlFunction> functions, ImmutableArray<SqlConstructEntry> constructs)
    {
        var sb = new StringBuilder();
        foreach (var f in functions)
        {
            sb.Append("fn|").Append(f.Name).Append('|').Append(f.Kind).Append('|').Append(f.Scope).Append('|')
                .Append(string.Join(',', f.Dialects)).Append('|')
                .Append(f.Federated ? '1' : '0').Append(f.Instance ? '1' : '0').Append(f.Translated ? '1' : '0').Append(f.Deterministic ? '1' : '0').Append('|')
                .Append(f.Description).Append('|')
                .Append(string.Join(';', f.Signatures.Select(static s => string.Join(',', s.Args) + "->" + s.Returns))).Append('|')
                .Append(f.Example).Append('\n');
        }

        foreach (var c in constructs)
        {
            sb.Append("construct|").Append(c.Name).Append('|').Append(c.Syntax).Append('|').Append(c.Description).Append('\n');
        }

        sb.Append("version|").Append(SqlFunctionCatalog.Version.ToString(CultureInfo.InvariantCulture)).Append('\n');
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return "\"fs1-" + Convert.ToHexStringLower(hash.AsSpan(0, 16)) + "\"";
    }
}
