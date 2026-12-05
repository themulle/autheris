namespace TrinoSqlEngine;

using System;
using System.Collections.Frozen;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;

/// <summary>Read-only views of the allowlists for the function reference (what a WebSQL statement is really allowed to call).</summary>
public static partial class SqlFunctionAllowlists
{
    /// <summary>
    /// The names a single-source WebSQL statement on <paramref name="dialect"/> may call: the default allowlist plus the configured
    /// additional names plus the translated date functions (WebSQL always translates them), narrowed to the names that have a rule in
    /// the compiler map of the dialect and minus the names the dialect generator refuses (<see cref="GeneratorUnsupported"/>). A configured
    /// name without a compiler rule is not effective and is not listed.
    /// </summary>
    public static IReadOnlySet<string> EffectiveWebSql(TargetSqlDialect dialect, IEnumerable<string>? additionalAllowedFunctions)
    {
        if (additionalAllowedFunctions is null || !additionalAllowedFunctions.Any())
        {
            return BaseEffective.GetOrAdd(dialect, static d => Compute(d, null));
        }

        return Compute(dialect, additionalAllowedFunctions);
    }

    // The default set of a dialect never changes, so it is computed once.
    private static readonly ConcurrentDictionary<TargetSqlDialect, IReadOnlySet<string>> BaseEffective = new();

    private static IReadOnlySet<string> Compute(TargetSqlDialect dialect, IEnumerable<string>? additional)
    {
        var compiler = CompilerNames(dialect);
        var unsupported = GeneratorUnsupported(dialect);
        return WithDateTranslation(Build(dialect, additional))
            .Where(name => compiler.Contains(name) && !unsupported.Contains(name))
            .ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    private static readonly FrozenSet<string> SqlServerUnsupported = new[] { "lpad", "rpad", "octet_length", "nth_value" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> TimeZoneUnsupported = new[] { "convert_timezone" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Names that are on the allowlist of <paramref name="dialect"/> but that its generator refuses to emit (no exact native equivalent).
    /// They are not effective, so they are not listed. <c>convert_timezone</c> is refused wherever the dialect has no time zone conversion.
    /// A test compiles every entry, so the set cannot go stale when a generator learns a function.
    /// </summary>
    internal static IReadOnlySet<string> GeneratorUnsupported(TargetSqlDialect dialect) =>
        UnsupportedByDialect.GetOrAdd(dialect, static d =>
        {
            var timeZone = Ast.Capabilities.DialectCapabilityTable.Default.TryGet(d, out var caps) && caps.SupportsTimeZoneConversion;
            if (d == TargetSqlDialect.SqlServer)
            {
                return timeZone ? SqlServerUnsupported : SqlServerUnsupported.Union(TimeZoneUnsupported).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
            }

            return timeZone ? FrozenSet<string>.Empty : TimeZoneUnsupported;
        });

    private static readonly ConcurrentDictionary<TargetSqlDialect, IReadOnlySet<string>> UnsupportedByDialect = new();

    /// <summary>The list of the federated planner (step 1): additional names and date translation do not apply to it.</summary>
    public static IReadOnlySet<string> Federated => DuckDb;

    /// <summary>Names that the compiler rewrites into another form (date functions and the governed time zone conversion).</summary>
    public static IReadOnlySet<string> TranslatedFunctionNames => TranslatedNames.Value;

    // Lazy: static initializers of a partial class run in an undefined file order and the name arrays live in the other part.
    private static readonly Lazy<FrozenSet<string>> TranslatedNames = new(static () =>
        TrinoDateFunctions.Concat(TrinoDatePartFunctions).Concat(GovernedOnlyFunctions).ToFrozenSet(StringComparer.OrdinalIgnoreCase));
}
