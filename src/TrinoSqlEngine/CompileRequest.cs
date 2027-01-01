namespace TrinoSqlEngine;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Security;
using TrinoSqlEngine.Governance;

/// <summary>
/// Statement classes a request allows in addition to SELECT. A class is compiled only when the request allows it <b>and</b> the
/// dialect capability entry lists it (<see cref="Ast.Capabilities.DialectCapabilities.DmlStatements"/>); otherwise it is rejected (fail closed).
/// </summary>
[Flags]
public enum StatementPermissions { ReadOnly = 0, Insert = 1, Update = 2, Delete = 4, Merge = 8 }

public enum GovernedSubqueryStrategy { Correlated = 0 }

public enum DmlWriteOperation { Insert = 1, Update = 2, Delete = 3 }

public sealed record DmlWritePermit(
    DmlWriteOperation Operation,
    IReadOnlySet<string> WritableColumns,
    IReadOnlySet<string> WriteProtectedColumns,
    bool BoundedSingleTable = false,
    IReadOnlyList<string>? PrimaryKeyColumns = null,
    long? BoundedMaxRows = null);

/// <summary>
/// DML guard switches (plan 4.1), enforced by the typed security visitor and proved by the coverage verifier. <see cref="Strict"/> is
/// the only value the governed compiler accepts (CR-ADG-38): any other combination is rejected with a
/// <see cref="SqlCompileConfigurationException"/>. The type stays so that the injector and verifier can be unit-tested against
/// each switch.
/// </summary>
public sealed record DmlGuardOptions(
    bool EnforceWithCheckOption,
    bool RejectUnfilteredDml,
    bool RejectMaskedColumnsInDml,
    bool RejectMaskedColumnsInPredicates,
    bool RejectConsentFilteredInsert,
    bool RejectWholeRowReferencesInDml,
    bool RejectPolicyColumnAssignment = true)
{
    public static DmlGuardOptions Strict { get; } = new(true, true, true, true, true, true, true);
}

/// <summary>
/// Withholds the groups of a grouped read with fewer than <paramref name="Minimum"/> rows, and with them the smallest of the other groups, before the
/// order and the limit apply. Set by the application, never from SQL text.
/// </summary>
/// <param name="CountAlias">The alias of the select item that holds the size of a group.</param>
/// <param name="Minimum">The minimum size, at least 2.</param>
public sealed record SmallGroupSuppression(string CountAlias, long Minimum);

/// <summary>Typed governance input of a compile (replaces string providers and the mutable options bag).</summary>
public sealed record GovernancePolicy
{
    public required IPolicyPredicateProvider RowFilters { get; init; }
    public required IColumnMaskProvider Masks { get; init; }
    public required ITableCatalog Catalog { get; init; }
    public IPerCellColumnProvider PerCellColumns { get; init; } = EmptyPerCellColumnProvider.Instance;
    public DmlGuardOptions Dml { get; init; } = DmlGuardOptions.Strict;
    public DmlWritePermit? Write { get; init; }
    public IReadOnlySet<string> TablesWithConsentRowFilter { get; init; } = FrozenSet<string>.Empty;
    public IReadOnlySet<string> TablesWithMaskedColumns { get; init; } = FrozenSet<string>.Empty;
    public GovernedSubqueryStrategy SubqueryStrategy { get; init; }
    public string? PrincipalCacheKey { get; init; }
    public long GovernanceEpoch { get; init; }
}

/// <summary>
/// Immutable compile input. There is no default dialect: a missing or unsupported dialect fails closed. Every property is part
/// of the plan-cache key (see <see cref="Ast.Emit.CompileCacheKey"/>).
/// </summary>
public sealed record CompileRequest
{
    public required TargetSqlDialect TargetDialect { get; init; }
    public required GovernancePolicy Policy { get; init; }
    public required SqlTokenSecurityOptions TokenGuards { get; init; }
    public StatementPermissions Statements { get; init; } = StatementPermissions.ReadOnly;
    public long EnforcedMaxRows { get; init; }
    public bool TranslateTrinoDateFunctions { get; init; }

    /// <summary>
    /// Intentionally has no effect on the output (CR-ADG-23): the compiler always projects only cataloged columns, because the
    /// verifier proves that shape (CR-ADG-06). The flag stays so that the plan-cache key reflects the caller's intent and a future
    /// opt-out would not silently share cached templates with the strict default.
    /// </summary>
    public bool EnforceCatalogProjection { get; init; } = true;

    public IReadOnlySet<string>? AllowedFunctions { get; init; }
    public IReadOnlySet<string>? AllowedTableFunctions { get; init; }

    /// <summary>Test-only (an architecture test forbids setting it in <c>src</c>). Dialects without a production tier stay rejected.</summary>
    public bool AllowExperimentalDialect { get; init; }

    /// <summary>Budget of one compile. Exceeding it is a typed<see cref="Ast.Capabilities.SqlLimitExceededException"/>.</summary>
    public TimeSpan CompileTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Maximum emitted length divided by the input length (floor 64 characters of input); 05.</summary>
    public int MaxExpansionFactor { get; init; } = 64;

    /// <summary>Value-free shapes of the client list parameters the statement references; part of the cache key.</summary>
    public Ast.Emit.ClientListShapes ClientLists { get; init; } = Ast.Emit.ClientListShapes.Empty;

    /// <summary>Names of the scalar client parameters whose value is null (value-free; part of the cache key through its canonical form).</summary>
    public Ast.Emit.ClientNullShapes ClientNulls { get; init; } = Ast.Emit.ClientNullShapes.Empty;

    /// <summary>
    /// true only when the application proved time zone conversion for<see cref="TargetDialect"/> (registry self-test, and for
    /// DuckDB the ICU probe). The default is false (fail closed): every caller that does not pass the proof rejects the function. It is part
    /// of the cache key because the compile cache key serializes every public property.
    /// </summary>
    public bool TimeZoneConversionAvailable { get; init; }

    /// <summary>
    /// Issue #277:<c>WITH RECURSIVE</c> compiles only when the caller opts in. The default is false (fail closed); a
    /// recursive WITH is rejected independent of this flag inside DML. Part of the cache key like every public property.
    /// </summary>
    public bool AllowRecursiveCte { get; init; }

    /// <summary>
    /// Issue #277: the SQL Server<c>OPTION (MAXRECURSION n)</c> value, 1..<see cref="CompileLimits.MaxRecursionDepthLimit"/>.
    /// It comes from validated options, never from SQL text; it is validated only when <see cref="AllowRecursiveCte"/> is set.
    /// </summary>
    public int MaxRecursionDepth { get; init; } = CompileLimits.DefaultMaxRecursionDepth;

    /// <summary>
    /// SQL Server engine version of the target; selects syntax only. The default is the portable 2017 SQL. Any other value is valid
    /// only for <see cref="TargetSqlDialect.SqlServer"/>. Part of the cache key like every public property, so a template compiled for
    /// one version is never served to another.
    /// </summary>
    public SqlServerVersion SqlServerVersion { get; init; } = SqlServerVersion.Sql2017;

    /// <summary>
    /// When true, the root pagination offset is emitted as a bind slot (ParameterOrigin.PageOffset)
    /// instead of an inline literal or absent clause. Part of the value-free template cache key.
    /// </summary>
    public bool BindPageOffset { get; init; }

    /// <summary>
    /// Names (without the marker prefix) of the gateway-owned bound parameters that may be a LIKE pattern on SQL Server. Only the
    /// application sets it, from the parameters of a planned table read it generated itself; user SQL can never name one (the planned
    /// read carries no client SQL). Default empty (fail closed): every other non-literal SQL Server LIKE pattern is rejected. Part of
    /// the cache key like every public property.
    /// </summary>
    public IReadOnlySet<string> GatewayLikePatternParameters { get; init; } = FrozenSet<string>.Empty;

    /// <summary>
    /// The declared primary key of the table a paged read targets. When set, the compiler reports on <see cref="CompiledSql.KeysetKey"/> /
    /// <see cref="CompiledSql.KeysetUnavailable"/> whether the statement is eligible for keyset continuation. Part of the cache key.
    /// </summary>
    public KeysetCandidate? Keyset { get; init; }

    /// <summary>
    /// What happens to a projection item that aggregates a masked column. The default refuses the statement;
    /// <see cref="MaskedAggregateMode.Null"/> is valid only for a read-only request. Part of the cache key like every public property.
    /// </summary>
    public MaskedAggregateMode MaskedAggregates { get; init; } = MaskedAggregateMode.Refuse;

    /// <summary>The minimum size of the groups of the statement; null when it has none. Part of the cache key like every public property.</summary>
    public SmallGroupSuppression? SmallGroups { get; init; }

    internal long? PageOffset { get; init; }

    /// <summary>A server-issued keyset continuation (requires <see cref="Keyset"/>, never together with a page offset).</summary>
    internal KeysetSeek? KeysetSeek { get; init; }
    internal long MaxAllowedOffset { get; init; } = 1_000_000;
}

/// <summary>
/// CR-ADG-14 / CR-ADG-15 / bounds the caller-controlled compile knobs and forces the dialect-mandatory token guards.
/// A non-positive or infinite timeout and a non-positive expansion factor are rejected; larger values are clamped to the maximum.
/// </summary>
public static class CompileLimits
{
    /// <summary>Upper bound of <see cref="CompileRequest.CompileTimeout"/>.</summary>
    public static readonly TimeSpan MaxCompileTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Upper bound of <see cref="CompileRequest.MaxExpansionFactor"/>.</summary>
    public const int MaxExpansionFactorLimit = 256;

    /// <summary>
    /// Floor of the user-SQL length the output budget is computed from (<c>MaxExpansionFactor * max(length, floor)</c>), so that a very short
    /// statement still gets a usable text budget. Public so that callers can reproduce the compiler's budget formula (issue #107).
    /// </summary>
    public const int MinimumInputForExpansion = 64;

    /// <summary>Default of <see cref="CompileRequest.MaxRecursionDepth"/>.</summary>
    public const int DefaultMaxRecursionDepth = 100;

    /// <summary>Upper bound of <see cref="CompileRequest.MaxRecursionDepth"/> (SQL Server accepts 0..32767; 0 means unlimited and is never allowed).</summary>
    public const int MaxRecursionDepthLimit = 10000;

    /// <summary>The request the compiler actually runs: validated, clamped, with the mandatory guards of the dialect.</summary>
    public static CompileRequest Normalize(CompileRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.CompileTimeout <= TimeSpan.Zero || request.CompileTimeout == System.Threading.Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "CompileTimeout must be positive and finite; the compile budget cannot be disabled.");
        }

        if (request.MaxExpansionFactor < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "MaxExpansionFactor must be at least 1.");
        }

        if (request.AllowRecursiveCte && request.MaxRecursionDepth is < 1 or > MaxRecursionDepthLimit)
        {
            // a zero, negative or oversized bound would disable or widen the runaway guard; a configuration error, fail closed.
            throw new SqlCompileConfigurationException("The governed SQL compiler requires a valid recursion depth bound.");
        }

        if (!Enum.IsDefined(request.SqlServerVersion))
        {
            throw new SqlCompileConfigurationException("The governed SQL compiler requires a supported SQL Server version.");
        }

        if (request.TargetDialect != TargetSqlDialect.SqlServer && request.SqlServerVersion != SqlServerVersion.Sql2017)
        {
            // a version on another dialect is a wiring bug; it must not alter output or fragment the cache keys of that dialect.
            throw new SqlCompileConfigurationException("A SQL Server version is valid only for the SQL Server dialect.");
        }

        if (!Enum.IsDefined(request.MaskedAggregates))
        {
            throw new SqlCompileConfigurationException("The governed SQL compiler requires a known masked aggregate mode.");
        }

        if (request.MaskedAggregates != MaskedAggregateMode.Refuse && (request.Statements != StatementPermissions.ReadOnly || request.Policy?.Write is not null))
        {
            // a written value could not carry the masked flag of its column.
            throw new SqlCompileConfigurationException("Masked aggregates can be returned as NULL only by a read-only request.");
        }

        if (request.SmallGroups is { } groups && (groups.Minimum < 2 || string.IsNullOrWhiteSpace(groups.CountAlias) || request.Statements != StatementPermissions.ReadOnly))
        {
            throw new SqlCompileConfigurationException("Small groups need a minimum size of two, the alias of the group size and a read-only request.");
        }

        var timeout = request.CompileTimeout > MaxCompileTimeout ? MaxCompileTimeout : request.CompileTimeout;
        int factor = Math.Min(request.MaxExpansionFactor, MaxExpansionFactorLimit);

        // Databricks resolves ${...} variable substitution in the engine: the guard is not optional (CR-ADG-15).
        var guards = request.TokenGuards;
        if (request.TargetDialect == TargetSqlDialect.Databricks && !guards.RejectVariableSubstitutionSequences)
        {
            guards = guards with { RejectVariableSubstitutionSequences = true };
        }

        return timeout == request.CompileTimeout && factor == request.MaxExpansionFactor && ReferenceEquals(guards, request.TokenGuards)
            ? request
            : request with { CompileTimeout = timeout, MaxExpansionFactor = factor, TokenGuards = guards };
    }
}

public enum SqlCompileNotSupportedReason { Dialect, StatementClass, Construct }

/// <summary>
/// The statement, dialect or construct is not (yet) supported by the governed compiler. Fail closed: nothing is emitted. The
/// message names the category only, never request text.
/// </summary>
public class SqlCompileNotSupportedException : SecurityException
{
    public SqlCompileNotSupportedReason Reason { get; }

    public SqlCompileNotSupportedException(SqlCompileNotSupportedReason reason, string detail)
        : base($"Not yet supported by the governed SQL compiler: {reason} ({detail}).")
    {
        Reason = reason;
    }

    /// <summary>A rejection of a catalogued statement-structure construct; the label is safe to show the caller.</summary>
    public SqlCompileNotSupportedException(SqlCompileNotSupportedReason reason, string detail, string publicConstruct)
        : this(reason, detail)
    {
        PublicConstruct = publicConstruct;
    }

    /// <summary>The <see cref="Ast.Builder.SqlConstructCatalog"/> label of the rejected construct, or <c>null</c> when it must stay unnamed.</summary>
    public string? PublicConstruct { get; private set; }

    /// <summary>1-based line of the construct in the client text, when known.</summary>
    public int? Line { get; private set; }

    /// <summary>1-based column of the construct in the client text, when known.</summary>
    public int? Column { get; private set; }

    /// <summary>Sets the position once; a position that is already known is kept.</summary>
    public void LocateAt(int line, int column)
    {
        if (Line is null)
        {
            Line = line;
            Column = column;
        }
    }
    /// <summary>Makes the rejection unnamed again (the construct cannot be tied to the client text).</summary>
    public void WithdrawPublicConstruct()
    {
        PublicConstruct = null;
        Line = null;
        Column = null;
    }

    /// <summary>Forgets the position (it was computed against text the client did not write).</summary>
    public void DropPosition()
    {
        Line = null;
        Column = null;
    }
}

/// <summary>
/// CR-ADG-38: the compile request asks for a weaker security posture than the governed path allows (for example a relaxed DML
/// guard). The guards are fixed; they cannot be relaxed per request. The message names no setting and no value.
/// </summary>
public sealed class SqlCompileConfigurationException : SecurityException
{
    public SqlCompileConfigurationException()
        : base("The governed SQL compiler does not allow a security guard to be relaxed per request.")
    {
    }

    /// <summary>A fixed, value-free message chosen by the compiler (never request text).</summary>
    internal SqlCompileConfigurationException(string message)
        : base(message)
    {
    }
}
