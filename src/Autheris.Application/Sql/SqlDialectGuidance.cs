namespace Autheris.Application.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The dialect-dependent sentences of the WebSQL agent guide and of the <c>TRY_CAST</c> refusal hint, derived from the capability table
/// the compiler uses, so the text cannot drift from the compiler. Every dialect list names the admitted WebSQL dialects only.
/// </summary>
public static class SqlDialectGuidance
{
    /// <summary>Admitted dialects whose sources accept <c>TRY_CAST</c>.</summary>
    internal static IReadOnlyList<DatabaseDialect> WithTryCast { get; } = Select(static c => c.SupportsTryCast);

    /// <summary>Admitted dialects that apply a row policy before the statement's expressions (evaluation fence).</summary>
    internal static IReadOnlyList<DatabaseDialect> Fenced { get; } = Select(static c => c.HasEvaluationFence);

    /// <summary>Admitted dialects without <c>TRY_CAST</c> that apply a row policy first: a column <c>CAST</c> is the alternative.</summary>
    internal static IReadOnlyList<DatabaseDialect> FencedWithoutTryCast { get; } = Select(static c => !c.SupportsTryCast && c.HasEvaluationFence);

    /// <summary>Admitted dialects that refuse an expression that could raise on a hidden row.</summary>
    internal static IReadOnlyList<DatabaseDialect> Unfenced { get; } = Select(static c => !c.HasEvaluationFence);

    /// <summary>Admitted dialects that refuse <c>LATERAL</c>.</summary>
    internal static IReadOnlyList<DatabaseDialect> WithoutLateral { get; } = Select(static c => !c.SupportsLateral);

    /// <summary>Admitted dialects that refuse <c>convert_timezone</c>.</summary>
    internal static IReadOnlyList<DatabaseDialect> WithoutTimeZoneConversion { get; } = Select(static c => !c.SupportsTimeZoneConversion);

    /// <summary>The guide's rule for tables with a row policy (after its bold label).</summary>
    public static string RowPolicyRule { get; } = BuildRowPolicyRule();

    /// <summary>The note after the guide's <c>LATERAL</c> rule; empty when every dialect supports it.</summary>
    public static string LateralNote { get; } = WithoutLateral.Count == 0
        ? string.Empty
        : $" {List(WithoutLateral)} sources refuse `LATERAL` (422 `{GovernedSqlErrorCodes.ConstructNotSupported}`, construct `LATERAL`).";

    /// <summary>The note on the sources without <c>convert_timezone</c>; empty when every dialect supports it.</summary>
    public static string TimeZoneNote { get; } = WithoutTimeZoneConversion.Count == 0
        ? string.Empty
        : $" `convert_timezone` is not available on {List(WithoutTimeZoneConversion)} sources (403 `{GovernedSqlErrorCodes.FunctionNotPermitted}`).";

    /// <summary>The fixed hint of a refused <c>TRY_CAST</c> (422 <c>SQL_CONSTRUCT_NOT_SUPPORTED</c>, construct <c>TRY_CAST</c>); no statement text.</summary>
    public static string TryCastHint { get; } = BuildTryCastHint();

    private static IReadOnlyList<DatabaseDialect> Select(Func<DialectCapabilities, bool> predicate) =>
        SqlDialectMapper.AdmittedDialects
            .Where(d => predicate(DialectCapabilityTable.Default.Get(SqlDialectMapper.ToTargetDialect(d))))
            .ToArray();

    private static string BuildRowPolicyRule()
    {
        var text = "whether a row policy applies depends on the caller, not on the statement.";
        if (Fenced.Count > 0)
        {
            var fencedTryCast = Fenced.Intersect(WithTryCast).ToArray();
            text += $" On {List(Fenced)} sources the row policy is applied before the statement's expressions, so an expression over columns sees only rows the caller can see; a value that does not convert or a division by zero still fails the statement. Write `a / NULLIF(b, 0)` as divisor there";
            if (fencedTryCast.Length > 0)
            {
                text += $", and `TRY_CAST(x AS ...)` instead of `CAST` on {List(fencedTryCast)} sources";
            }

            text += ".";
            if (FencedWithoutTryCast.Count > 0)
            {
                text += $" On {List(FencedWithoutTryCast)} sources `TRY_CAST` is refused (422 `{GovernedSqlErrorCodes.ConstructNotSupported}`, construct `TRY_CAST`); write `CAST(x AS ...)` there.";
            }
        }

        if (Unfenced.Count > 0)
        {
            var unfencedTryCast = Unfenced.Intersect(WithTryCast).ToArray();
            var unfencedNoTryCast = Unfenced.Except(WithTryCast).ToArray();
            text += $" On {List(Unfenced)} sources an expression that could raise an error on a hidden row (a `CAST` that can fail, a division, arithmetic that can overflow) is refused (422 `{GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed}`, with a `hint`) on every SQL surface (HTTP, MCP and the Trino transport): divide only by a constant other than zero";
            if (unfencedTryCast.Length > 0)
            {
                text += $", write `TRY_CAST(x AS ...)` instead of `CAST` on {List(unfencedTryCast)} sources";
            }

            if (unfencedNoTryCast.Length > 0)
            {
                text += $", and on {List(unfencedNoTryCast)} sources convert only to `varchar` or between date and time types";
            }

            text += ".";
        }

        return text;
    }

    private static string BuildTryCastHint()
    {
        var hint = "TRY_CAST is not supported for this data source.";
        if (FencedWithoutTryCast.Count > 0)
        {
            hint += $" On {List(FencedWithoutTryCast)} data sources write CAST(x AS ...) instead: on a table with a row policy the policy is applied before the cast, so it sees only rows the caller can see; a value that does not convert fails the statement.";
        }

        var unfencedNoTryCast = Unfenced.Except(WithTryCast).ToArray();
        if (unfencedNoTryCast.Length > 0)
        {
            hint += $" On {List(unfencedNoTryCast)} data sources convert only to varchar or between date and time types.";
        }

        return hint;
    }

    private static string List(IReadOnlyList<DatabaseDialect> dialects)
    {
        var names = dialects.Select(SqlDialectMapper.DisplayName).ToArray();
        return names.Length == 1 ? names[0] : string.Join(", ", names[..^1]) + " and " + names[^1];
    }
}
