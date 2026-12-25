namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Linq;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

/// <summary>What is known about the type of a value, as far as time zones matter.</summary>
internal enum TimestampKind
{
    Unknown,

    /// <summary>The NULL literal: it takes the type of its context.</summary>
    Null,

    /// <summary>An instant: a timestamp with time zone.</summary>
    Zoned,

    /// <summary>A timestamp without time zone.</summary>
    Plain,

    /// <summary>A known type that is no timestamp.</summary>
    Other
}

/// <summary>What the caller may not read of a value; the strongest one of all columns the value reads.</summary>
internal enum ColumnProtection
{
    None,

    /// <summary>Reads a column that the caller sees masked.</summary>
    Masked,

    /// <summary>Reads a column whose existence the caller may not learn.</summary>
    Hidden
}

/// <param name="Kind">The type family of the value.</param>
/// <param name="ReadsZone">The value was made from a value with time zone by something other than <c>convert_timezone</c>, so it can depend on the stored offset or the session.</param>
/// <param name="IsTraced">Every column the value reads was followed to one catalog column. False for the default: nothing is known.</param>
/// <param name="Protection">The strongest protection of the columns the value reads.</param>
internal readonly record struct TimestampOrigin(TimestampKind Kind, bool ReadsZone, bool IsTraced, ColumnProtection Protection);

/// <summary>
/// Follows a value to its catalog columns to tell whether it is a timestamp with or without time zone, and whether a protected column is behind it.
/// Every doubt (an unknown source, an ambiguous name, a subquery, a recursive CTE, branches of different types) gives a value that is not traced
/// or has no known kind; the caller refuses it.
/// </summary>
internal sealed class TimestampOriginTracer(ITableCatalog catalog, TargetSqlDialect dialect, IColumnMaskProvider masks)
    : QueryColumnTracer<TimestampOrigin>(catalog, dialect)
{
    /// <summary>The recursive member may read other columns than the anchor.</summary>
    protected override bool TracesRecursiveDefinitions => false;

    public TimestampOrigin OriginOf(Expression expression, QueryBlockScope<TimestampOrigin>? scope) =>
        Derive(expression, scope ?? new QueryBlockScope<TimestampOrigin>(null));

    protected override TimestampOrigin FromCatalog(TableCatalogEntry table, CatalogColumn column)
    {
        var protection = ProtectionOf(table.Identity, column.Name);

        // Nothing but the protection of a hidden column is passed on, so it answers like a column that does not exist.
        if (protection == ColumnProtection.Hidden) return new TimestampOrigin(TimestampKind.Unknown, false, false, protection);
        var kind = PlainTimestampClassifier.IsZoned(Dialect, column.DataType) ? TimestampKind.Zoned
            : PlainTimestampClassifier.IsPlain(Dialect, column.DataType) ? TimestampKind.Plain
            : TimestampKind.Other;
        return new TimestampOrigin(kind, kind == TimestampKind.Zoned, true, protection);
    }

    /// <summary>
    /// A failing lookup is uncertainty and counts as protected. A column the caller may not know is masked with NULL, so that mask never says
    /// "masked" to the caller; neither does a mask that cannot be read.
    /// </summary>
    private ColumnProtection ProtectionOf(TableIdentity table, string column)
    {
        try
        {
            if (!masks.HasMask(table, column)) return ColumnProtection.None;
            return masks.GetMask(table, column).Kind == MaskKind.Nullify ? ColumnProtection.Hidden : ColumnProtection.Masked;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return ColumnProtection.Hidden;
        }
    }

    protected override TimestampOrigin Common(TimestampOrigin left, TimestampOrigin right)
    {
        var (kind, readsZone) = Common((left.Kind, left.ReadsZone), (right.Kind, right.ReadsZone));
        return new TimestampOrigin(kind, readsZone, left.IsTraced && right.IsTraced, Strongest(left.Protection, right.Protection));
    }

    protected override TimestampOrigin Derive(Expression expression, QueryBlockScope<TimestampOrigin> scope)
    {
        bool isTraced = true;
        var protection = ColumnProtection.None;
        foreach (var node in Nodes(expression, static _ => true))
        {
            switch (node)
            {
                case SelectStatement:
                    isTraced = false;
                    break;
                case ColumnReference column:
                    var origin = Resolve(column, scope);
                    isTraced &= origin.IsTraced;
                    protection = Strongest(protection, origin.Protection);
                    break;
            }
        }

        var (kind, readsZone) = Shape(expression, scope);
        return new TimestampOrigin(kind, readsZone, isTraced, protection);
    }

    private static ColumnProtection Strongest(ColumnProtection a, ColumnProtection b) => a > b ? a : b;

    private static TimestampOrigin Resolve(ColumnReference column, QueryBlockScope<TimestampOrigin> scope)
    {
        for (var current = scope; current is not null; current = current.Parent)
        {
            if (current.ResolveUnique(column, out bool isAmbiguous) is { } found) return found.Fact;
            if (isAmbiguous) return default;
        }

        // <catalog>.<schema>.<table>.<column>: a catalog entry without a catalog part ignores the first part, as the table lookup does.
        return column.Name.Parts.Count == 4
            ? Resolve(new ColumnReference(new SqlQualifiedName([.. column.Name.Parts.Skip(1)])), scope)
            : default;
    }

    /// <summary>The type family of an expression and whether it depends on how a value with time zone is written or read.</summary>
    private (TimestampKind Kind, bool ReadsZone) Shape(Expression expression, QueryBlockScope<TimestampOrigin> scope)
    {
        ExecutionStackGuard.Ensure();
        switch (expression)
        {
            case ColumnReference column:
                var origin = Resolve(column, scope);
                return (origin.Kind, origin.ReadsZone);
            case ParenthesizedExpression parenthesized:
                return Shape(parenthesized.Expression, scope);
            case CurrentDateTimeExpression { Kind: CurrentDateTimeKind.CurrentTimestamp }:
                return (TimestampKind.Zoned, true);
            case CurrentDateTimeExpression current:
                return (current.Kind == CurrentDateTimeKind.LocalTimestamp ? TimestampKind.Plain : TimestampKind.Other, false);
            case TypedLiteralExpression typed:
                return (typed.Kind == TypedLiteralKind.Timestamp ? TimestampKind.Plain : TimestampKind.Other, false);
            case LiteralExpression literal:
                return (literal.Value is null || literal.Type == LiteralType.Null ? TimestampKind.Null : TimestampKind.Other, false);
            case CastExpression { IsNativeType: false } cast:
                return Cast(cast, scope);
            case DateFunctionExpression { Kind: DateFunctionKind.Add } add:
                return Shape(add.Source, scope);
            case CaseExpression searched:
                return Common(searched.WhenClauses.Select(w => w.Result).Concat(searched.ElseResult is { } other ? [other] : []), scope);
            case FunctionCallExpression { Name.IsSimple: true } call when TimeZoneCallValidator.IsTimeZoneFunction(call.Name):
                return (TimestampKind.Plain, false);
            case FunctionCallExpression { Name.IsSimple: true } call when KeepsFirstArgument(call):
                return Shape(call.Arguments[0], scope);
            case FunctionCallExpression { Name.IsSimple: true, Arguments.Count: > 0 } call when Is(call, "coalesce"):
                return Common(call.Arguments, scope);
            default:
                return (TimestampKind.Unknown, ReadsZonedValue(expression, scope));
        }
    }

    private (TimestampKind Kind, bool ReadsZone) Cast(CastExpression cast, QueryBlockScope<TimestampOrigin> scope)
    {
        var (kind, readsZone) = Shape(cast.Operand, scope);
        if (PlainTimestampClassifier.IsZoned(TargetSqlDialect.PostgreSql, cast.TargetType))
        {
            // A value without zone is read in the zone of the session.
            return kind == TimestampKind.Zoned ? (kind, true) : (TimestampKind.Unknown, true);
        }

        return (PlainTimestampClassifier.IsPlainCastTarget(cast.TargetType) ? TimestampKind.Plain : TimestampKind.Other, readsZone);
    }

    private static bool KeepsFirstArgument(FunctionCallExpression call) => call.Arguments.Count switch
    {
        1 when Is(call, "min") || Is(call, "max") || Is(call, "any_value") => true,
        2 when Is(call, "nullif") => true,
        >= 1 and <= 3 when call.Window is not null => Is(call, "first_value") || Is(call, "last_value") || Is(call, "lag") || Is(call, "lead"),
        _ => false
    };

    private static bool Is(FunctionCallExpression call, string name) => call.Name.SimpleName.Equals(name, StringComparison.OrdinalIgnoreCase);

    private (TimestampKind Kind, bool ReadsZone) Common(IEnumerable<Expression> branches, QueryBlockScope<TimestampOrigin> scope) =>
        branches.Select(b => Shape(b, scope)).Aggregate((TimestampKind.Null, false), Common);

    private static (TimestampKind Kind, bool ReadsZone) Common((TimestampKind Kind, bool ReadsZone) a, (TimestampKind Kind, bool ReadsZone) b)
    {
        var kind = a.Kind == TimestampKind.Null ? b.Kind : b.Kind == TimestampKind.Null || a.Kind == b.Kind ? a.Kind : TimestampKind.Unknown;
        return (kind, a.ReadsZone || b.ReadsZone);
    }

    private static bool ReadsZonedValue(Expression expression, QueryBlockScope<TimestampOrigin> scope) =>
        Nodes(expression, static node => node is not FunctionCallExpression call || !TimeZoneCallValidator.IsTimeZoneFunction(call.Name)).Any(node =>
            node is CurrentDateTimeExpression { Kind: CurrentDateTimeKind.CurrentTimestamp } || (node is ColumnReference column && Resolve(column, scope).ReadsZone));

    /// <summary>The nodes of an expression without the content of subqueries, whose names belong to another scope.</summary>
    private static IEnumerable<SqlNode> Nodes(Expression expression, Func<SqlNode, bool> descend)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(expression);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            yield return node;
            if (node is SelectStatement or ColumnReference || !descend(node)) continue;
            foreach (var child in node.EnumerateChildren()) stack.Push(child);
        }
    }
}
