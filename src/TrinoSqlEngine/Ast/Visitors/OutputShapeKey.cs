namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Identity of an output mask shape computation: the statement, its column aliases, whether it is a CTE body, the CTE scope and the
/// enclosing scope, all compared by reference, so one statement is analysed once per scope however many wildcards select from it.
/// </summary>
internal readonly record struct OutputShapeKey(
    SelectStatement Query,
    IReadOnlyList<SqlIdentifier>? ColumnAliases,
    bool IsCte,
    object CteScope,
    object? EnclosingScope)
{
    /// <summary>Upper bound for the columns a wildcard expansion may produce in the mask analysis.</summary>
    public const int MaxExpandedColumns = 16384;

    public static IEqualityComparer<OutputShapeKey> Comparer { get; } = new ReferenceComparer();

    public static OutputShapeKey Of(SelectStatement query, IReadOnlyList<SqlIdentifier>? aliases, bool isCte, object cteScope, object? enclosingScope) =>
        new(query, aliases, isCte, cteScope, enclosingScope);

    public static void EnsureWidth(long width, TargetSqlDialect dialect)
    {
        if (width > MaxExpandedColumns)
        {
            throw new SqlLimitExceededException(SqlLimitKind.OutputColumns, dialect, width, MaxExpandedColumns);
        }
    }

    private sealed class ReferenceComparer : IEqualityComparer<OutputShapeKey>
    {
        public bool Equals(OutputShapeKey x, OutputShapeKey y) =>
            ReferenceEquals(x.Query, y.Query) && ReferenceEquals(x.ColumnAliases, y.ColumnAliases) && x.IsCte == y.IsCte &&
            ReferenceEquals(x.CteScope, y.CteScope) && ReferenceEquals(x.EnclosingScope, y.EnclosingScope);

        public int GetHashCode(OutputShapeKey k) =>
            HashCode.Combine(
                RuntimeHelpers.GetHashCode(k.Query),
                k.ColumnAliases == null ? 0 : RuntimeHelpers.GetHashCode(k.ColumnAliases),
                k.IsCte,
                RuntimeHelpers.GetHashCode(k.CteScope),
                k.EnclosingScope == null ? 0 : RuntimeHelpers.GetHashCode(k.EnclosingScope));
    }
}

internal static class OutputShapeBuilderExtensions
{
    /// <summary>Appends the columns of an expanded wildcard; a result wider than the cap is refused with a typed limit error.</summary>
    public static void AddRangeBounded<T>(this ImmutableArray<T>.Builder builder, ImmutableArray<T> items, TargetSqlDialect dialect)
    {
        OutputShapeKey.EnsureWidth((long)builder.Count + items.Length, dialect);
        builder.AddRange(items);
    }
}

/// <summary>
/// Writes to the CTE scope of the mask analysis. The shape memo identifies the scope by reference, so every change (also between the
/// rounds of a recursive CTE) continues with a new scope object and never meets a shape computed before the change.
/// </summary>
internal static class CteScopeWrites
{
    /// <summary>Records the output shape of a CTE in a new scope object.</summary>
    public static void PutRenewed<TShape>(this Stack<Dictionary<string, TShape>> shapes, string cteKey, TShape shape)
    {
        var current = shapes.Pop();
        shapes.Push(new Dictionary<string, TShape>(current, current.Comparer) { [cteKey] = shape });
    }

    /// <summary>Records the masked columns of a CTE and renews the scope object of <paramref name="shapes"/>.</summary>
    public static void PutAndRenew<TShape>(
        this Stack<Dictionary<string, HashSet<string>>> maskedColumns, string cteKey, HashSet<string> columns, Stack<Dictionary<string, TShape>> shapes)
    {
        maskedColumns.Peek()[cteKey] = columns;
        var current = shapes.Pop();
        shapes.Push(new Dictionary<string, TShape>(current, current.Comparer));
    }
}
