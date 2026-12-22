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
