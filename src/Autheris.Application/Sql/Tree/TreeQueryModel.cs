using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Application.Sql.Tree;

/// <summary>Comparison operators of a GraphQL <c>where</c> argument (G4).</summary>
public enum TreeFilterOperator
{
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    In,
    NotIn,
    Contains,
    StartsWith,
    EndsWith,
    /// <summary>Value is a bool: true = IS NULL, false = IS NOT NULL.</summary>
    IsNull
}

/// <summary>Filter tree of a <c>where</c> argument. Values are CLR values and always bound as parameters.</summary>
public abstract record TreeFilter;

public sealed record TreeAndFilter(IReadOnlyList<TreeFilter> Items) : TreeFilter;

public sealed record TreeOrFilter(IReadOnlyList<TreeFilter> Items) : TreeFilter;

public sealed record TreeNotFilter(TreeFilter Item) : TreeFilter;

/// <summary>For <see cref="TreeFilterOperator.In"/>/<see cref="TreeFilterOperator.NotIn"/> the value is a list.</summary>
public sealed record TreeComparison(string Column, TreeFilterOperator Operator, object? Value) : TreeFilter
{
    /// <summary>
    /// The value kind the typed filter declared (GraphQL <c>string</c>, <c>int</c>, ... leaf), when there is one. The typed metric query
    /// checks it against the resolved column kind (#112 A-8, METRIC_FILTER_INVALID); it never changes the rendered predicate.
    /// </summary>
    public Autheris.Application.Analytics.ColumnValueKind? DeclaredKind { get; init; }

    /// <summary>
    /// #300: an explicit <c>null</c> operand of a comparison operator (<c>eq: null</c>, <c>gt: null</c>, ...) is bound as a NULL parameter, so
    /// the comparison is unknown (3VL) and matches no row, also under <c>not</c>/<c>or</c>. Without the flag <c>Eq</c>/<c>Neq</c> with a null
    /// value keep their IS NULL / IS NOT NULL meaning for the other callers.
    /// </summary>
    public bool BindNullOperand { get; init; }

    /// <summary>
    /// When true on a text pattern operator (<see cref="TreeFilterOperator.Contains"/>, <see cref="TreeFilterOperator.StartsWith"/>,
    /// <see cref="TreeFilterOperator.EndsWith"/>), renders <c>LOWER(col) LIKE @p ESCAPE ...</c> with the escaped pattern lowercased so
    /// matching is case-insensitive regardless of the target database collation.
    /// </summary>
    public bool CaseInsensitive { get; init; }
}

public sealed record TreeOrder(string Column, bool Descending = false);

/// <summary>
/// One table level of a GraphQL selection: selected columns, nested relations, filter, order and paging.
/// <see cref="Limit"/> is per parent row for nested levels.
/// </summary>
public sealed record TreeQueryNode(TableIdentifier Table, IReadOnlyList<string> Columns)
{
    public IReadOnlyList<TreeRelationNode> Relations { get; init; } = [];
    public TreeFilter? Where { get; init; }
    public IReadOnlyList<TreeOrder> OrderBy { get; init; } = [];
    public int Limit { get; init; } = 100;
    public int Offset { get; init; }
    public int? ExecutionLimit { get; init; }
    public IReadOnlyDictionary<string, object?>? OperationArguments { get; init; }
}

/// <summary>
/// A navigation from a parent level to a child level. <see cref="ResponseKey"/> is the GraphQL response name and the key
/// of the nested value in the JSON. <see cref="ParentColumns"/>[i] joins <see cref="ChildColumns"/>[i].
/// </summary>
public sealed record TreeRelationNode(
    string ResponseKey,
    IReadOnlyList<string> ParentColumns,
    IReadOnlyList<string> ChildColumns,
    bool IsList,
    TreeQueryNode Child);

/// <summary>Governance input for one table: catalog metadata, access decision and the optional secured source.</summary>
public sealed record TreeTableAccess(
    TableMetadata Metadata,
    TableAccessDecision Decision,
    TreeSecuredSource? SecuredSource = null);

/// <summary>
/// A masked column whose mask is made of its value: the gateway masks it after reading, a pseudonym because its key never enters SQL (SEC H-13), any
/// other one with the same function as the other channels.
/// </summary>
/// <param name="Path">The response keys from the root to the object that has the column.</param>
/// <param name="Column">The column.</param>
/// <param name="Rule">The mask.</param>
/// <param name="MaskOf">The table whose decision holds the mask; null for a pseudonym.</param>
public sealed record TreeHmacColumn(IReadOnlyList<string> Path, string Column, MaskingRule Rule, TableIdentifier? MaskOf = null);

/// <summary>Compilation strategy chosen for a nested list relation in a tree query.</summary>
public enum TreeListStrategy
{
    CorrelatedIndexed,
    CorrelatedUnindexed,
    SetBased
}

/// <summary>Metadata on the chosen compilation strategy of a nested list relation.</summary>
public sealed record TreeListPlan(
    IReadOnlyList<string> Path,
    TreeListStrategy Strategy,
    string? Reason,
    int Limit);

/// <summary>Internal compilation options and test hooks for the tree query compiler.</summary>
internal sealed class TreeCompileOptions
{
    public static readonly TreeCompileOptions Default = new();

    /// <summary>Maximum number of rows permitted for set-based tree compilation.</summary>
    public int MaxSetBasedRows { get; init; } = 100_000;
    /// <summary>Test-only fault injection: response key for which set-based compile throws.</summary>
    public string? FailSetBasedFor { get; init; }
}

/// <summary>One statement that returns the whole result as a JSON array in a single text value.</summary>
public sealed record CompiledTreeQuery(
    string Sql,
    IReadOnlyDictionary<string, object?> Parameters,
    IReadOnlyList<TreeHmacColumn> HmacColumns,
    IReadOnlyList<TreeListPlan>? Lists = null)
{
    public IReadOnlyList<TreeListPlan> Lists { get; init; } = Lists ?? [];
}

/// <summary>
/// A selected column that is masked for the caller. <see cref="Path"/> is the chain of relation response keys from the
/// root level (empty for the root table); <see cref="Column"/> is the catalog spelling of the column.
/// </summary>
public sealed record TreeMaskedColumn(IReadOnlyList<string> Path, string Column);
