namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Federation.Conjuncts;
using Autheris.Application.Sql.Federation.Subtrees;
using Autheris.Domain.Common;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>
/// Points a federated statement at the staged tables. Qualifiers are resolved by the SQL scope rules (<see cref="TableReferenceNames"/>):
/// the innermost FROM clause that knows the name decides and an alias is never changed. A table without an alias keeps the last part of its
/// name, unless another entry of the statement has that name too; then it gets a name of its own, which its qualifiers use.
/// </summary>
internal sealed class FederationAstRewriter : SqlAstRewriter
{
    private readonly IReadOnlyDictionary<TableIdentifier, string> _stagingNames;
    private readonly IReadOnlyList<ResolvedSourceTable> _tables;
    private readonly IReadOnlyList<SubtreeExecutionPlan> _subtrees;
    private readonly IReadOnlyDictionary<ColumnReference, SqlNode> _nonColumnHttpReplacements;
    private readonly FederatedStatementNames _names;
    private readonly Dictionary<NamedTableSource, SqlIdentifier> _ownNames = new(ReferenceEqualityComparer.Instance);
    private readonly Stack<HashSet<string>> _cteScopes = new();
    private readonly List<List<SourceEntry>> _scopes = [];

    /// <summary>One entry of a FROM clause: the name it has in the client statement and the name it has in the rewritten one.</summary>
    private sealed record SourceEntry(TableSource Source, string Exposed, SqlIdentifier Emitted, ResolvedSourceTable? Table);

    public FederationAstRewriter(
        IReadOnlyDictionary<TableIdentifier, string> stagingNames,
        IReadOnlyList<ResolvedSourceTable> tables,
        FederatedStatementNames names,
        IReadOnlyList<SubtreeExecutionPlan> subtrees,
        IReadOnlyDictionary<ColumnReference, SqlNode> nonColumnHttpReplacements)
    {
        _stagingNames = stagingNames;
        _tables = tables;
        _names = names;
        _subtrees = subtrees;
        _nonColumnHttpReplacements = nonColumnHttpReplacements;
        _cteScopes.Push(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
    }

    public override SqlNode VisitSelectStatement(SelectStatement node)
    {
        WithClause? with = node.With;
        bool pushedScope = node.With != null;
        if (pushedScope)
        {
            _cteScopes.Push(new HashSet<string>(_cteScopes.Peek(), StringComparer.OrdinalIgnoreCase));
        }

        try
        {
            if (node.With != null)
            {
                var ctes = new List<CommonTableExpression>(node.With.Ctes.Count);
                bool changed = false;
                foreach (var cte in node.With.Ctes)
                {
                    if (node.With.IsRecursive) _cteScopes.Peek().Add(cte.Name.Value);
                    var visitedCte = (CommonTableExpression)VisitCommonTableExpression(cte);
                    changed |= !ReferenceEquals(visitedCte, cte);
                    ctes.Add(visitedCte);
                    if (!node.With.IsRecursive) _cteScopes.Peek().Add(cte.Name.Value);
                }

                if (changed) with = node.With with { Ctes = ctes.AsReadOnly() };
            }

            var body = (QueryBody)Visit(node.Body);
            // ORDER BY still sees the FROM clause of its query.
            var orderBy = node.OrderBy is null ? null : InScope(node.Body is QuerySpecification spec ? spec.From : null, () => (OrderByClause)Visit(node.OrderBy));
            var pagination = node.Pagination != null ? (PaginationClause)Visit(node.Pagination) : null;

            return with == node.With && body == node.Body && orderBy == node.OrderBy && pagination == node.Pagination
                ? node
                : node with { With = with, Body = body, OrderBy = orderBy, Pagination = pagination };
        }
        finally
        {
            if (pushedScope) _cteScopes.Pop();
        }
    }

    public override SqlNode VisitQuerySpecification(QuerySpecification node) => InScope(node.From, () => base.VisitQuerySpecification(node));

    public override SqlNode VisitJoinedTableSource(JoinedTableSource node)
    {
        foreach (var subtree in _subtrees)
        {
            if (MatchesSubtree(node, subtree))
            {
                var name = new SqlIdentifier(_stagingNames[subtree.MemberTables[0].Metadata.Identifier], false);
                return new NamedTableSource(new SqlQualifiedName([name]), name);
            }
        }

        return base.VisitJoinedTableSource(node);
    }

    public override SqlNode VisitNamedTableSource(NamedTableSource node)
    {
        if (IsCteReference(node))
        {
            return node;   // reference to a CTE of the query, not to a source table
        }

        var entry = _scopes.Count > 0 ? _scopes[^1].Find(e => ReferenceEquals(e.Source, node)) : null;
        var table = entry?.Table ?? Resolve(node);
        return new NamedTableSource(
            new SqlQualifiedName([new SqlIdentifier(_stagingNames[table.Metadata.Identifier], false)]),
            entry?.Emitted ?? node.Alias ?? node.Name.Parts[^1]);
    }

    public override SqlNode VisitColumnReference(ColumnReference node)
    {
        if (_nonColumnHttpReplacements.TryGetValue(node, out var httpReplacement))
        {
            return httpReplacement;
        }

        if (node.Name.Parts.Count <= 1 || Find(TableReferenceNames.QualifierOf(node), node.Name.Parts[^1].Value) is not { } entry)
        {
            return node;
        }

        var column = StagedSubtreeColumn(entry.Table, node.Name.Parts[^1]);
        return node.Name.Parts.Count == 2 && IsNamed(entry, node.Name.Parts[0]) && ReferenceEquals(column, node.Name.Parts[^1])
            ? node
            : new ColumnReference(new SqlQualifiedName([entry.Emitted, column]));
    }

    public override SqlNode VisitWildcardSelectItem(WildcardSelectItem node) =>
        node.Qualifier is { Parts.Count: > 0 } qualifier && Find(qualifier.Parts.Select(static p => p.Value).ToList(), column: null) is { } entry &&
        !(qualifier.Parts.Count == 1 && IsNamed(entry, qualifier.Parts[0]))
            ? new WildcardSelectItem(new SqlQualifiedName([entry.Emitted]))
            : node;

    private static bool IsNamed(SourceEntry entry, SqlIdentifier name) => string.Equals(entry.Emitted.Value, name.Value, StringComparison.OrdinalIgnoreCase);

    private bool IsCteReference(NamedTableSource node) => node.Name.Parts.Count == 1 && _cteScopes.Peek().Contains(node.Name.Parts[0].Value);

    private T InScope<T>(TableSource? from, Func<T> visit)
    {
        _scopes.Add(EntriesOf(from));
        try
        {
            return visit();
        }
        finally
        {
            _scopes.RemoveAt(_scopes.Count - 1);
        }
    }

    private List<SourceEntry> EntriesOf(TableSource? from)
    {
        var entries = new List<SourceEntry>();
        foreach (var source in TableReferenceNames.Entries(from))
        {
            var exposed = TableReferenceNames.Exposed(source) ?? string.Empty;
            if (source is not NamedTableSource named || IsCteReference(named))
            {
                entries.Add(new SourceEntry(source, exposed, new SqlIdentifier(exposed, false), null));
                continue;
            }

            var table = Resolve(named);
            entries.Add(new SourceEntry(named, exposed, EmittedName(named, table), table));
        }

        return entries;
    }

    private SqlIdentifier EmittedName(NamedTableSource named, ResolvedSourceTable table)
    {
        var stagingName = _stagingNames[table.Metadata.Identifier];
        if (_subtrees.Any(s => s.MemberTables.Contains(table)))
        {
            return new SqlIdentifier(stagingName, false);
        }

        if (named.Alias is { } alias)
        {
            return alias;
        }

        var last = named.Name.Parts[^1];
        if (!_names.IsShared(last.Value))
        {
            return last;
        }

        if (!_ownNames.TryGetValue(named, out var own))
        {
            var name = stagingName;
            while (!_names.IsFree(name) || _ownNames.Values.Any(n => string.Equals(n.Value, name, StringComparison.OrdinalIgnoreCase)))
            {
                name += "_";
            }

            _ownNames[named] = own = new SqlIdentifier(name, false);
        }

        return own;
    }

    /// <summary>
    /// The entry a written qualifier selects; null when no scope knows it. An entry with the name but without the column does not hide one of an
    /// outer scope that has it. The full name of a table selects its reference without an alias; an aliased one only when there is no other.
    /// </summary>
    private SourceEntry? Find(IReadOnlyList<string> qualifier, string? column)
    {
        bool Names(SourceEntry e) => qualifier.Count == 1
            ? string.Equals(e.Exposed, qualifier[0], StringComparison.OrdinalIgnoreCase)
            : e.Source is NamedTableSource { Alias: null } && IsFullName(e);
        bool IsFullName(SourceEntry e) => qualifier.Count > 1 && e.Table is not null && TableReferenceNames.Selects(qualifier, e.Table);

        return Innermost(e => Names(e) && (column is null || e.Table?.Metadata.HasColumn(column) != false)) ?? Innermost(Names) ?? Innermost(IsFullName);
    }

    /// <summary>The match of the innermost scope that has one; two matches in one scope are ambiguous and refused.</summary>
    private SourceEntry? Innermost(Predicate<SourceEntry> matches)
    {
        for (int i = _scopes.Count - 1; i >= 0; i--)
        {
            var found = _scopes[i].FindAll(matches);
            if (found.Count > 1)
            {
                throw new WebSqlStatementShapeException(
                    GovernedSqlErrorCodes.ConstructNotSupported,
                    "A column qualifier names more than one table of its FROM clause. Give the tables different aliases.");
            }

            if (found.Count == 1)
            {
                return found[0];
            }
        }

        return null;
    }

    /// <summary>ST-27: the resolved table of a statement node; a name that was not resolved is never guessed.</summary>
    private ResolvedSourceTable Resolve(NamedTableSource node) =>
        _tables.FirstOrDefault(t => TableReferenceNames.IsSameReference(node, t.Target) && _stagingNames.ContainsKey(t.Metadata.Identifier))
        ?? throw new WebSqlPolicyException($"Table '{string.Join(".", node.Name.Parts.Select(static p => p.Value))}' is not part of the resolved cross-source tables.");

    /// <summary>
    /// #327 / a join node is a subtree only when its table sources are exactly the members of the plan, one member per source. A source that is
    /// not a named table (a derived table, a VALUES list) is part of no subtree.
    /// </summary>
    private static bool MatchesSubtree(TableSource node, SubtreeExecutionPlan plan)
    {
        var sources = TableReferenceNames.Entries(node).ToList();
        var members = plan.MemberTables.ToList();
        return sources.Count == members.Count &&
               sources.TrueForAll(s => s is NamedTableSource named &&
                                       members.FindIndex(m => TableReferenceNames.IsSameReference(named, m.Target)) is >= 0 and var index &&
                                       RemoveAt(members, index));

        static bool RemoveAt(List<ResolvedSourceTable> list, int index)
        {
            list.RemoveAt(index);
            return true;
        }
    }

    /// <summary>
    /// SQLA-17: a subtree stages a column that two members share as "&lt;alias&gt;_&lt;column&gt;"; a reference to a member's column must name that
    /// staged column. Any other column keeps its name.
    /// </summary>
    private SqlIdentifier StagedSubtreeColumn(ResolvedSourceTable? table, SqlIdentifier column)
    {
        if (table is null || _subtrees.FirstOrDefault(s => s.MemberTables.Contains(table)) is not { } subtree ||
            subtree.ProjectedColumns.Contains(column.Value, StringComparer.OrdinalIgnoreCase))
        {
            return column;
        }

        var staged = $"{TableReferenceNames.Exposed(table.Target)}_{column.Value}";
        return subtree.ProjectedColumns.Contains(staged, StringComparer.OrdinalIgnoreCase) ? new SqlIdentifier(staged, false) : column;
    }
}
