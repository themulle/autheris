namespace Autheris.Application.Sql.Federation.Conjuncts;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>What the planner needs to know about every scope of a federated statement: its table nodes, its CTE names and natural joins.</summary>
internal sealed class FederatedStatementNames
{
    private readonly List<NamedTableSource> _tables = [];
    private readonly Dictionary<string, int> _exposed = new(StringComparer.OrdinalIgnoreCase);

    private FederatedStatementNames()
    {
    }

    public HashSet<string> CteNames { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool HasNaturalJoin { get; private set; }

    public static FederatedStatementNames Of(SqlStatement statement)
    {
        ArgumentNullException.ThrowIfNull(statement);
        var result = new FederatedStatementNames();
        var stack = new Stack<SqlNode>();
        stack.Push(statement);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            if (node is TableSource source && TableReferenceNames.Exposed(source) is { } name)
            {
                result._exposed[name] = result._exposed.GetValueOrDefault(name) + 1;
            }

            switch (node)
            {
                case NamedTableSource table:
                    result._tables.Add(table);
                    break;
                case CommonTableExpression cte:
                    result.CteNames.Add(cte.Name.Value);
                    break;
                case JoinedTableSource { Type: JoinType.Natural }:
                    result.HasNaturalJoin = true;
                    break;
            }

            foreach (var child in node.EnumerateChildren())
            {
                stack.Push(child);
            }
        }

        return result;
    }

    /// <summary>More than one FROM entry of the statement, in any scope, is known by this name.</summary>
    public bool IsShared(string name) => _exposed.GetValueOrDefault(name) > 1;

    /// <summary>No FROM entry and no CTE of the statement is known by this name.</summary>
    public bool IsFree(string name) => !_exposed.ContainsKey(name) && !CteNames.Contains(name);

    /// <summary>
    /// The tables that the statement reads more than once. References with the same name and alias in different scopes are one entry of
    /// <paramref name="tables"/>, so the nodes of the statement are counted, not the entries.
    /// </summary>
    public HashSet<TableIdentifier> ReadMoreThanOnce(IReadOnlyList<ResolvedSourceTable> tables)
    {
        var counts = new Dictionary<TableIdentifier, int>();
        foreach (var node in _tables)
        {
            foreach (var identifier in tables.Where(t => TableReferenceNames.IsSameReference(node, t.Target)).Select(static t => t.Metadata.Identifier).Distinct())
            {
                counts[identifier] = counts.GetValueOrDefault(identifier) + 1;
            }
        }

        return counts.Where(static c => c.Value > 1).Select(static c => c.Key).ToHashSet();
    }
}
