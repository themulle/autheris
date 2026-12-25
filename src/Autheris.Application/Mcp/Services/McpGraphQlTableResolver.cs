namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Autheris.Domain.Model;
using HotChocolate.Language;

/// <summary>
/// SEC A-4: Derives the set of tables touched by a curated GraphQL operation from its AST so that ABAC and the
/// four-eyes gate run on the real tables instead of a guessed first root field.
/// </summary>
internal static class McpGraphQlTableResolver
{
    /// <summary>
    /// Returns the tables of all root fields (fragments expanded). Root fields named <c>table</c> must carry literal
    /// <c>domain</c> and <c>name</c> (optional <c>schema</c>) arguments; other root fields map to <c>default.dbo.&lt;field&gt;</c>.
    /// Returns null (fail-closed) when the document cannot be parsed, has no root field, uses variables for table arguments or exceeds the bounds of <see cref="BoundedFragmentWalk"/>.
    /// </summary>
    public static IReadOnlyList<TableIdentifier>? ResolveTables(string document)
    {
        DocumentNode doc;
        try
        {
            doc = Utf8GraphQLParser.Parse(document);
        }
        catch (Exception)
        {
            return null;
        }

        var tables = new List<TableIdentifier>();
        var operations = doc.Definitions.OfType<OperationDefinitionNode>().ToList();
        if (operations.Count == 0 || BoundedFragmentWalk.TryCreate(doc) is not { } walk)
        {
            return null;
        }

        foreach (var op in operations)
        {
            if (!Collect(op.SelectionSet, walk, tables, 0))
            {
                return null;
            }
        }

        return tables.Count == 0 ? null : tables.Distinct().ToList();
    }

    private static bool Collect(
        SelectionSetNode set,
        BoundedFragmentWalk walk,
        List<TableIdentifier> tables,
        int depth)
    {
        if (depth > 16)
        {
            return false;
        }

        foreach (var selection in set.Selections)
        {
            if (!walk.Visit())
            {
                return false;
            }

            switch (selection)
            {
                case FieldNode field:
                    var name = field.Name.Value;
                    if (name.StartsWith("__", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (name.Equals("table", StringComparison.OrdinalIgnoreCase))
                    {
                        var id = FromTableArguments(field);
                        if (id == null)
                        {
                            return false;
                        }

                        tables.Add(id.Value);
                    }
                    else
                    {
                        tables.Add(new TableIdentifier("default", "dbo", name.ToLowerInvariant()));
                    }

                    break;
                case InlineFragmentNode inline:
                    if (!Collect(inline.SelectionSet, walk, tables, depth + 1))
                    {
                        return false;
                    }

                    break;
                case FragmentSpreadNode spread:
                    if (!walk.SpreadOnce(spread.Name.Value, string.Empty, fragment => Collect(fragment.SelectionSet, walk, tables, depth + 1)))
                    {
                        return false;
                    }

                    break;
                default:
                    return false;
            }
        }

        return true;
    }

    private static TableIdentifier? FromTableArguments(FieldNode field)
    {
        string? Get(string arg) =>
            field.Arguments.FirstOrDefault(a => a.Name.Value.Equals(arg, StringComparison.OrdinalIgnoreCase))?.Value is StringValueNode sv
                && !string.IsNullOrWhiteSpace(sv.Value) ? sv.Value : null;

        var domain = Get("domain");
        var name = Get("name");
        if (domain == null || name == null)
        {
            return null;
        }

        return new TableIdentifier(domain, Get("schema") ?? "dbo", name);
    }
}

/// <summary>
/// The fragments of one GraphQL document and the work budget of one walk over it. The number of visited selections and the number of
/// nested fragments are capped, so a document costs a fixed amount of work however often its fragments spread each other. Every walk that
/// expands fragments of a client or tool document in the MCP path uses this type.
/// </summary>
public sealed class BoundedFragmentWalk
{
    /// <summary>Selections one walk visits, every expansion of a fragment included.</summary>
    public const int MaxVisitedSelections = 10_000;

    /// <summary>Fragments that can be open inside each other.</summary>
    public const int MaxNestedFragments = 32;

    private const int CancellationCheckInterval = 256;

    private readonly Dictionary<string, FragmentDefinitionNode> _fragments;
    private readonly CancellationToken _ct;
    private readonly HashSet<(string Fragment, string Context)> _done = [];
    private readonly HashSet<(string Fragment, string Context)> _inProgress = [];
    private int _visited;

    private BoundedFragmentWalk(Dictionary<string, FragmentDefinitionNode> fragments, CancellationToken ct)
    {
        _fragments = fragments;
        _ct = ct;
    }

    /// <summary>Starts a walk; null when two fragments of the document have the same name (such a document is invalid).</summary>
    public static BoundedFragmentWalk? TryCreate(DocumentNode document, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        var fragments = new Dictionary<string, FragmentDefinitionNode>(StringComparer.Ordinal);
        return document.Definitions.OfType<FragmentDefinitionNode>().All(f => fragments.TryAdd(f.Name.Value, f))
            ? new BoundedFragmentWalk(fragments, ct)
            : null;
    }

    /// <summary>Counts a selection; false once the cap is exceeded.</summary>
    /// <exception cref="OperationCanceledException">The token of the walk is canceled.</exception>
    public bool Visit()
    {
        if (_visited % CancellationCheckInterval == 0)
        {
            _ct.ThrowIfCancellationRequested();
        }

        return ++_visited <= MaxVisitedSelections;
    }

    /// <summary>
    /// Runs <paramref name="expand"/> once per fragment and context: for walks that collect a set, where a second spread adds nothing.
    /// False for an unknown fragment, a cycle, too many nested fragments or a failure of <paramref name="expand"/>.
    /// </summary>
    public bool SpreadOnce(string name, string context, Func<FragmentDefinitionNode, bool> expand) =>
        _done.Contains((name, context)) || (Spread(name, context, expand) && _done.Add((name, context)));

    /// <summary>
    /// Runs <paramref name="expand"/> on every spread: for walks that count what each spread adds; <see cref="Visit"/> bounds the work.
    /// False in the same cases as <see cref="SpreadOnce"/>.
    /// </summary>
    public bool Spread(string name, string context, Func<FragmentDefinitionNode, bool> expand)
    {
        ArgumentNullException.ThrowIfNull(expand);
        if (!_fragments.TryGetValue(name, out var fragment) || _inProgress.Count == MaxNestedFragments || !_inProgress.Add((name, context)))
        {
            return false;
        }

        var ok = expand(fragment);
        _inProgress.Remove((name, context));
        return ok;
    }
}
