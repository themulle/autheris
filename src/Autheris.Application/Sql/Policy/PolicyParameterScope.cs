namespace Autheris.Application.Sql.Policy;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.Identity.Attributes;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// The policy parameter names that are bound together: the row policies of one decision, or of all tables of one statement. Row policies
/// are compiled on their own, with names that are unique per predicate only. <see cref="Add"/> renames a parameter whose name another
/// predicate of the scope already binds to another value, so predicates from any source combine without agreeing on prefixes. The new names
/// depend only on the order of the calls. A name with the same type and value stays shared.
/// </summary>
internal sealed class PolicyParameterScope
{
    private const string RenamedPrefix = PolicyParameterNamer.DefaultPrefix + "m";

    // A null value: the name is bound by a text filter, whose value has no policy type to compare.
    private readonly Dictionary<string, PolicyValue?> _bound = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string Name, PolicyValue Value, string Renamed)> _renamed = [];
    private int _next;

    /// <summary>Takes the names of a predicate as they are.</summary>
    public void Reserve(PolicyPredicate predicate)
    {
        foreach (var (name, value) in predicate.Parameters)
        {
            _bound.TryAdd(name, value);
        }
    }

    /// <summary>Takes the names of the markers of a text filter.</summary>
    public void ReserveMarkers(IEnumerable<string> markers)
    {
        foreach (var marker in markers)
        {
            _bound.TryAdd(marker.TrimStart('@'), null);
        }
    }

    /// <summary>The predicate with names that are free in this scope (the same instance when nothing had to change); its names are taken afterwards.</summary>
    /// <exception cref="PolicyConflictException">A caller attribute, whose reserved name carries its meaning, is bound to two values (fail closed).</exception>
    public PolicyPredicate Add(PolicyPredicate predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        Dictionary<string, string>? renames = null;
        foreach (var (name, value) in predicate.Parameters.OrderBy(static p => p.Key, StringComparer.Ordinal))
        {
            if (!_bound.TryGetValue(name, out var bound))
            {
                _bound[name] = value;
            }
            else if (bound is not { } other || !SameValue(other, value))
            {
                (renames ??= new Dictionary<string, string>(StringComparer.Ordinal))[name] = Rename(name, value, predicate);
            }
        }

        if (renames is null)
        {
            return predicate;
        }

        var parameters = predicate.Parameters.ToDictionary(p => renames.GetValueOrDefault(p.Key, p.Key), static p => p.Value, StringComparer.Ordinal);
        return PolicyPredicate.Create((Expression)new Renamer(renames).Visit(predicate.Expression), parameters);
    }

    public static bool SameValue(PolicyValue a, PolicyValue b) =>
        a.Type == b.Type && (a.Value is byte[] x && b.Value is byte[] y ? x.AsSpan().SequenceEqual(y) : Equals(a.Value, b.Value));

    /// <summary>True when both predicates have the same shape, parameter names and values.</summary>
    public static bool SamePredicate(PolicyPredicate a, PolicyPredicate b) =>
        string.Equals(a.Fingerprint, b.Fingerprint, StringComparison.Ordinal) &&
        a.Parameters.Count == b.Parameters.Count &&
        a.Parameters.All(p => b.Parameters.TryGetValue(p.Key, out var other) && SameValue(p.Value, other));

    private string Rename(string name, PolicyValue value, PolicyPredicate predicate)
    {
        if (CallerAttributeParameterName.IsReserved(name))
        {
            throw new PolicyConflictException($"Policy parameter '{name}' is bound to conflicting values.");
        }

        // The predicates of one table (rows and cells) are added one after the other: the same parameter gets the same new name.
        foreach (var known in _renamed)
        {
            if (string.Equals(known.Name, name, StringComparison.Ordinal) && SameValue(known.Value, value))
            {
                return known.Renamed;
            }
        }

        string fresh;
        do
        {
            fresh = RenamedPrefix + (_next++).ToString(CultureInfo.InvariantCulture);
        }
        while (_bound.ContainsKey(fresh) || predicate.Parameters.ContainsKey(fresh));

        _bound[fresh] = value;
        _renamed.Add((name, value, fresh));
        return fresh;
    }

    private sealed class Renamer(IReadOnlyDictionary<string, string> renames) : SqlAstRewriter
    {
        public override SqlNode Visit(SqlNode node)
        {
            if (node is not PolicyParameterExpression parameter)
            {
                return base.Visit(node);
            }

            TickVisit();
            return renames.TryGetValue(parameter.Name, out var renamed) ? parameter with { Name = renamed } : parameter;
        }
    }
}
