namespace Autheris.Application.Sql.Policy;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Policy;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;
using TrinoSqlEngine.Governance;

/// <summary>
/// The policy parameter names that are bound together: the row policies of one decision, or the row policies and masks of all tables of one statement. Row policies
/// are compiled on their own, with names that are unique per predicate only. <see cref="Add(PolicyPredicate)"/> renames a parameter whose name another
/// predicate of the scope already binds to another value, so predicates from any source combine without agreeing on prefixes. The new names
/// depend only on the order of the calls. A name with the same type and value stays shared.
/// </summary>
internal sealed class PolicyParameterScope
{
    private const string RenamedPrefix = PolicyParameterNamer.DefaultPrefix + "m";
    private const string RenamedMaskPrefix = "__gql_mask_m";

    // A null value: the name is bound by a text filter, whose value has no policy type to compare.
    private readonly Dictionary<string, PolicyValue?> _bound = new(StringComparer.OrdinalIgnoreCase);
    // The predicates of one table (rows and cells) are added one after the other: the same parameter gets the same new name.
    private readonly Dictionary<(string Name, PolicyValue Value), string> _renamed = new(BindingComparer.Instance);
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
        var renames = Bind(predicate.Parameters, RenamedPrefix);
        if (renames is null)
        {
            return predicate;
        }

        var parameters = predicate.Parameters.ToDictionary(p => renames.GetValueOrDefault(p.Key, p.Key), static p => p.Value, StringComparer.Ordinal);
        return PolicyPredicate.Create((Expression)new Renamer(renames).Visit(predicate.Expression), parameters);
    }

    /// <summary>
    /// The column masks with parameter names that are free in this scope (the same instance when nothing had to change). The name of a mask
    /// parameter is derived from the column name, so masks of equally named columns of two tables start with the same names.
    /// </summary>
    public ColumnMaskPolicy Add(ColumnMaskPolicy masks)
    {
        ArgumentNullException.ThrowIfNull(masks);
        Dictionary<string, MaskSpec>? changed = null;
        foreach (var (column, spec) in masks.Specs.OrderBy(static m => m.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (Bind(spec.Parameters, RenamedMaskPrefix) is { } renames)
            {
                (changed ??= new Dictionary<string, MaskSpec>(masks.Specs, StringComparer.OrdinalIgnoreCase))[column] = Rename(spec, renames);
            }
        }

        return changed is null ? masks : new ColumnMaskPolicy(changed);
    }

    private static MaskSpec Rename(MaskSpec spec, IReadOnlyDictionary<string, string> renames)
    {
        PolicyParameterExpression? New(PolicyParameterExpression? parameter) =>
            parameter is not null && renames.TryGetValue(parameter.Name, out var renamed) ? parameter with { Name = renamed } : parameter;

        var a = spec.Arguments;
        return spec with
        {
            Arguments = a with
            {
                Constant = New(a.Constant),
                KeepPrefix = New(a.KeepPrefix),
                KeepSuffix = New(a.KeepSuffix),
                MaskChar = New(a.MaskChar),
                HmacKey = New(a.HmacKey),
                HmacKeyOuter = New(a.HmacKeyOuter),
                BucketWidth = New(a.BucketWidth),
                RoundDigits = New(a.RoundDigits),
                TokenDomain = New(a.TokenDomain)
            },
            Parameters = spec.Parameters.ToFrozenDictionary(p => renames.GetValueOrDefault(p.Key, p.Key), static p => p.Value, StringComparer.Ordinal)
        };
    }

    /// <summary>Takes the names of the parameters; returns the new names of those that are bound to another value (null when none is).</summary>
    private Dictionary<string, string>? Bind(IReadOnlyDictionary<string, PolicyValue> parameters, string renamedPrefix)
    {
        Dictionary<string, string>? renames = null;
        foreach (var (name, value) in parameters.OrderBy(static p => p.Key, StringComparer.Ordinal))
        {
            if (!_bound.TryGetValue(name, out var bound))
            {
                _bound[name] = value;
            }
            else if (bound is not { } other || !SameValue(other, value))
            {
                (renames ??= new Dictionary<string, string>(StringComparer.Ordinal))[name] = Rename(name, value, parameters, renamedPrefix);
            }
        }

        return renames;
    }

    public static bool SameValue(PolicyValue a, PolicyValue b) =>
        a.Type == b.Type && (a.Value is byte[] x && b.Value is byte[] y ? x.AsSpan().SequenceEqual(y) : Equals(a.Value, b.Value));

    /// <summary>True when both predicates have the same shape, parameter names and values.</summary>
    public static bool SamePredicate(PolicyPredicate a, PolicyPredicate b) =>
        string.Equals(a.Fingerprint, b.Fingerprint, StringComparison.Ordinal) &&
        a.Parameters.Count == b.Parameters.Count &&
        a.Parameters.All(p => b.Parameters.TryGetValue(p.Key, out var other) && SameValue(p.Value, other));

    private string Rename(string name, PolicyValue value, IReadOnlyDictionary<string, PolicyValue> parameters, string renamedPrefix)
    {
        if (CallerAttributeParameterName.IsReserved(name))
        {
            throw new PolicyConflictException($"Policy parameter '{name}' is bound to conflicting values.");
        }

        if (_renamed.TryGetValue((name, value), out var known))
        {
            return known;
        }

        string fresh;
        do
        {
            fresh = renamedPrefix + (_next++).ToString(CultureInfo.InvariantCulture);
        }
        while (_bound.ContainsKey(fresh) || parameters.ContainsKey(fresh));

        _bound[fresh] = value;
        _renamed.Add((name, value), fresh);
        return fresh;
    }

    private sealed class BindingComparer : IEqualityComparer<(string Name, PolicyValue Value)>
    {
        public static readonly BindingComparer Instance = new();

        public bool Equals((string Name, PolicyValue Value) x, (string Name, PolicyValue Value) y) =>
            string.Equals(x.Name, y.Name, StringComparison.Ordinal) && SameValue(x.Value, y.Value);

        // The length is enough for bytes: few parameters are binary, and they can be long.
        public int GetHashCode((string Name, PolicyValue Value) obj) =>
            HashCode.Combine(obj.Name, obj.Value.Type, obj.Value.Value is byte[] bytes ? bytes.Length : obj.Value.Value?.GetHashCode() ?? 0);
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
