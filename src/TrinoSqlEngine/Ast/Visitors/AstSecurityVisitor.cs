namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Antlr4.Runtime;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

/// <summary>
/// Core security and governance visitor implementing:
/// - Row-Level Security (RLS) injection (subquery encapsulation and direct WHERE conjunction)
/// - Reserved alias binding (RowFilterAliases.Target) for correlated row filters
/// - Lexical CTE scope tracking (exit-timing and isolation)
/// - Column masking expansion and delimited quoting guarantees (SEC M-24)
/// - Consent-filtered table write protection (SQ-07) and row_scope_key preservation
/// - DML guardrails: anti-tautology filter checks (RejectUnfilteredDml) and WITH CHECK OPTION verification
/// </summary>
public sealed partial class AstSecurityVisitor : SqlAstRewriter
{
    private readonly AstSecurityVisitorOptions _options;
    private readonly Stack<HashSet<string>> _cteScopeStack = new();
    private readonly Stack<Dictionary<string, HashSet<string>>> _cteMaskedColumns = new();
    private readonly Stack<Dictionary<string, ImmutableArray<bool>>> _cteMasksStack = new();
    private readonly Stack<Dictionary<string, OutputMaskShape>> _cteOutputShapes = new();
    private readonly Dictionary<HashSet<string>, HashSet<string>> _derivedKnownUnmasked = new(ReferenceEqualityComparer.Instance);
    private readonly Stack<(List<(string TableName, string? Alias)> Tables, List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> Derived)> _enclosingScopes = new();

    /// <summary>
    /// Output column mask flags for each root output column of a SELECT query.
    /// </summary>
    public ImmutableArray<bool> OutputColumnMasks { get; private set; } = ImmutableArray<bool>.Empty;

    /// <summary>
    /// Output ordinal of each <see cref="KeysetKeyColumns"/> entry in the root result row (a plain column projection,
    /// directly or through a wildcard); -1 where a key is not projected as a plain column. Default when no key columns were requested.
    /// </summary>
    public ImmutableArray<int> RootKeysetOrdinals { get; private set; }

    /// <summary>The declared key columns of a keyset candidate whose output ordinals the visitor resolves on the root read. Default or empty: none.</summary>
    public ImmutableArray<string> KeysetKeyColumns { get; init; }

    /// <summary>True when the visited DML statement passed static single-table row-bound validation.</summary>
    public bool IsPreBoundedDml { get; private set; }

    /// <summary>Static upper bound on rows affected by a bounded single-table DML statement.</summary>
    public long? PreBoundedMaxRows { get; private set; }

    /// <summary>Compiled value-free SELECT-RLS check for bounded INSERT on dialects without INSERT row counts.</summary>
    public PreExecutionRowCheck? PreExecutionRowCheck { get; private set; }

    /// <summary>CTE names are compared by ordinal bytes: a delimited physical name that differs in case is not the CTE (INV-11).</summary>
    private static StringComparer CteScopeComparer =>
        CompilerHooks.IsDisabled(SecurityControl.CteCaseInsensitiveScope) ? StringComparer.OrdinalIgnoreCase :
        StringComparer.Ordinal;

    // CR-ADG-32: names of non-recursive CTEs whose body is being visited; a reference to one of them (not shadowed) is a self-reference.
    private readonly List<string> _definingNonRecursiveCtes = new();
    private readonly TypedPolicyContext _typed;
    private readonly MaskedAggregateReplacer? _maskedAggregates;   // set only for MaskedAggregateMode.Null
    private readonly Stack<SecurityScope> _securityScopes = new();
    private int _subqueryDepth = 0;
    private int _sqlServerRecursiveMemberDepth = 0;
    private bool _rootLimitHandled = false;
    private bool _allowMetricViewRootQuery = false;

    /// <param name="options">The switches the typed compile path derives from the request (never from the caller's text).</param>
    /// <param name="typedPolicy">
    /// Row-level security comes from typed providers: injected predicates are wrapped in <see cref="SecurityPredicateExpression"/>,
    /// physical names come from the catalog, and values are parameters. There is no string policy path.
    /// </param>
    /// <param name="maskedAggregates">What happens to a projection item that aggregates a masked column; by default the statement is refused.</param>
    internal AstSecurityVisitor(AstSecurityVisitorOptions options, TypedPolicyContext typedPolicy, MaskedAggregateMode maskedAggregates = MaskedAggregateMode.Refuse)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(typedPolicy);
        _options = options;
        _typed = typedPolicy;
        _maskedAggregates = maskedAggregates == MaskedAggregateMode.Null ? new(typedPolicy.Catalog, typedPolicy.Capabilities.Dialect) : null;
        _cteScopeStack.Push(new HashSet<string>(CteScopeComparer));
        _cteMaskedColumns.Push(new Dictionary<string, HashSet<string>>(CteScopeComparer));
        _cteMasksStack.Push(new Dictionary<string, ImmutableArray<bool>>(CteScopeComparer));
        _cteOutputShapes.Push(new Dictionary<string, OutputMaskShape>(CteScopeComparer));
    }

    private SecurityScope CurrentScope =>
        _securityScopes.Count > 0 ? _securityScopes.Peek() : (_subqueryDepth <= 1 ? SecurityScope.Root : SecurityScope.Subquery);

    private bool IsDmlCompile =>
        _options.WritePermit is not null || _securityScopes.Contains(SecurityScope.DmlSource);

    private SqlNode WithScope(SecurityScope scope, Func<SqlNode> visit)
    {
        _securityScopes.Push(scope);
        try
        {
            return visit();
        }
        finally
        {
            _securityScopes.Pop();
        }
    }
}
