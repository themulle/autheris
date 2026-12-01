namespace TrinoSqlEngine;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>One branch of an analyzed leading <c>CASE</c> expression in an eligible keyset <c>ORDER BY</c>.</summary>
internal sealed record KeysetLeadingCaseBranch(
    string ParameterName,
    object LiteralValue,
    LiteralType LiteralType,
    string? ColumnName,
    SqlIdentifier? ColumnIdentifier);

/// <summary>An analyzed deterministic leading <c>CASE</c> expression in an eligible keyset <c>ORDER BY</c>.</summary>
internal sealed record KeysetLeadingCase(
    CaseExpression OriginalExpression,
    ImmutableArray<KeysetLeadingCaseBranch> Branches,
    string? ElseColumnName,
    SqlIdentifier? ElseColumnIdentifier);

/// <summary>The AST-level outcome of the keyset shape analysis. <see cref="Reason"/> is null when the statement is eligible.</summary>
internal readonly record struct KeysetShape(
    ImmutableArray<string> Columns,
    ImmutableArray<bool> Descending,
    ImmutableArray<NullOrdering> NullOrders,
    ImmutableArray<SqlIdentifier> ColumnIdentifiers,
    int LeadingCount,
    NamedTableSource? Table,
    SqlIdentifier? OuterQualifier,
    string? Reason,
    ImmutableArray<KeysetLeadingCase?> LeadingCases = default)
{
    public bool HasLeadingCases
    {
        get
        {
            if (LeadingCases.IsDefaultOrEmpty)
            {
                return false;
            }

            foreach (var c in LeadingCases)
            {
                if (c is not null) return true;
            }

            return false;
        }
    }
}

/// <summary>
/// Decides, on the user tree, whether a root SELECT is a single-table read (or a 1-level structured-view wrapper
/// <c>SELECT * FROM (&lt;single-table-select&gt;) AS v [WHERE ...] ORDER BY ...</c>, issue #1294) ordered by zero or more
/// leading non-key columns or deterministic <c>CASE</c> expressions over scalar parameters and columns, followed by the full
/// tiebreaker key (declared primary key or non-nullable unique index, every column once, plain column references), so that
/// "rows after the last row" is a well-defined NULL-safe seek predicate (issue #1238, #1338).
/// </summary>
internal static class KeysetShapeAnalyzer
{
    private const int MaxCaseBranches = 32;

    public static KeysetShape Analyze(SqlStatement userTree, KeysetCandidate candidate)
    {
        if (candidate.KeyColumns.IsDefaultOrEmpty)
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        var primary = AnalyzeWithKey(userTree, candidate.KeyColumns);
        if (primary.Reason is null || primary.Reason != KeysetUnavailableReasons.NotPrimaryKey || candidate.AlternateKeys.IsDefaultOrEmpty)
        {
            return primary;
        }

        foreach (var altKey in candidate.AlternateKeys)
        {
            if (altKey.IsDefaultOrEmpty || altKey.Length > KeysetLimits.MaxKeyColumns)
            {
                continue;
            }

            var alt = AnalyzeWithKey(userTree, altKey);
            if (alt.Reason is null)
            {
                return alt;
            }
        }

        return primary;
    }

    /// <summary>Returns the deduplicated column names required for projection and mask verification.</summary>
    public static ImmutableArray<string> CollectRequiredColumns(KeysetShape shape)
    {
        if (!shape.HasLeadingCases)
        {
            return shape.Columns;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var required = ImmutableArray.CreateBuilder<string>(shape.Columns.Length);
        for (int i = 0; i < shape.Columns.Length; i++)
        {
            var leadingCase = shape.LeadingCases[i];
            if (leadingCase is null)
            {
                if (seen.Add(shape.Columns[i]))
                {
                    required.Add(shape.Columns[i]);
                }

                continue;
            }

            foreach (var branch in leadingCase.Branches)
            {
                if (branch.ColumnName is not null && seen.Add(branch.ColumnName))
                {
                    required.Add(branch.ColumnName);
                }
            }

            if (leadingCase.ElseColumnName is not null && seen.Add(leadingCase.ElseColumnName))
            {
                required.Add(leadingCase.ElseColumnName);
            }
        }

        return required.ToImmutable();
    }

    private static KeysetShape AnalyzeWithKey(SqlStatement userTree, ImmutableArray<string> keyColumns)
    {
        if (keyColumns.Length > KeysetLimits.MaxKeyColumns)
        {
            return Reject(KeysetUnavailableReasons.KeyTooWide);
        }

        if (userTree is not SelectStatement { With: null, Pagination: null, OrderBy: { } orderBy, Body: QuerySpecification spec }
            || spec.Distinct || spec.GroupBy is not null || spec.Having is not null)
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        NamedTableSource table;
        QuerySpecification projectionSpec;
        SqlIdentifier? outerQualifier = null;

        if (spec.From is NamedTableSource directTable)
        {
            table = directTable;
            projectionSpec = spec;
        }
        else if (spec.Projections is [WildcardSelectItem { Qualifier: null }]
            && spec.From is SubqueryTableSource
            {
                Alias: { } derivedAlias,
                ColumnAliases: null,
                Subquery: SelectStatement
                {
                    With: null,
                    Pagination: null,
                    OrderBy: null,
                    Body: QuerySpecification { Distinct: false, GroupBy: null, Having: null, From: NamedTableSource innerTable } innerSpec
                }
            })
        {
            table = innerTable;
            projectionSpec = innerSpec;
            outerQualifier = derivedAlias;
        }
        else
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        foreach (var projection in projectionSpec.Projections)
        {
            if (ContainsWindow(projection))
            {
                return Reject(KeysetUnavailableReasons.Window);
            }
        }

        if (orderBy.Elements.Count > KeysetLimits.MaxKeyColumns)
        {
            return Reject(KeysetUnavailableReasons.KeyTooWide);
        }

        if (orderBy.Elements.Count < keyColumns.Length)
        {
            return Reject(KeysetUnavailableReasons.NotPrimaryKey);
        }

        int leadingCount = orderBy.Elements.Count - keyColumns.Length;
        var columns = ImmutableArray.CreateBuilder<string>(orderBy.Elements.Count);
        var descending = ImmutableArray.CreateBuilder<bool>(orderBy.Elements.Count);
        var nullOrders = ImmutableArray.CreateBuilder<NullOrdering>(orderBy.Elements.Count);
        var identifiers = ImmutableArray.CreateBuilder<SqlIdentifier>(orderBy.Elements.Count);
        var leadingCases = ImmutableArray.CreateBuilder<KeysetLeadingCase?>(orderBy.Elements.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var allReferencedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool anyLeadingCase = false;

        for (int idx = 0; idx < orderBy.Elements.Count; idx++)
        {
            var element = orderBy.Elements[idx];
            bool isTrailingKeySlot = idx >= leadingCount;

            if (element.Expression is ColumnReference reference)
            {
                if (!QualifierAllowed(reference.Name, table, outerQualifier))
                {
                    return Reject(KeysetUnavailableReasons.NotPrimaryKey);
                }

                var identifier = reference.Name.Parts[^1];
                string? matchedKey = null;
                foreach (var name in keyColumns)
                {
                    if (string.Equals(name, identifier.Value, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedKey = name;
                        break;
                    }
                }

                if (isTrailingKeySlot)
                {
                    if (matchedKey is null)
                    {
                        return Reject(KeysetUnavailableReasons.NotPrimaryKey);
                    }
                }
                else if (matchedKey is not null)
                {
                    // A key column appearing before a non-key column cannot leave the full key as the trailing suffix.
                    return Reject(KeysetUnavailableReasons.NotPrimaryKey);
                }

                var canonicalName = matchedKey ?? identifier.Value;
                if (!seen.Add(canonicalName))
                {
                    return Reject(KeysetUnavailableReasons.NotPrimaryKey);
                }

                allReferencedColumns.Add(canonicalName);
                columns.Add(canonicalName);
                descending.Add(element.Direction == SortDirection.Descending);
                nullOrders.Add(element.NullOrder);
                identifiers.Add(identifier);
                leadingCases.Add(null);
            }
            else if (!isTrailingKeySlot && element.Expression is CaseExpression caseExpr
                && TryAnalyzeLeadingCase(caseExpr, table, outerQualifier, out var analyzedCase, out var signature))
            {
                anyLeadingCase = true;
                foreach (var branch in analyzedCase.Branches)
                {
                    if (branch.ColumnName is not null)
                    {
                        allReferencedColumns.Add(branch.ColumnName);
                    }
                }

                if (analyzedCase.ElseColumnName is not null)
                {
                    allReferencedColumns.Add(analyzedCase.ElseColumnName);
                }

                columns.Add(signature);
                descending.Add(element.Direction == SortDirection.Descending);
                nullOrders.Add(element.NullOrder);
                identifiers.Add(default!);
                leadingCases.Add(analyzedCase);
            }
            else
            {
                return Reject(KeysetUnavailableReasons.NotPrimaryKey);
            }
        }

        foreach (var projection in projectionSpec.Projections)
        {
            // ORDER BY binds output aliases first: an alias that spells a referenced keyset column must be that very column.
            if (projection is ColumnSelectItem { Alias: { } alias } item && allReferencedColumns.Contains(alias.Value)
                && !(item.Expression is ColumnReference same && string.Equals(same.Name.Parts[^1].Value, alias.Value, StringComparison.OrdinalIgnoreCase)))
            {
                return Reject(KeysetUnavailableReasons.AliasShadow);
            }
        }

        return new KeysetShape(
            columns.ToImmutable(),
            descending.ToImmutable(),
            nullOrders.ToImmutable(),
            identifiers.ToImmutable(),
            leadingCount,
            table,
            outerQualifier,
            null,
            anyLeadingCase ? leadingCases.ToImmutable() : default);
    }

    private static bool TryAnalyzeLeadingCase(
        CaseExpression caseExpr,
        NamedTableSource table,
        SqlIdentifier? outerQualifier,
        out KeysetLeadingCase analyzed,
        out string signature)
    {
        analyzed = default!;
        signature = string.Empty;

        if (caseExpr.WhenClauses.Count is < 1 or > MaxCaseBranches)
        {
            return false;
        }

        string? simpleParam = null;
        if (caseExpr.Operand is not null)
        {
            if (!TryExtractScalarParameter(caseExpr.Operand, out simpleParam))
            {
                return false;
            }
        }

        var branches = ImmutableArray.CreateBuilder<KeysetLeadingCaseBranch>(caseExpr.WhenClauses.Count);
        bool hasColumnBranch = false;
        var sig = new StringBuilder("case(");

        for (int i = 0; i < caseExpr.WhenClauses.Count; i++)
        {
            var when = caseExpr.WhenClauses[i];
            string paramName;
            LiteralExpression lit;

            if (simpleParam is not null)
            {
                if (!IsSupportedCaseLiteral(when.Condition, out lit))
                {
                    return false;
                }

                paramName = simpleParam;
            }
            else
            {
                if (!TryExtractSearchedCondition(when.Condition, out paramName, out lit))
                {
                    return false;
                }
            }

            if (!TryExtractCaseResult(when.Result, table, outerQualifier, out var colName, out var colId))
            {
                return false;
            }

            if (colName is not null)
            {
                hasColumnBranch = true;
            }

            branches.Add(new KeysetLeadingCaseBranch(paramName, lit.Value!, lit.Type, colName, colId));
            if (i > 0) sig.Append(';');
            sig.Append(paramName.ToLowerInvariant())
               .Append('=')
               .Append(FormatLiteralSignature(lit))
               .Append("->")
               .Append(colName?.ToLowerInvariant() ?? "null");
        }

        string? elseColName = null;
        SqlIdentifier? elseColId = null;
        if (caseExpr.ElseResult is not null)
        {
            if (!TryExtractCaseResult(caseExpr.ElseResult, table, outerQualifier, out elseColName, out elseColId))
            {
                return false;
            }

            if (elseColName is not null)
            {
                hasColumnBranch = true;
            }
        }

        if (!hasColumnBranch)
        {
            return false;
        }

        sig.Append("|else=").Append(elseColName?.ToLowerInvariant() ?? "null").Append(')');
        analyzed = new KeysetLeadingCase(caseExpr, branches.MoveToImmutable(), elseColName, elseColId);
        signature = sig.ToString();
        return true;
    }

    private static bool TryExtractScalarParameter(Expression expr, out string name)
    {
        if (expr is ParameterReference { PositionalIndex: null, ListIndex: null, ListCount: null, Name: { Length: > 0 } paramName }
            && !string.Equals(paramName, "?", StringComparison.Ordinal))
        {
            name = paramName;
            return true;
        }

        name = string.Empty;
        return false;
    }

    private static bool IsSupportedCaseLiteral(Expression expr, out LiteralExpression literal)
    {
        if (expr is LiteralExpression
            {
                Type: LiteralType.String or LiteralType.Integer or LiteralType.Decimal or LiteralType.Boolean,
                Value: not null
            } lit)
        {
            literal = lit;
            return true;
        }

        literal = default!;
        return false;
    }

    private static bool TryExtractSearchedCondition(Expression condition, out string paramName, out LiteralExpression literal)
    {
        if (condition is BinaryExpression { Operator: BinaryOperator.Equal } eq)
        {
            if (TryExtractScalarParameter(eq.Left, out paramName) && IsSupportedCaseLiteral(eq.Right, out literal))
            {
                return true;
            }

            if (TryExtractScalarParameter(eq.Right, out paramName) && IsSupportedCaseLiteral(eq.Left, out literal))
            {
                return true;
            }
        }

        paramName = string.Empty;
        literal = default!;
        return false;
    }

    private static bool TryExtractCaseResult(
        Expression result,
        NamedTableSource table,
        SqlIdentifier? outerQualifier,
        out string? columnName,
        out SqlIdentifier? columnIdentifier)
    {
        if (result is LiteralExpression { Type: LiteralType.Null })
        {
            columnName = null;
            columnIdentifier = null;
            return true;
        }

        if (result is ColumnReference reference && QualifierAllowed(reference.Name, table, outerQualifier))
        {
            var id = reference.Name.Parts[^1];
            columnName = id.Value;
            columnIdentifier = id;
            return true;
        }

        columnName = null;
        columnIdentifier = null;
        return false;
    }

    private static string FormatLiteralSignature(LiteralExpression lit) => lit.Type switch
    {
        LiteralType.String => "s:" + ((string)lit.Value!).Length.ToString(CultureInfo.InvariantCulture) + ":" + (string)lit.Value!,
        LiteralType.Integer => "i:" + Convert.ToString(lit.Value, CultureInfo.InvariantCulture),
        LiteralType.Decimal => "m:" + Convert.ToString(lit.Value, CultureInfo.InvariantCulture),
        LiteralType.Boolean => (bool)lit.Value! ? "b:1" : "b:0",
        _ => "?"
    };

    private static bool QualifierAllowed(SqlQualifiedName name, NamedTableSource table, SqlIdentifier? outerQualifier) =>
        outerQualifier is not null
            ? (name.Parts.Count == 1
                || (name.Parts.Count == 2 && string.Equals(name.Parts[0].Value, outerQualifier.Value, StringComparison.OrdinalIgnoreCase)))
            : QualifierMatches(name, table);

    /// <summary>Effective NULL placement for a dialect, direction and explicit NULLS FIRST/LAST clause.</summary>
    public static bool EffectiveNullsFirst(TargetSqlDialect dialect, bool descending, NullOrdering nullOrder) =>
        nullOrder switch
        {
            NullOrdering.First => true,
            NullOrdering.Last => false,
            _ => dialect switch
            {
                // PostgreSQL & Oracle treat NULL as larger than every non-null value: ASC -> NULLS LAST, DESC -> NULLS FIRST.
                TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle => descending,
                // SQL Server & Databricks (Spark SQL) treat NULL as smaller than every non-null value: ASC -> NULLS FIRST, DESC -> NULLS LAST.
                TargetSqlDialect.SqlServer or TargetSqlDialect.Databricks => !descending,
                // DuckDB default_null_order = NULLS_LAST for both ASC and DESC.
                TargetSqlDialect.DuckDb => false,
                _ => descending
            }
        };

    /// <summary>The identifier a key column reference of the root block is qualified with: the alias, else the simple table name.</summary>
    public static SqlIdentifier QualifierOf(NamedTableSource table) => table.Alias ?? table.Name.Parts[^1];

    private static KeysetShape Reject(string reason) => new(default, default, default, default, 0, null, null, reason);

    private static bool QualifierMatches(SqlQualifiedName name, NamedTableSource table)
    {
        if (name.Parts.Count == 1)
        {
            return true;
        }

        if (table.Alias is { } alias)
        {
            return name.Parts.Count == 2 && string.Equals(name.Parts[0].Value, alias.Value, StringComparison.OrdinalIgnoreCase);
        }

        // Unaliased: the column may be qualified with a trailing part sequence of the table name (t.id or schema.t.id).
        int qualifierLength = name.Parts.Count - 1;
        if (qualifierLength > table.Name.Parts.Count)
        {
            return false;
        }

        for (int i = 0; i < qualifierLength; i++)
        {
            var written = name.Parts[i].Value;
            var declared = table.Name.Parts[table.Name.Parts.Count - qualifierLength + i].Value;
            if (!string.Equals(written, declared, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsWindow(SqlNode root)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            if (node is FunctionCallExpression { Window: not null })
            {
                return true;
            }

            foreach (var child in node.EnumerateChildren())
            {
                stack.Push(child);
            }
        }

        return false;
    }
}
