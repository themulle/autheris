using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;

namespace TrinoSqlEngine.Ast.Visitors;

public sealed partial class AstSecurityVisitor : SqlAstRewriter
{
    private const string AllMaskedSentinel = "\0__ALL_MASKED__";
    private const string UnnamedMaskedSentinel = "\0__UNNAMED_MASKED__";

    private readonly record struct OutputMaskColumn(string? Name, bool IsMasked, string? InferredName = null);

    private sealed class OutputMaskShape
    {
        public static readonly OutputMaskShape Empty = new(ImmutableArray<OutputMaskColumn>.Empty, hasUnknownWidth: false, hasUnknownWidthMasked: false);

        public OutputMaskShape(ImmutableArray<OutputMaskColumn> columns, bool hasUnknownWidth, bool hasUnknownWidthMasked)
        {
            Columns = columns;
            HasUnknownWidth = hasUnknownWidth;
            HasUnknownWidthMasked = hasUnknownWidthMasked;
        }

        public ImmutableArray<OutputMaskColumn> Columns { get; }
        public bool HasUnknownWidth { get; }
        public bool HasUnknownWidthMasked { get; }

        public bool AnyMasked
        {
            get
            {
                if (HasUnknownWidthMasked) return true;
                for (int i = 0; i < Columns.Length; i++)
                {
                    if (Columns[i].IsMasked) return true;
                }
                return false;
            }
        }
    }

    private OutputMaskShape ComputeLateralOutputMaskShape(
        LateralTableSource lateral,
        IReadOnlyList<(string TableName, string? Alias)>? siblingTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? siblingDerived) =>
        ComputeOutputMaskShape(lateral.Subquery, lateral.ColumnAliases, isCte: false, siblingTables, siblingDerived);

    private HashSet<string> CollectMaskedOutputColumns(SelectStatement query, IReadOnlyList<SqlIdentifier>? columnAliases = null) =>
        ToMaskedColumnSet(ComputeOutputMaskShape(query, columnAliases, isCte: false));

    private void CollectMaskedOutputColumnsFromBody(
        QueryBody? body,
        IReadOnlyList<SqlIdentifier>? columnAliases,
        HashSet<string> result)
    {
        var shape = ApplyColumnAliases(ComputeBodyOutputMaskShape(body), columnAliases, isCte: false);
        foreach (var item in ToMaskedColumnSet(shape))
        {
            result.Add(item);
        }
    }

    private readonly Dictionary<OutputShapeKey, OutputMaskShape> _outputShapeMemo = new(OutputShapeKey.Comparer);

    private OutputMaskShape ComputeOutputMaskShape(
        SelectStatement query,
        IReadOnlyList<SqlIdentifier>? columnAliases = null,
        bool isCte = false,
        IReadOnlyList<(string TableName, string? Alias)>? availableTables = null,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? availableDerived = null)
    {
        TickVisit();
        var key = availableTables == null && availableDerived == null ? OutputShapeKey.Of(query, columnAliases, isCte, _cteOutputShapes.Peek(), _enclosingScopes.Count > 0 ? _enclosingScopes.Peek().Tables : null) : default;
        if (key.Query != null && _outputShapeMemo.TryGetValue(key, out var memo)) return memo;
        bool pushedWith = false;
        if (query.With != null)
        {
            _cteMaskedColumns.Push(new Dictionary<string, HashSet<string>>(_cteMaskedColumns.Peek(), CteScopeComparer));
            _cteScopeStack.Push(new HashSet<string>(_cteScopeStack.Peek(), CteScopeComparer));
            _cteOutputShapes.Push(new Dictionary<string, OutputMaskShape>(_cteOutputShapes.Peek(), CteScopeComparer));
            pushedWith = true;
            foreach (var cte in query.With.Ctes)
            {
                string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(cte.Name);
                OutputMaskShape cteShape;
                HashSet<string> cteMasked;
                if (query.With.IsRecursive)
                {
                    _cteScopeStack.Peek().Add(cteKey);
                    cteMasked = CollectRecursiveCteMaskedColumns(cte, cteKey);
                    cteShape = BuildRecursiveCteOutputShape(cte, cteMasked);
                }
                else
                {
                    cteShape = ComputeOutputMaskShape(cte.Query, cte.ColumnAliases, isCte: true, availableTables, availableDerived);
                    cteMasked = ToMaskedColumnSet(cteShape);
                    _cteScopeStack.Peek().Add(cteKey);
                }

                _cteOutputShapes.PutRenewed(cteKey, cteShape);
                if (cteMasked.Count > 0)
                {
                    _cteMaskedColumns.PutAndRenew(cteKey, cteMasked, _cteOutputShapes);
                }
            }
        }

        try
        {
            var shaped = ApplyColumnAliases(ComputeBodyOutputMaskShape(query.Body, availableTables, availableDerived), columnAliases, isCte);
            return key.Query != null ? _outputShapeMemo[key] = shaped : shaped;
        }
        finally
        {
            if (pushedWith)
            {
                _cteOutputShapes.Pop();
                _cteScopeStack.Pop();
                _cteMaskedColumns.Pop();
            }
        }
    }

    private OutputMaskShape ComputeBodyOutputMaskShape(
        QueryBody? body,
        IReadOnlyList<(string TableName, string? Alias)>? availableTables = null,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? availableDerived = null)
    {
        if (body == null) return OutputMaskShape.Empty;
        switch (body)
        {
            case TableQueryBody tq:
            {
                if (IsCte(tq.TableName))
                {
                    string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(tq.TableName.Parts[0]);
                    if (_cteOutputShapes.Peek().TryGetValue(cteKey, out var cteShape))
                    {
                        return cteShape;
                    }
                    bool hasMasked = _cteMaskedColumns.Peek().TryGetValue(cteKey, out var cols) && cols.Count > 0;
                    return new OutputMaskShape(ImmutableArray<OutputMaskColumn>.Empty, hasUnknownWidth: true, hasUnknownWidthMasked: hasMasked);
                }

                var tableCols = CachedColumns(tq.TableName.NormalizedName);
                if (tableCols == null || tableCols.Count == 0)
                {
                    return new OutputMaskShape(ImmutableArray<OutputMaskColumn>.Empty, hasUnknownWidth: true, hasUnknownWidthMasked: MayHaveAnyMaskForTable(tq.TableName.NormalizedName));
                }

                var builder = ImmutableArray.CreateBuilder<OutputMaskColumn>(tableCols.Count);
                for (int i = 0; i < tableCols.Count; i++)
                {
                    string col = tableCols[i];
                    builder.Add(new OutputMaskColumn(col, _options.MaskedColumns.HasMask(tq.TableName.NormalizedName, col)));
                }
                return new OutputMaskShape(builder.MoveToImmutable(), hasUnknownWidth: false, hasUnknownWidthMasked: false);
            }
            case ValuesQueryBody vq:
            {
                if (vq.Rows.Count == 0) return OutputMaskShape.Empty;
                int width = vq.Rows[0].Elements.Count;
                for (int r = 1; r < vq.Rows.Count; r++)
                {
                    if (vq.Rows[r].Elements.Count != width)
                    {
                        bool anyMasked = vq.Rows.Any(row => row.Elements.Any(e => ExpressionReferencesMaskedColumn(
                            e,
                            Array.Empty<(string TableName, string? Alias)>(),
                            Array.Empty<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>(),
                            availableTables,
                            availableDerived)));
                        return new OutputMaskShape(ImmutableArray<OutputMaskColumn>.Empty, hasUnknownWidth: true, hasUnknownWidthMasked: anyMasked);
                    }
                }

                var builder = ImmutableArray.CreateBuilder<OutputMaskColumn>(width);
                for (int i = 0; i < width; i++)
                {
                    bool masked = false;
                    for (int r = 0; r < vq.Rows.Count; r++)
                    {
                        if (ExpressionReferencesMaskedColumn(
                            vq.Rows[r].Elements[i],
                            Array.Empty<(string TableName, string? Alias)>(),
                            Array.Empty<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>(),
                            availableTables,
                            availableDerived))
                        {
                            masked = true;
                            break;
                        }
                    }
                    builder.Add(new OutputMaskColumn(null, masked));
                }
                return new OutputMaskShape(builder.MoveToImmutable(), hasUnknownWidth: false, hasUnknownWidthMasked: false);
            }
            case SetOperationQuery so:
            {
                var left = ComputeBodyOutputMaskShape(so.Left, availableTables, availableDerived);
                var right = ComputeBodyOutputMaskShape(so.Right, availableTables, availableDerived);

                if (left.HasUnknownWidth || right.HasUnknownWidth || left.Columns.Length != right.Columns.Length)
                {
                    bool anyMasked = left.AnyMasked || right.AnyMasked;
                    if (!anyMasked)
                    {
                        return new OutputMaskShape(left.Columns, hasUnknownWidth: true, hasUnknownWidthMasked: false);
                    }

                    var allMasked = ImmutableArray.CreateBuilder<OutputMaskColumn>(left.Columns.Length);
                    for (int i = 0; i < left.Columns.Length; i++)
                    {
                        allMasked.Add(left.Columns[i] with { IsMasked = true });
                    }
                    return new OutputMaskShape(allMasked.MoveToImmutable(), hasUnknownWidth: true, hasUnknownWidthMasked: true);
                }

                var combined = ImmutableArray.CreateBuilder<OutputMaskColumn>(left.Columns.Length);
                for (int i = 0; i < left.Columns.Length; i++)
                {
                    var l = left.Columns[i];
                    var r = right.Columns[i];
                    combined.Add(new OutputMaskColumn(l.Name, l.IsMasked || r.IsMasked, l.InferredName));
                }
                return new OutputMaskShape(combined.MoveToImmutable(), hasUnknownWidth: false, hasUnknownWidthMasked: false);
            }
            case QuerySpecification qs:
            {
                var tables = new List<(string TableName, string? Alias)>();
                var derived = new List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>();
                if (qs.From != null)
                {
                    CollectTableSources(qs.From, tables);
                    CollectDerivedMaskedSourcesWithTables(qs.From, derived, tables);
                }

                var builder = ImmutableArray.CreateBuilder<OutputMaskColumn>(qs.Projections.Count);
                bool hasUnknownWidth = false;
                bool hasUnknownWidthMasked = false;

                for (int i = 0; i < qs.Projections.Count; i++)
                {
                    var proj = qs.Projections[i];
                    if (proj is WildcardSelectItem wc)
                    {
                        if (qs.From == null)
                        {
                            hasUnknownWidth = true;
                            hasUnknownWidthMasked |= MayHaveAnyMaskInOuterContext(availableTables, availableDerived);
                            continue;
                        }

                        bool matchedAny = false;
                        ExpandWildcardShape(qs.From, wc.Qualifier, tables, derived, availableTables, availableDerived, builder, ref matchedAny, ref hasUnknownWidth, ref hasUnknownWidthMasked);
                        if (!matchedAny)
                        {
                            hasUnknownWidth = true;
                            if ((wc.Qualifier != null && MayHaveAnyMaskForTable(wc.Qualifier.NormalizedName)) ||
                                MayHaveAnyMaskInOuterContext(tables, derived))
                            {
                                hasUnknownWidthMasked = true;
                            }
                        }
                    }
                    else if (proj is ColumnSelectItem csi)
                    {
                        bool isMasked = ExpressionReferencesMaskedColumn(csi.Expression, tables, derived, availableTables, availableDerived);
                        string? outName = csi.Alias?.Value ?? (csi.Expression is ColumnReference cr ? cr.Name.SimpleName : null);
                        string? inferred = outName == null ? InferExpressionColumnName(csi.Expression) : null;
                        builder.Add(new OutputMaskColumn(outName, isMasked, inferred));
                    }
                    else
                    {
                        builder.Add(new OutputMaskColumn(null, IsMasked: true));
                    }
                }

                return new OutputMaskShape(builder.ToImmutable(), hasUnknownWidth, hasUnknownWidthMasked);
            }
            default:
                return new OutputMaskShape(ImmutableArray<OutputMaskColumn>.Empty, hasUnknownWidth: true, hasUnknownWidthMasked: _options.TablesWithMaskedColumns.Count > 0 || _enclosingScopes.Count > 0);
        }
    }

    private static string? InferExpressionColumnName(Expression expr) => expr switch
    {
        FunctionCallExpression fn => fn.Name.SimpleName,
        CaseExpression => "case",
        _ => null
    };

    private static OutputMaskShape ApplyColumnAliases(OutputMaskShape bodyShape, IReadOnlyList<SqlIdentifier>? columnAliases, bool isCte)
    {
        if (columnAliases == null || columnAliases.Count == 0)
            return bodyShape;

        bool degreeMismatch = columnAliases.Count != bodyShape.Columns.Length;
        if (bodyShape.HasUnknownWidth || degreeMismatch)
        {
            bool anyMasked = bodyShape.AnyMasked;
            var failCols = ImmutableArray.CreateBuilder<OutputMaskColumn>(columnAliases.Count);
            for (int i = 0; i < columnAliases.Count; i++)
            {
                failCols.Add(new OutputMaskColumn(columnAliases[i].Value, anyMasked));
            }
            return new OutputMaskShape(failCols.MoveToImmutable(), hasUnknownWidth: true, hasUnknownWidthMasked: anyMasked);
        }

        var mapped = ImmutableArray.CreateBuilder<OutputMaskColumn>(bodyShape.Columns.Length);
        for (int i = 0; i < bodyShape.Columns.Length; i++)
        {
            var col = bodyShape.Columns[i];
            if (i < columnAliases.Count)
            {
                mapped.Add(new OutputMaskColumn(columnAliases[i].Value, col.IsMasked, InferredName: null));
            }
            else
            {
                mapped.Add(col);
            }
        }
        return new OutputMaskShape(mapped.MoveToImmutable(), hasUnknownWidth: false, hasUnknownWidthMasked: false);
    }

    private void ExpandWildcardShape(
        TableSource? from,
        SqlQualifiedName? qualifier,
        IReadOnlyList<(string TableName, string? Alias)> localTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> localDerived,
        IReadOnlyList<(string TableName, string? Alias)>? availableTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? availableDerived,
        ImmutableArray<OutputMaskColumn>.Builder builder,
        ref bool matchedAny,
        ref bool hasUnknownWidth,
        ref bool hasUnknownWidthMasked)
    {
        if (from == null) return;
        TickVisit();
        switch (from)
        {
            case JoinedTableSource joined:
                ExpandWildcardShape(joined.Left, qualifier, localTables, localDerived, availableTables, availableDerived, builder, ref matchedAny, ref hasUnknownWidth, ref hasUnknownWidthMasked);
                ExpandWildcardShape(joined.Right, qualifier, localTables, localDerived, availableTables, availableDerived, builder, ref matchedAny, ref hasUnknownWidth, ref hasUnknownWidthMasked);
                break;
            case NamedTableSource named:
                if (MatchesWildcardQualifier(qualifier, named.Name.NormalizedName, named.Alias?.Value))
                {
                    matchedAny = true;
                    if (IsCte(named.Name))
                    {
                        string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(named.Name.Parts[0]);
                        if (_cteOutputShapes.Peek().TryGetValue(cteKey, out var cteShape))
                        {
                            builder.AddRangeBounded(cteShape.Columns, _options.TargetDialect ?? _typed.Capabilities.Dialect);
                            hasUnknownWidth |= cteShape.HasUnknownWidth;
                            hasUnknownWidthMasked |= cteShape.HasUnknownWidthMasked;
                        }
                        else
                        {
                            hasUnknownWidth = true;
                            if (_cteMaskedColumns.Peek().TryGetValue(cteKey, out var maskedCols) && maskedCols.Count > 0)
                            {
                                hasUnknownWidthMasked = true;
                            }
                        }
                    }
                    else
                    {
                        var cols = ColumnsOf(named.Name.NormalizedName);
                        if (cols is { Count: > 0 })
                        {
                            OutputShapeKey.EnsureWidth((long)builder.Count + cols.Count, _options.TargetDialect ?? _typed.Capabilities.Dialect);
                            for (int i = 0; i < cols.Count; i++)
                            {
                                string col = cols[i];
                                builder.Add(new OutputMaskColumn(col, _options.MaskedColumns.HasMask(named.Name.NormalizedName, col)));
                            }
                        }
                        else
                        {
                            hasUnknownWidth = true;
                            if (MayHaveAnyMaskForTable(named.Name.NormalizedName))
                            {
                                hasUnknownWidthMasked = true;
                            }
                        }
                    }
                }
                break;
            case SubqueryTableSource subquery:
            {
                string alias = subquery.Alias?.Value ?? "<subquery>";
                if (MatchesWildcardQualifier(qualifier, alias, subquery.Alias?.Value))
                {
                    matchedAny = true;
                    var subShape = ComputeOutputMaskShape(subquery.Subquery, subquery.ColumnAliases, isCte: false);
                    builder.AddRangeBounded(subShape.Columns, _options.TargetDialect ?? _typed.Capabilities.Dialect);
                    hasUnknownWidth |= subShape.HasUnknownWidth;
                    hasUnknownWidthMasked |= subShape.HasUnknownWidthMasked;
                }
                break;
            }
            case LateralTableSource lateral:
            {
                string latAlias = lateral.Alias?.Value ?? "<lateral>";
                if (MatchesWildcardQualifier(qualifier, latAlias, lateral.Alias?.Value))
                {
                    matchedAny = true;
                    var outerTables = CombineTables(localTables, availableTables);
                    var outerDerived = CombineDerived(localDerived, availableDerived);
                    var latShape = ComputeOutputMaskShape(lateral.Subquery, lateral.ColumnAliases, isCte: false, outerTables, outerDerived);
                    builder.AddRangeBounded(latShape.Columns, _options.TargetDialect ?? _typed.Capabilities.Dialect);
                    hasUnknownWidth |= latShape.HasUnknownWidth;
                    hasUnknownWidthMasked |= latShape.HasUnknownWidthMasked;
                }
                break;
            }
        }
    }

    private HashSet<string> ToMaskedColumnSet(OutputMaskShape shape)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        HashSet<string>? knownUnmasked = null;
        bool hasUnnamedMasked = false;

        for (int i = 0; i < shape.Columns.Length; i++)
        {
            var col = shape.Columns[i];
            if (col.IsMasked)
            {
                if (!string.IsNullOrEmpty(col.Name))
                {
                    result.Add(col.Name);
                }
                else
                {
                    hasUnnamedMasked = true;
                    if (!string.IsNullOrEmpty(col.InferredName))
                    {
                        result.Add(col.InferredName);
                    }
                }
            }
            else if (!string.IsNullOrEmpty(col.Name))
            {
                (knownUnmasked ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(col.Name);
            }
        }

        if (knownUnmasked != null && result.Count > 0)
        {
            knownUnmasked.ExceptWith(result);
        }

        if (shape.HasUnknownWidthMasked)
        {
            result.Add(AllMaskedSentinel);
        }
        else if (hasUnnamedMasked)
        {
            result.Add(UnnamedMaskedSentinel);
        }

        if (result.Count > 0 && knownUnmasked is { Count: > 0 })
        {
            _derivedKnownUnmasked[result] = knownUnmasked;
        }

        return result;
    }

    private bool MayHaveAnyMaskForTable(string normalizedTableName)
    {
        if (HasMaskingForTable(normalizedTableName)) return true;
        string simple = SqlIdentifierHelper.GetSimpleName(normalizedTableName);
        if (HasMaskingForTable(simple)) return true;
        return _options.TablesWithMaskedColumns.Count > 0;
    }

    private bool MayHaveAnyMaskInOuterContext(
        IReadOnlyList<(string TableName, string? Alias)>? tables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? derived)
    {
        if (_options.TablesWithMaskedColumns.Count > 0 || (derived != null && derived.Count > 0))
            return true;
        if (tables != null)
        {
            for (int i = 0; i < tables.Count; i++)
            {
                if (MayHaveAnyMaskForTable(tables[i].TableName)) return true;
            }
        }
        foreach (var frame in _enclosingScopes)
        {
            if (frame.Derived.Count > 0) return true;
            for (int i = 0; i < frame.Tables.Count; i++)
            {
                if (MayHaveAnyMaskForTable(frame.Tables[i].TableName)) return true;
            }
        }
        return false;
    }

    private static IReadOnlyList<(string TableName, string? Alias)>? CombineTables(
        IReadOnlyList<(string TableName, string? Alias)>? a,
        IReadOnlyList<(string TableName, string? Alias)>? b)
    {
        if (a == null || a.Count == 0) return b;
        if (b == null || b.Count == 0) return a;
        var list = new List<(string TableName, string? Alias)>(a.Count + b.Count);
        list.AddRange(a);
        list.AddRange(b);
        return list;
    }

    private static IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? CombineDerived(
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? a,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? b)
    {
        if (a == null || a.Count == 0) return b;
        if (b == null || b.Count == 0) return a;
        var list = new List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>(a.Count + b.Count);
        list.AddRange(a);
        list.AddRange(b);
        return list;
    }

    private static bool MatchesWildcardQualifier(SqlQualifiedName? qualifier, string sourceName, string? alias)
    {
        if (qualifier == null) return true;
        string qualSimple = qualifier.SimpleName;
        string qualNorm = qualifier.NormalizedName;
        string simpleSource = SqlIdentifierHelper.GetSimpleName(sourceName);
        return qualSimple.Equals(simpleSource, StringComparison.OrdinalIgnoreCase) ||
               qualNorm.Equals(sourceName, StringComparison.OrdinalIgnoreCase) ||
               (!string.IsNullOrEmpty(alias) &&
                (qualSimple.Equals(alias, StringComparison.OrdinalIgnoreCase) ||
                 qualNorm.Equals(alias, StringComparison.OrdinalIgnoreCase)));
    }

    private bool ExpressionReferencesMaskedColumn(
        SqlNode expr,
        IReadOnlyList<(string TableName, string? Alias)> tables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived,
        IReadOnlyList<(string TableName, string? Alias)>? outerTables = null,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? outerDerived = null)
    {
        var stack = new Stack<SqlNode>(16);
        stack.Push(expr);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is MaskExpression or MaskedAggregateNullExpression)
                return true;

            if (current is SelectStatement subSelect)
            {
                var nextOuterTables = CombineTables(tables, outerTables);
                var nextOuterDerived = CombineDerived(derived, outerDerived);
                var shape = ComputeOutputMaskShape(subSelect, columnAliases: null, isCte: false, nextOuterTables, nextOuterDerived);
                if (shape.HasUnknownWidthMasked || (shape.Columns.Length > 0 && shape.Columns[0].IsMasked))
                    return true;
                continue;
            }

            if (current is ColumnReference colRef)
            {
                string colName = colRef.Name.SimpleName;
                for (int i = 0; i < tables.Count; i++)
                {
                    var (tbl, alias) = tables[i];
                    if (_options.MaskedColumns.HasMask(tbl, colName))
                        return true;
                    if (colRef.Name.Parts.Count > 1 && _options.MaskedColumns.HasMask(colRef.Name.Parts[^2].Value, colName))
                        return true;
                    if (_options.TablesWithMaskedColumns != null && !IsKnownUnmaskedColumnOfTarget(tbl, alias, colRef))
                    {
                        foreach (var maskedTbl in _options.TablesWithMaskedColumns)
                        {
                            if (_options.MaskedColumns.HasMask(maskedTbl, colName))
                                return true;
                        }
                    }
                }

                for (int i = 0; i < derived.Count; i++)
                {
                    var (src, alias, maskedCols) = derived[i];
                    if (IsDerivedColumnMatch(colRef, src, alias, maskedCols, tables, derived))
                        return true;
                }

                if (OuterContextReferencesMaskedColumn(colRef, tables, derived, outerTables, outerDerived))
                    return true;
            }

            PushChildren(current, stack);
        }

        return false;
    }

    private bool OuterContextReferencesMaskedColumn(
        ColumnReference colRef,
        IReadOnlyList<(string TableName, string? Alias)> localTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> localDerived,
        IReadOnlyList<(string TableName, string? Alias)>? outerTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? outerDerived)
    {
        if ((outerTables == null || outerTables.Count == 0) &&
            (outerDerived == null || outerDerived.Count == 0) &&
            _enclosingScopes.Count == 0)
        {
            return false;
        }

        string colName = colRef.Name.SimpleName;
        if (colRef.Name.Parts.Count > 1)
        {
            string qualifier = colRef.Name.Parts[^2].Value;
            if (MatchesAnyLocalSource(qualifier, localTables, localDerived))
                return false;

            if (MatchesOuterFrame(colRef, qualifier, colName, outerTables, outerDerived, out bool matchedOuter))
                return true;
            if (matchedOuter)
                return false;

            foreach (var frame in _enclosingScopes)
            {
                if (MatchesOuterFrame(colRef, qualifier, colName, frame.Tables, frame.Derived, out bool matchedFrame))
                    return true;
                if (matchedFrame)
                    return false;
            }

            return false;
        }

        if (IsKnownUnmaskedColumnInScope(colName, localTables, localDerived))
            return false;

        if (MatchesUnqualifiedOuterFrame(colRef, colName, outerTables, outerDerived, out bool resolvedOuter))
            return true;
        if (resolvedOuter)
            return false;

        foreach (var frame in _enclosingScopes)
        {
            if (MatchesUnqualifiedOuterFrame(colRef, colName, frame.Tables, frame.Derived, out bool resolvedFrame))
                return true;
            if (resolvedFrame)
                return false;
        }

        return false;
    }

    private bool MatchesOuterFrame(
        ColumnReference colRef,
        string qualifier,
        string colName,
        IReadOnlyList<(string TableName, string? Alias)>? tables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? derived,
        out bool matchedAnySource)
    {
        matchedAnySource = false;
        if (tables != null)
        {
            for (int i = 0; i < tables.Count; i++)
            {
                var (tbl, alias) = tables[i];
                if (!MatchesEnclosingTableQualifier(colRef, tbl, alias))
                    continue;

                matchedAnySource = true;
                if (_options.MaskedColumns.HasMask(tbl, colName))
                    return true;
            }
        }

        if (derived != null)
        {
            for (int i = 0; i < derived.Count; i++)
            {
                var (src, alias, maskedCols) = derived[i];
                if (!qualifier.Equals(src, StringComparison.OrdinalIgnoreCase) &&
                    (string.IsNullOrEmpty(alias) || !qualifier.Equals(alias, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                matchedAnySource = true;
                if (IsDerivedColumnMatch(colRef, src, alias, maskedCols, tables, derived))
                    return true;
            }
        }

        return false;
    }

    private bool MatchesUnqualifiedOuterFrame(
        ColumnReference colRef,
        string colName,
        IReadOnlyList<(string TableName, string? Alias)>? tables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)>? derived,
        out bool resolvedUnmaskedInFrame)
    {
        resolvedUnmaskedInFrame = false;
        if (tables != null)
        {
            for (int i = 0; i < tables.Count; i++)
            {
                if (_options.MaskedColumns.HasMask(tables[i].TableName, colName))
                    return true;
            }
        }

        if (derived != null)
        {
            for (int i = 0; i < derived.Count; i++)
            {
                var (src, alias, maskedCols) = derived[i];
                if (IsDerivedColumnMatch(colRef, src, alias, maskedCols, tables, derived))
                    return true;
            }
        }

        resolvedUnmaskedInFrame = IsKnownUnmaskedColumnInScope(colName, tables, derived);
        return false;
    }
}
