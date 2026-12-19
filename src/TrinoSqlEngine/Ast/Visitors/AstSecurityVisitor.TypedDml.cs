using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

namespace TrinoSqlEngine.Ast.Visitors;

// Typed DML injection. Every write goes through the catalog: the target and the written columns are emitted as canonical
// delimited names, the policy predicates are opaque SecurityPredicateExpression conjuncts of the WHERE (UPDATE, DELETE) or of the ON (MERGE), and the
// user part is checked for masked-column reads, policy-column writes and unfiltered scope before anything is injected.
public sealed partial class AstSecurityVisitor : SqlAstRewriter
{
    public override SqlNode VisitMergeStatement(MergeStatement node)
    {
        if (_typed is null)
        {
            // MERGE exists only on the typed compiler path; the legacy string rewriter never supported it.
            throw new SecurityException("MERGE is only supported by the governed compiler.");
        }

        if (_options.WritePermit is null)
        {
            throw new SecurityException("A write permit is required for DML operations.");
        }

        throw new SecurityException("MERGE is not supported for governed writes.");
    }

    private SqlNode SecureDeleteTyped(DeleteStatement node)
    {
        if (_options.WritePermit is null)
        {
            throw new SecurityException("A write permit is required for DML operations.");
        }

        if (_options.WritePermit.Operation != DmlWriteOperation.Delete)
        {
            throw new SecurityException("DELETE requires a delete write permit.");
        }

        _rootLimitHandled = true;
        var entry = ResolveDmlTarget(node.TargetTable);
        var masked = MaskedColumnsOf(entry);
        var targetNames = new List<string> { entry.Identity.Table, node.TargetTable.Name.SimpleName };

        JsonArgumentMaskGuard.CheckDml(masked, targetNames, node.Where);
        RejectMaskedReads(masked, targetNames, node.Where);
        RejectUnsupportedSubquery(node.Where);
        EnsureFilteredDml(node.Where, "DELETE");
        EnsureDmlRequiredFiltersSatisfied(node.TargetTable, entry, node.Where);
        if (_options.WritePermit.BoundedSingleTable)
        {
            long bound = BoundedPkPredicateValidator.Validate(
                node.Where,
                entry,
                _options.WritePermit.PrimaryKeyColumns,
                _options.WritePermit.BoundedMaxRows ?? 100);
            if (_typed.Capabilities.EnforcesPrimaryKey)
            {
                IsPreBoundedDml = true;
                PreBoundedMaxRows = bound;
            }
        }
        var where = node.Where != null ? (Expression)WithScope(SecurityScope.DmlSource, () => Visit(node.Where)) : null;
        var combined = AndInjected(where, BuildTargetPredicates(entry, SecurityScope.DmlTarget, null));
        return new DeleteStatement(new NamedTableSource(entry.Identity.ToQualifiedName(), null), combined);
    }

    private SqlNode SecureUpdateTyped(UpdateStatement node)
    {
        if (_options.WritePermit is null)
        {
            throw new SecurityException("A write permit is required for DML operations.");
        }

        if (_options.WritePermit.Operation != DmlWriteOperation.Update)
        {
            throw new SecurityException("UPDATE requires an update write permit.");
        }

        _rootLimitHandled = true;
        var entry = ResolveDmlTarget(node.TargetTable);
        var masked = MaskedColumnsOf(entry);
        var targetNames = new List<string> { entry.Identity.Table, node.TargetTable.Name.SimpleName };

        JsonArgumentMaskGuard.CheckDml(masked, targetNames, [node.Where, .. node.Assignments]);
        var assignments = SecureAssignments(entry, node.Assignments, masked, targetNames);
        RejectMaskedReads(masked, targetNames, node.Where);
        RejectUnsupportedSubquery(node.Where);
        EnsureFilteredDml(node.Where, "UPDATE");
        EnsureDmlRequiredFiltersSatisfied(node.TargetTable, entry, node.Where);
        if (_options.WritePermit.BoundedSingleTable)
        {
            long bound = BoundedPkPredicateValidator.Validate(
                node.Where,
                entry,
                _options.WritePermit.PrimaryKeyColumns,
                _options.WritePermit.BoundedMaxRows ?? 100);
            if (_typed.Capabilities.EnforcesPrimaryKey)
            {
                IsPreBoundedDml = true;
                PreBoundedMaxRows = bound;
            }
        }
        var where = node.Where != null ? (Expression)WithScope(SecurityScope.DmlSource, () => Visit(node.Where)) : null;
        var combined = AndInjected(where, BuildTargetPredicates(entry, SecurityScope.DmlTarget, null));
        return new UpdateStatement(new NamedTableSource(entry.Identity.ToQualifiedName(), null), assignments, combined);
    }

    /// <summary>Qualifier of the inserted values inside the check-option source (CR-ADG-35).</summary>
    internal static readonly SqlIdentifier InsertCheckAlias = new("autheris_ins", IsQuoted: true);

    private SqlNode SecureInsertTyped(InsertStatement node)
    {
        if (_options.WritePermit is null)
        {
            throw new SecurityException("A write permit is required for DML operations.");
        }

        if (_options.WritePermit.Operation != DmlWriteOperation.Insert)
        {
            throw new SecurityException("INSERT requires an insert write permit.");
        }

        _rootLimitHandled = true;
        var entry = ResolveDmlTarget(node.TargetTable);
        bool bounded = _options.WritePermit.BoundedSingleTable;
        if (bounded)
        {
            if (node.Source is not ValuesQueryBody boundedValues)
            {
                throw new SecurityException("Bounded single-table INSERT requires an explicit VALUES clause.");
            }

            if (boundedValues.Rows.Count == 0)
            {
                throw new SecurityException("An INSERT VALUES clause without rows cannot be verified.");
            }

            if (_options.WritePermit.BoundedMaxRows is { } cap && boundedValues.Rows.Count > cap)
            {
                throw new SecurityException("Bounded single-table INSERT exceeds the configured maximum row count.");
            }

            IsPreBoundedDml = true;
            PreBoundedMaxRows = boundedValues.Rows.Count;
        }

        var checkMode = ResolveInsertCheckMode(entry, node.Source, bounded);
        var masked = MaskedColumnsOf(entry);
        var columns = ResolveInsertColumns(entry, node.Columns, masked);
        var forced = CheckInsertSource(columns, node.Source);
        var source = (QueryBody)WithScope(SecurityScope.DmlSource, () => Visit(forced));
        if (checkMode == InsertCheckMode.SqlCheckOption)
        {
            source = WrapInCheckOption(entry, columns, (ValuesQueryBody)source);
        }
        else if (checkMode == InsertCheckMode.PreExecutionCheck)
        {
            var policy = _typed.RowFilters.GetPredicate(entry.Identity);
            var policyExpr = BuildPolicyExpression(entry);
            PreExecutionRowCheck = PreExecutionRowCheck.Compile(
                policyExpr,
                policy.ReferencedColumns,
                columns.Columns,
                ((ValuesQueryBody)source).Rows);
        }

        return new InsertStatement(new NamedTableSource(entry.Identity.ToQualifiedName(), null), columns.Columns, source);
    }

    private enum InsertCheckMode { None, SqlCheckOption, PreExecutionCheck }

    /// <summary>
    /// CR-ADG-35: INSERT into a table with a plain (non-consent, non-correlated) admin row predicate is allowed with check-option
    /// semantics on dialects that report INSERT row counts, or via pre-execution SELECT-RLS evaluation for bounded single-table
    /// INSERT VALUES on dialects without INSERT row counts (such as Databricks Delta). Consent-filtered and correlated policies,
    /// INSERT ... SELECT, and unbounded inserts on engines without an INSERT row count stay rejected (typed).
    /// </summary>
    private InsertCheckMode ResolveInsertCheckMode(TableCatalogEntry entry, QueryBody source, bool bounded)
    {
        var id = entry.Identity;
        bool consent = _options.TablesWithConsentRowFilter.Contains(id.ToString()) || _options.TablesWithConsentRowFilter.Contains(id.Table);
        if (!_typed.RowFilters.ShouldApplyPolicy(id) && !consent) return InsertCheckMode.None;
        if (consent)
        {
            throw new SecurityException("INSERT into a table with a consent-based row policy is not permitted.");
        }

        if (source is not ValuesQueryBody)
        {
            throw new SecurityException("INSERT ... SELECT into a table with a row-level policy is not permitted; use VALUES (check option).");
        }

        if (!_typed.Capabilities.ReportsInsertRowCount)
        {
            if (bounded)
            {
                return InsertCheckMode.PreExecutionCheck;
            }

            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "INSERT check option needs an affected row count that this dialect does not report");
        }

        return InsertCheckMode.SqlCheckOption;
    }

    private QueryBody WrapInCheckOption(TableCatalogEntry entry, InsertColumns columns, ValuesQueryBody values)
    {
        var typed = _typed;
        var tid = entry.Identity;
        var written = columns.Columns.Select(c => c.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var policy = typed.RowFilters.GetPredicate(tid);
        if (policy.ReferencedColumns.Any(c => !written.Contains(c)))
        {
            // the check cannot be evaluated over a value the statement does not supply (a column default is not visible here)
            throw new SecurityException("An INSERT into a table with a row-level policy must supply every column the policy references.");
        }

        // CR-ADG-42: the policy must see what the database stores, so every row value is cast to the catalog type of its column. An unknown or unsupported type is a typed rejection.
        var dialect = typed.Capabilities.Dialect;
        var nativeTypes = new string?[columns.Columns.Count];
        var textColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < columns.Columns.Count; i++)
        {
            var column = ResolveColumn(entry, columns.Columns[i]);
            if (!CatalogTypeMap.TryResolve(dialect, column.DataType, out string native, out bool isText))
            {
                throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct,
                    "INSERT check option needs a known catalog column type of a supported kind for every written column");
            }

            if (dialect == TargetSqlDialect.SqlServer && policy.ReferencedColumns.Contains(column.Name, StringComparer.OrdinalIgnoreCase) &&
                (native.StartsWith("char(", StringComparison.OrdinalIgnoreCase) || native.StartsWith("nchar(", StringComparison.OrdinalIgnoreCase)))
            {
                // CR-ADG-48: the cast pads CHAR(n) with blanks, so the byte-exact check could never pass and every insert would roll back.
                throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct,
                    "CHAR policy columns are not supported for INSERT check option; use VARCHAR");
            }

            nativeTypes[i] = native;
            if (isText) textColumns.Add(column.Name);
        }

        var expression = BuildPolicyExpression(entry);
        var alias = InsertCheckAlias;
        try
        {
            expression = InsertCheckPolicy.Rewrite(Qualify(expression, alias), alias, textColumns.Contains, typed.Capabilities);
        }
        catch (InsertCheckPolicy.UnsupportedStringPredicateException)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct,
                "INSERT check option on a string column supports only equality and IN (byte-exact)");
        }

        QueryBody RowSelect(RowValueExpression row) => new QuerySpecification(
            false,
            row.Elements.Select((e, i) => (SelectItem)new ColumnSelectItem(
                nativeTypes[i] is { } native ? new CastExpression(e, native, IsTryCast: false, IsNativeType: true) : e, columns.Columns[i])).ToList(),
            null, null, null, null);

        // CR-ADG-44: a balanced tree, so the AST depth grows with log2(rows) and not with the row count (UNION ALL is associative).
        QueryBody Build(int lo, int hi) => hi - lo == 1
            ? RowSelect(values.Rows[lo])
            : new SetOperationQuery(Build(lo, lo + (hi - lo) / 2), SetOperator.Union, Distinct: false, Build(lo + (hi - lo) / 2, hi));

        var inner = Build(0, values.Rows.Count);
        var derived = new SubqueryTableSource(new SelectStatement(null, inner, null, null), alias);
        var check = new SecurityPredicateExpression(expression, new SecurityPredicateId(tid.ToString(), 1), SecurityScope.InsertCheck);
        var projections = columns.Columns
            .Select(c => (SelectItem)new ColumnSelectItem(new ColumnReference(new SqlQualifiedName(new[] { alias, c })), null))
            .ToList();
        return new QuerySpecification(false, projections, derived, check, null, null);
    }

    // ---- target, columns, assignments ----

    private TableCatalogEntry ResolveDmlTarget(NamedTableSource target)
    {
        // a DML target is never a CTE (CTE names are not catalog tables; they are rejected, not skipped).
        if (IsCte(target.Name))
        {
            throw new SecurityException("A DML target must be a catalog table, not a CTE.");
        }

        var entry = _typed.Catalog.Resolve(target.Name)
            ?? throw new SecurityException("A DML target could not be resolved against the catalog.");
        if (entry.IsMetricView)
        {
            throw new SecurityException("DML statements are not permitted on a metric view.");
        }
        _typed.RecordDependency(target.Name, entry);
        return entry;
    }

    /// <summary>CR-ADG-39: a dialect whose engine refuses a subquery in the condition of UPDATE or DELETE is rejected here, typed, before the backend.</summary>
    private void RejectUnsupportedSubquery(Expression? condition)
    {
        if (condition is null || _typed.Capabilities.SupportsSubqueryInDmlCondition) return;
        bool subquery = false;
        AstReflection.Walk(condition, node =>
        {
            if (node is SelectStatement) subquery = true;
            return !subquery;
        });
        if (subquery)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "subquery in an UPDATE or DELETE condition");
        }
    }

    private HashSet<string> MaskedColumnsOf(TableCatalogEntry entry) =>
        entry.Columns.Where(c => _typed.Masks.HasMask(entry.Identity, c.Name)).Select(c => c.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private void RejectMaskedReads(ISet<string> masked, ICollection<string> targetNames, params object?[] parts)
    {
        if (!_options.RejectMaskedColumnsInDml) return;
        if (DmlMaskedReadGuard.FindViolation(masked, targetNames, parts) is { } violation)
        {
            throw new SecurityException(violation);
        }
    }

    private static CatalogColumn ResolveColumn(TableCatalogEntry entry, SqlIdentifier written)
    {
        CatalogColumn? match = null;
        foreach (var column in entry.Columns)
        {
            if (!string.Equals(column.Name, written.Value, StringComparison.OrdinalIgnoreCase)) continue;
            if (match is not null)
            {
                throw new SecurityException("A DML column name is ambiguous in the catalog.");
            }

            match = column;
        }

        return match ?? throw new SecurityException("A DML column is not a cataloged column of the target table.");
    }

    private void RejectMergeInsertIntoPolicyTable(TableCatalogEntry entry)
    {
        var id = entry.Identity;
        if (_typed.RowFilters.ShouldApplyPolicy(id) ||
            _options.TablesWithConsentRowFilter.Contains(id.ToString()) || _options.TablesWithConsentRowFilter.Contains(id.Table))
        {
            // SQ-07: the written row of a MERGE cannot be verified against the row policy (no check-option row count), so it is not writable.
            throw new SecurityException("MERGE INSERT into a table with a row-level policy is not permitted.");
        }
    }

    private sealed record InsertColumns(IReadOnlyList<SqlIdentifier> Columns, int OriginalCount);

    private static bool ContainsColumn(IReadOnlySet<string> set, string column) =>
        set.Contains(column) || set.Any(c => string.Equals(c, column, StringComparison.OrdinalIgnoreCase));

    private InsertColumns ResolveInsertColumns(TableCatalogEntry entry, IReadOnlyList<SqlIdentifier>? written, ISet<string> masked)
    {
        if (written is null || written.Count == 0)
        {
            throw new SecurityException("A governed INSERT must list its target columns.");
        }

        var permit = _options.WritePermit ?? throw new SecurityException("A write permit is required for DML operations.");
        var resolved = new List<SqlIdentifier>(written.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in written)
        {
            var column = ResolveColumn(entry, id);
            if (!seen.Add(column.Name))
            {
                throw new SecurityException("A column is listed more than once.");
            }

            if (!ContainsColumn(permit.WritableColumns, column.Name))
            {
                throw new SecurityException("A column is not covered by a write grant.");
            }

            if (ContainsColumn(permit.WriteProtectedColumns, column.Name))
            {
                throw new SecurityException("A write-protected column must not be written.");
            }

            if (_options.RejectMaskedColumnsInDml && masked.Contains(column.Name) && !ContainsColumn(permit.WritableColumns, column.Name))
            {
                throw new SecurityException("A masked column must not be written.");
            }

            resolved.Add(new SqlIdentifier(column.Name, IsQuoted: true));
        }

        return new InsertColumns(resolved, written.Count);
    }

    private static QueryBody CheckInsertSource(InsertColumns columns, QueryBody source)
    {
        switch (source)
        {
            case ValuesQueryBody values:
                if (values.Rows.Count == 0)
                {
                    throw new SecurityException("An INSERT VALUES clause without rows cannot be verified.");
                }

                if (values.Rows.Any(r => r.Elements.Count != columns.OriginalCount))
                {
                    throw new SecurityException("The number of inserted values does not match the column list.");
                }

                return values;
            case QuerySpecification spec:
                if (spec.Projections.Count != columns.OriginalCount || spec.Projections.Any(p => p is not ColumnSelectItem))
                {
                    throw new SecurityException("An INSERT SELECT must project exactly its listed columns (no wildcard).");
                }

                return spec;
            case SetOperationQuery setOp:
                return setOp with
                {
                    Left = CheckInsertSource(columns, setOp.Left),
                    Right = CheckInsertSource(columns, setOp.Right)
                };
            default:
                throw new SecurityException("The INSERT source shape cannot be verified.");
        }
    }

    private IReadOnlyList<UpdateAssignment> SecureAssignments(
        TableCatalogEntry entry,
        IReadOnlyList<UpdateAssignment> assignments,
        ISet<string> masked,
        ICollection<string> targetNames)
    {
        var permit = _options.WritePermit ?? throw new SecurityException("A write permit is required for DML operations.");
        var typed = _typed;
        var policyColumns = _options.RejectPolicyColumnAssignment && typed.RowFilters.ShouldApplyPolicy(entry.Identity)
            ? typed.RowFilters.GetPredicate(entry.Identity).ReferencedColumns
            : System.Collections.Immutable.ImmutableHashSet<string>.Empty;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<UpdateAssignment>(assignments.Count);
        foreach (var assignment in assignments)
        {
            var column = ResolveColumn(entry, assignment.Column);
            if (!seen.Add(column.Name))
            {
                throw new SecurityException("A column is assigned more than once.");
            }

            if (!ContainsColumn(permit.WritableColumns, column.Name))
            {
                throw new SecurityException("A column is not covered by a write grant.");
            }

            if (ContainsColumn(permit.WriteProtectedColumns, column.Name))
            {
                throw new SecurityException("A write-protected column must not be written.");
            }

            if (_options.RejectMaskedColumnsInDml && masked.Contains(column.Name) && !ContainsColumn(permit.WritableColumns, column.Name))
            {
                throw new SecurityException("A masked column must not be written.");
            }

            if (policyColumns.Contains(column.Name.ToLowerInvariant()))
            {
                // an assignment to a policy column would move the row across the policy boundary.
                throw new SecurityException("A column referenced by the row policy must not be assigned.");
            }

            RejectMaskedReads(masked, targetNames, assignment.Value);
            var value = (Expression)WithScope(SecurityScope.DmlSource, () => Visit(assignment.Value));

            result.Add(new UpdateAssignment(new SqlIdentifier(column.Name, IsQuoted: true), value));
        }

        return result;
    }
}

