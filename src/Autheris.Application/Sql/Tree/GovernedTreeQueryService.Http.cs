namespace Autheris.Application.Sql.Tree;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class GovernedTreeQueryService
{
    private static readonly IReadOnlyDictionary<string, object?> EmptyHttpOperationArguments = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

    private static bool IsEqualityConjunction(TreeFilter filter) => filter switch
    {
        TreeAndFilter and => and.Items.All(IsEqualityConjunction),
        TreeComparison { Operator: TreeFilterOperator.Eq } => true,
        _ => false,
    };

    private async Task ValidateCrossSourceRelationsAsync(
        TreeQueryNode root,
        ResolvedTableAccess rootAccess,
        Dictionary<TableIdentifier, ResolvedTableAccess> resolved,
        IReadOnlyList<TreeRelationNode> crossSourceRelations,
        CancellationToken ct)
    {
        if (crossSourceRelations.Count == 0)
        {
            return;
        }

        if (_crossSourceResolver == null)
        {
            throw new GatewayInvalidQueryException("Relations across data sources are not supported in one query.");
        }

        if (!_options.IsCrossSourceEnabled)
        {
            throw new CrossSourceRelationException(
                CrossSourceRelationErrorCodes.CrossSourceRelationNotEnabled,
                "Cross-source relations are disabled by configuration.");
        }

        foreach (var cr in crossSourceRelations)
        {
            var childAccess = resolved[cr.Child.Table];
            Autheris.Application.Plugins.PluginTableDefinition.EnsureRelationFederated(_options.WebSql?.CrossSource, rootAccess.Metadata, childAccess.Metadata);

            // The resolver reads the target by join key only: a filter, an ordering or a nested relation on it would be dropped
            // silently and the result would be wrong, so they are refused. The equality conditions of an HTTP operation target
            // become operation arguments and stay supported.
            bool httpTarget = childAccess.Metadata.Table.DataSourceType is DataSourceType.HttpDeclarative or DataSourceType.HttpPlugin;
            if (cr.Child.OrderBy.Count > 0 || cr.Child.Relations.Count > 0 ||
                (cr.Child.Where is { } where && !(httpTarget && IsEqualityConjunction(where))))
            {
                throw new CrossSourceRelationException(
                    CrossSourceRelationErrorCodes.CrossSourceRelationArgumentNotSupported,
                    $"The relation '{cr.ResponseKey}' to '{cr.Child.Table}' crosses data sources and does not support where, orderBy or nested relations.");
            }

            foreach (var parentCol in cr.ParentColumns)
            {
                var col = rootAccess.Metadata.GetColumn(parentCol);
                if (col == null || rootAccess.Decision.GetEffectiveColumnAccess(col.ColumnName, rootAccess.Metadata) != ColumnAccessLevel.Clear)
                {
                    throw new CrossSourceRelationException(
                        CrossSourceRelationErrorCodes.RelationKeyMasked,
                        $"Parent join key column '{parentCol}' on table '{root.Table}' must have Clear access for cross-source relation resolution.");
                }
            }

            foreach (var childCol in cr.ChildColumns)
            {
                var col = childAccess.Metadata.GetColumn(childCol);
                if (col == null || childAccess.Decision.GetEffectiveColumnAccess(col.ColumnName, childAccess.Metadata) != ColumnAccessLevel.Clear)
                {
                    throw new CrossSourceRelationException(
                        CrossSourceRelationErrorCodes.RelationKeyMasked,
                        $"Target join key column '{childCol}' on table '{cr.Child.Table}' must have Clear access for cross-source relation resolution.");
                }
            }

            TableRelation? tableRel = null;
            if (_relationRepository != null)
            {
                var parentRels = await _relationRepository.GetRelationsForTableAsync(root.Table, ct).ConfigureAwait(false);
                tableRel = parentRels.FirstOrDefault(r =>
                    (r.ParentTableIdentifier.Equals(root.Table) && r.ChildTableIdentifier.Equals(cr.Child.Table) &&
                     r.JoinKeysParent.SequenceEqual(cr.ParentColumns) && r.JoinKeysChild.SequenceEqual(cr.ChildColumns)) ||
                    (r.ParentTableIdentifier.Equals(cr.Child.Table) && r.ChildTableIdentifier.Equals(root.Table) &&
                     r.JoinKeysParent.SequenceEqual(cr.ChildColumns) && r.JoinKeysChild.SequenceEqual(cr.ParentColumns)));

                if (tableRel == null)
                {
                    var childRels = await _relationRepository.GetRelationsForTableAsync(cr.Child.Table, ct).ConfigureAwait(false);
                    tableRel = childRels.FirstOrDefault(r =>
                        (r.ParentTableIdentifier.Equals(root.Table) && r.ChildTableIdentifier.Equals(cr.Child.Table) &&
                         r.JoinKeysParent.SequenceEqual(cr.ParentColumns) && r.JoinKeysChild.SequenceEqual(cr.ChildColumns)) ||
                        (r.ParentTableIdentifier.Equals(cr.Child.Table) && r.ChildTableIdentifier.Equals(root.Table) &&
                         r.JoinKeysParent.SequenceEqual(cr.ChildColumns) && r.JoinKeysChild.SequenceEqual(cr.ParentColumns)));
                }
            }

            if (tableRel != null && !tableRel.AllowCrossDataSource)
            {
                throw new CrossSourceRelationException(
                    CrossSourceRelationErrorCodes.CrossSourceRelationNotEnabled,
                    $"Relation '{tableRel.RelationName}' between '{root.Table}' and '{cr.Child.Table}' crosses data sources, but AllowCrossDataSource is false.");
            }
        }
    }

    private async Task ResolveAndStitchCrossSourceRelationsAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        ResolvedTableAccess rootAccess,
        Dictionary<TableIdentifier, ResolvedTableAccess> resolved,
        IReadOnlyList<TreeRelationNode> crossSourceRelations,
        JsonArray rootArray,
        int maxRows,
        List<CrossSourceListExecution> crossListExecs,
        CancellationToken ct)
    {
        if (crossSourceRelations.Count == 0 || rootArray.Count == 0)
        {
            return;
        }

        // The root read carries one probe row beyond the page (ExecutionLimit = Limit + 1) to tell whether more rows exist.
        var parentCap = root.ExecutionLimit is { } executionLimit ? Math.Max(maxRows, executionLimit) : maxRows;
        if (rootArray.Count > parentCap)
        {
            throw new RowLimitExceededException($"Cross-source parent row count of {rootArray.Count} exceeds the maximum allowed limit of {maxRows}.");
        }

        if (_crossSourceResolver == null)
        {
            throw new InvalidOperationException("ICrossSourceRelationResolver is not available for cross-source relation execution.");
        }

        var parentRowDicts = new List<IReadOnlyDictionary<string, object?>>(rootArray.Count);
        foreach (var item in rootArray)
        {
            if (item is JsonObject obj)
            {
                var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var (propName, propVal) in obj)
                {
                    dict[propName] = JsonNodeToObject(propVal);
                }
                parentRowDicts.Add(dict);
            }
            else
            {
                parentRowDicts.Add(new Dictionary<string, object?>());
            }
        }

        foreach (var cr in crossSourceRelations)
        {
            var childAccess = resolved[cr.Child.Table];
            TableRelation? relModel = null;
            if (_relationRepository != null)
            {
                var parentRels = await _relationRepository.GetRelationsForTableAsync(root.Table, ct).ConfigureAwait(false);
                relModel = parentRels.FirstOrDefault(r =>
                    r.ParentTableIdentifier.Equals(root.Table) && r.ChildTableIdentifier.Equals(cr.Child.Table) &&
                    r.JoinKeysParent.SequenceEqual(cr.ParentColumns) && r.JoinKeysChild.SequenceEqual(cr.ChildColumns));
                relModel ??= parentRels.FirstOrDefault(r =>
                    r.ParentTableIdentifier.Equals(cr.Child.Table) && r.ChildTableIdentifier.Equals(root.Table) &&
                    r.JoinKeysParent.SequenceEqual(cr.ChildColumns) && r.JoinKeysChild.SequenceEqual(cr.ParentColumns))?.Inverted();
            }

            relModel ??= new TableRelation
            {
                ParentTableIdentifier = root.Table,
                ChildTableIdentifier = cr.Child.Table,
                RelationName = cr.ResponseKey,
                JoinKeysParent = cr.ParentColumns,
                JoinKeysChild = cr.ChildColumns,
                Cardinality = cr.IsList ? RelationCardinality.OneToMany : RelationCardinality.ManyToOne,
                AllowCrossDataSource = true
            };

            if (!relModel.ParentTableIdentifier.Equals(root.Table) || !relModel.ChildTableIdentifier.Equals(cr.Child.Table))
            {
                throw new InvalidOperationException("The cross-source relation does not connect the parent table with the requested child table.");
            }

            var crossRequest = new CrossSourceRelationRequest(
                Relation: relModel,
                ParentRows: parentRowDicts,
                User: principal ?? rootAccess.Principal,
                SelectColumns: cr.Child.Columns.Count > 0 ? cr.Child.Columns : null,
                PerParentLimit: cr.Child.Limit,
                ParentDecision: rootAccess.Decision,
                OperationArguments: cr.Child.OperationArguments);

            var crossSw = System.Diagnostics.Stopwatch.StartNew();
            var crossResult = await _crossSourceResolver.ResolveRelationAsync(crossRequest, ct).ConfigureAwait(false);
            crossSw.Stop();
            if (cr.IsList)
            {
                crossListExecs.Add(new CrossSourceListExecution([cr.ResponseKey], crossSw.Elapsed, cr.Child.ExecutionLimit ?? cr.Child.Limit));
            }

            for (int i = 0; i < rootArray.Count; i++)
            {
                if (rootArray[i] is not JsonObject parentObj)
                {
                    continue;
                }

                if (cr.IsList)
                {
                    var childArray = new JsonArray();
                    if (crossResult.OneToManyByParentIndex != null && i < crossResult.OneToManyByParentIndex.Count)
                    {
                        foreach (var childRow in crossResult.OneToManyByParentIndex[i])
                        {
                            var childObj = new JsonObject();
                            foreach (var (k, v) in childRow)
                            {
                                childObj[k] = ToJsonNode(v);
                            }
                            childArray.Add(childObj);
                        }
                    }
                    parentObj[cr.ResponseKey] = childArray;
                }
                else
                {
                    var singleChild = crossResult.ManyToOneByParentIndex != null && i < crossResult.ManyToOneByParentIndex.Count
                        ? crossResult.ManyToOneByParentIndex[i]
                        : null;
                    if (singleChild == null)
                    {
                        parentObj[cr.ResponseKey] = null;
                    }
                    else
                    {
                        var childObj = new JsonObject();
                        foreach (var (k, v) in singleChild)
                        {
                            childObj[k] = ToJsonNode(v);
                        }
                        parentObj[cr.ResponseKey] = childObj;
                    }
                }
            }

            var auditEntry = GovernedQueryStages.BuildEntry(
                AuditEventTypes.CrossSourceRelationResolved,
                rootAccess.UserSid,
                target: cr.Child.Table.ToString(),
                allowed: true,
                details: new Dictionary<string, object?>
                {
                    ["parent_table"] = root.Table.ToString(),
                    ["child_table"] = cr.Child.Table.ToString(),
                    ["parent_source"] = rootAccess.Metadata.Table.SourceName,
                    ["child_source"] = childAccess.Metadata.Table.SourceName,
                    ["relation"] = cr.ResponseKey,
                    ["rows_stitched"] = crossResult.TargetRowsMaterialized,
                    ["batches"] = crossResult.BatchesExecuted
                });
            await GovernedQueryStages.WriteAsync(_auditWriter, auditEntry, AuditTier.BestEffort, ct).ConfigureAwait(false);
        }
    }

    private async Task<JsonDocument> ExecuteHttpRootAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        ResolvedTableAccess rootAccess,
        Dictionary<TableIdentifier, ResolvedTableAccess> resolved,
        IReadOnlyDictionary<string, string[]>? requestHeaders,
        OperationMemo memo,
        int maxRows,
        ITreeExecutionObserver? observer,
        CancellationToken ct)
    {
        var metadata = rootAccess.Metadata;
        var decision = rootAccess.Decision;

        Autheris.Application.Policy.Enforcement.InMemoryDecisionApplier.EnsureEnforceable(decision);
        ValidateHttpRootQuery(root, metadata, decision);

        if (root.Relations.Count > 0)
        {
            await ValidateCrossSourceRelationsAsync(root, rootAccess, resolved, root.Relations, ct).ConfigureAwait(false);
        }

        var executionService = _executionService
            ?? throw new GatewayNotImplementedException($"No execution service is configured for data source type '{metadata.DataSourceType}'.");

        var requestedFieldSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var projectedColumns = new List<string>(root.Columns.Count);
        foreach (var requestedCol in root.Columns)
        {
            var colName = metadata.GetColumn(requestedCol?.Trim() ?? string.Empty)?.ColumnName;
            if (colName != null && decision.GetEffectiveColumnAccess(colName, metadata) != ColumnAccessLevel.Deny)
            {
                if (!projectedColumns.Contains(colName, StringComparer.OrdinalIgnoreCase))
                {
                    projectedColumns.Add(colName);
                }

                requestedFieldSet.Add(colName);
            }
        }

        if (root.Where != null)
        {
            CollectWhereColumns(root.Where, requestedFieldSet);
        }

        foreach (var order in root.OrderBy)
        {
            var colName = metadata.GetColumn(order.Column?.Trim() ?? string.Empty)?.ColumnName ?? order.Column;
            if (!string.IsNullOrWhiteSpace(colName))
            {
                requestedFieldSet.Add(colName);
            }
        }

        foreach (var rel in root.Relations)
        {
            foreach (var pCol in rel.ParentColumns)
            {
                requestedFieldSet.Add(pCol);
            }
        }

        var requiredJoinParentCols = root.Relations.SelectMany(static r => r.ParentColumns).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        using var lease = await AcquireReadSlotAsync(memo, rootAccess, ct).ConfigureAwait(false);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var rawRows = await executionService.ExecuteDeclarativeHttpReadAsync(
            metadata,
            principal ?? rootAccess.Principal,
            decision,
            root.OperationArguments ?? EmptyHttpOperationArguments,
            requestedFieldSet.ToList(),
            requestHeaders,
            ct).ConfigureAwait(false);
        sw.Stop();

        var enrichedRows = EnrichOmittedOperationColumns(rawRows, root.OperationArguments, metadata, decision);
        var policyFiltered = Autheris.Application.Policy.Enforcement.InMemoryDecisionApplier.FilterRows(enrichedRows, decision, metadata);
        var whereFiltered = root.Where is null
            ? policyFiltered
            : policyFiltered.Where(r => EvaluateTreeFilter(r, root.Where, metadata)).ToList();

        var ordered = ApplyHttpOrdering(whereFiltered, root.OrderBy, metadata);
        var paged = ordered.Skip(Math.Max(0, root.Offset)).Take(Math.Max(0, root.Limit)).ToList();

        var rootArray = new JsonArray();
        foreach (var row in paged)
        {
            var rowObj = new JsonObject();
            foreach (var colName in projectedColumns)
            {
                row.TryGetValue(colName, out var val);
                val = Autheris.Application.Policy.Enforcement.InMemoryDecisionApplier.MaskValueIfRequired(
                    colName,
                    val,
                    decision,
                    metadata,
                    _maskingProvider,
                    _options.DataMasking?.HmacKeyId);

                rowObj[colName] = ToJsonNode(val);
            }

            foreach (var joinCol in requiredJoinParentCols)
            {
                if (!projectedColumns.Contains(joinCol, StringComparer.OrdinalIgnoreCase))
                {
                    row.TryGetValue(joinCol, out var joinVal);
                    rowObj[joinCol] = ToJsonNode(joinVal);
                }
            }

            rootArray.Add(rowObj);
        }

        RecordTreeUsage(rootAccess, Autheris.Application.Usage.UsageOutcome.Allow, paged.Count, true, default);

        var crossListExecs = new List<CrossSourceListExecution>();
        if (root.Relations.Count > 0)
        {
            await ResolveAndStitchCrossSourceRelationsAsync(
                principal, root, rootAccess, resolved, root.Relations, rootArray, maxRows, crossListExecs, ct).ConfigureAwait(false);
        }

        using var stream = new MemoryStream();
        await using (var writer = new Utf8JsonWriter(stream))
        {
            rootArray.WriteTo(writer);
        }

        stream.Position = 0;
        observer?.OnReport(new TreeExecutionReport(sw.Elapsed, paged.Count, [], crossListExecs));
        return JsonDocument.Parse(stream);
    }

    private static void ValidateHttpRootQuery(TreeQueryNode root, TableMetadata metadata, TableAccessDecision decision)
    {
        var effectiveLimit = root.ExecutionLimit ?? root.Limit;
        if (effectiveLimit < 0 || effectiveLimit > TreeSqlCompiler.MaxLimit)
        {
            throw new GatewayInvalidQueryException($"The page size must be between 0 and {TreeSqlCompiler.MaxLimit}.");
        }

        foreach (var requested in root.Columns)
        {
            var colName = metadata.GetColumn(requested?.Trim() ?? string.Empty)?.ColumnName;
            if (colName == null || decision.GetEffectiveColumnAccess(colName, metadata) == ColumnAccessLevel.Deny)
            {
                throw new GatewayInvalidQueryException("The requested column does not exist or is not accessible.", "INVALID_QUERY");
            }
        }

        if (root.Where != null)
        {
            ValidateFilterColumns(root.Where, metadata, decision);
        }

        foreach (var order in root.OrderBy)
        {
            RequireClearColumnForFilterOrOrder(order.Column, metadata, decision);
        }
    }

    private static void ValidateFilterColumns(TreeFilter filter, TableMetadata metadata, TableAccessDecision decision)
    {
        switch (filter)
        {
            case TreeAndFilter andFilter:
                foreach (var item in andFilter.Items) ValidateFilterColumns(item, metadata, decision);
                break;
            case TreeOrFilter orFilter:
                foreach (var item in orFilter.Items) ValidateFilterColumns(item, metadata, decision);
                break;
            case TreeNotFilter notFilter:
                ValidateFilterColumns(notFilter.Item, metadata, decision);
                break;
            case TreeComparison comp:
                RequireClearColumnForFilterOrOrder(comp.Column, metadata, decision);
                break;
        }
    }

    private static void RequireClearColumnForFilterOrOrder(string requested, TableMetadata metadata, TableAccessDecision decision)
    {
        var colName = metadata.GetColumn(requested?.Trim() ?? string.Empty)?.ColumnName;
        if (colName == null)
        {
            throw new GatewayInvalidQueryException("The property cannot be used for filtering, sorting or joining.", "INVALID_QUERY");
        }

        var access = decision.GetEffectiveColumnAccess(colName, metadata);
        if (access == ColumnAccessLevel.Mask)
        {
            throw new FilterOnMaskedColumnException(colName);
        }

        if (access != ColumnAccessLevel.Clear)
        {
            throw new GatewayInvalidQueryException("The property cannot be used for filtering, sorting or joining.", "INVALID_QUERY");
        }
    }

    private static void CollectWhereColumns(TreeFilter filter, HashSet<string> cols)
    {
        switch (filter)
        {
            case TreeAndFilter andFilter:
                foreach (var item in andFilter.Items) CollectWhereColumns(item, cols);
                break;
            case TreeOrFilter orFilter:
                foreach (var item in orFilter.Items) CollectWhereColumns(item, cols);
                break;
            case TreeNotFilter notFilter:
                CollectWhereColumns(notFilter.Item, cols);
                break;
            case TreeComparison comp when !string.IsNullOrWhiteSpace(comp.Column):
                cols.Add(comp.Column);
                break;
        }
    }

    private static List<IReadOnlyDictionary<string, object?>> EnrichOmittedOperationColumns(
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        IReadOnlyDictionary<string, object?>? operationArgs,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        if (rows.Count == 0 || operationArgs is null || operationArgs.Count == 0)
        {
            return rows as List<IReadOnlyDictionary<string, object?>> ?? rows.ToList();
        }

        var clearArgColumns = new List<(string ColumnName, object? Value)>();
        foreach (var (argName, argValue) in operationArgs)
        {
            if (argValue is null)
            {
                continue;
            }

            var col = metadata.GetColumn(argName);
            if (col != null && decision.GetEffectiveColumnAccess(col.ColumnName, metadata) == ColumnAccessLevel.Clear)
            {
                clearArgColumns.Add((col.ColumnName, argValue));
            }
        }

        if (clearArgColumns.Count == 0)
        {
            return rows as List<IReadOnlyDictionary<string, object?>> ?? rows.ToList();
        }

        var result = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            Dictionary<string, object?>? copy = null;
            foreach (var (colName, value) in clearArgColumns)
            {
                if (!HasKeyIgnoreCase(row, colName))
                {
                    copy ??= new Dictionary<string, object?>(row, StringComparer.OrdinalIgnoreCase);
                    copy[colName] = value;
                }
            }

            result.Add(copy ?? row);
        }

        return result;
    }

    private static bool HasKeyIgnoreCase(IReadOnlyDictionary<string, object?> row, string name)
    {
        if (row.ContainsKey(name))
        {
            return true;
        }

        foreach (var key in row.Keys)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool EvaluateTreeFilter(IReadOnlyDictionary<string, object?> row, TreeFilter filter, TableMetadata metadata) =>
        EvaluateTreeFilterNullable(row, filter, metadata) == true;

    private static bool? EvaluateTreeFilterNullable(IReadOnlyDictionary<string, object?> row, TreeFilter filter, TableMetadata metadata)
    {
        switch (filter)
        {
            case TreeAndFilter andFilter:
            {
                bool hasUnknown = false;
                foreach (var item in andFilter.Items)
                {
                    var outcome = EvaluateTreeFilterNullable(row, item, metadata);
                    if (outcome == false) return false;
                    if (outcome is null) hasUnknown = true;
                }
                return hasUnknown ? null : true;
            }
            case TreeOrFilter orFilter:
            {
                bool hasUnknown = false;
                foreach (var item in orFilter.Items)
                {
                    var outcome = EvaluateTreeFilterNullable(row, item, metadata);
                    if (outcome == true) return true;
                    if (outcome is null) hasUnknown = true;
                }
                return hasUnknown ? null : false;
            }
            case TreeNotFilter notFilter:
                return EvaluateTreeFilterNullable(row, notFilter.Item, metadata) switch
                {
                    true => false,
                    false => true,
                    null => null
                };
            case TreeComparison comp:
                return EvaluateComparison(row, comp, metadata);
            default:
                return false;
        }
    }

    private static bool? EvaluateComparison(IReadOnlyDictionary<string, object?> row, TreeComparison comp, TableMetadata metadata)
    {
        var canonical = metadata.GetColumn(comp.Column)?.ColumnName ?? comp.Column;
        object? rowVal = null;
        foreach (var (k, v) in row)
        {
            if (string.Equals(k, canonical, StringComparison.OrdinalIgnoreCase))
            {
                rowVal = v is DBNull ? null : v;
                break;
            }
        }

        if (comp.Operator == TreeFilterOperator.IsNull)
        {
            bool expectNull = comp.Value is true;
            return expectNull ? rowVal is null : rowVal is not null;
        }

        if (comp.Value is null)
        {
            if (comp.BindNullOperand)
            {
                return null;
            }

            return comp.Operator switch
            {
                TreeFilterOperator.Eq => rowVal is null,
                TreeFilterOperator.Neq => rowVal is not null,
                _ => null
            };
        }

        if (rowVal is null)
        {
            return null;
        }

        if (comp.Operator is TreeFilterOperator.In or TreeFilterOperator.NotIn)
        {
            if (comp.Value is not System.Collections.IEnumerable list || comp.Value is string)
            {
                return false;
            }

            bool matched = false;
            foreach (var item in list)
            {
                if (item is not null && CompareScalarValues(rowVal, item) == 0)
                {
                    matched = true;
                    break;
                }
            }

            return comp.Operator == TreeFilterOperator.In ? matched : !matched;
        }

        if (comp.Operator is TreeFilterOperator.Contains or TreeFilterOperator.StartsWith or TreeFilterOperator.EndsWith)
        {
            var leftStr = Convert.ToString(rowVal, CultureInfo.InvariantCulture) ?? string.Empty;
            var rightStr = Convert.ToString(comp.Value, CultureInfo.InvariantCulture) ?? string.Empty;
            var cmpMode = comp.CaseInsensitive ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return comp.Operator switch
            {
                TreeFilterOperator.Contains => leftStr.Contains(rightStr, cmpMode),
                TreeFilterOperator.StartsWith => leftStr.StartsWith(rightStr, cmpMode),
                TreeFilterOperator.EndsWith => leftStr.EndsWith(rightStr, cmpMode),
                _ => false
            };
        }

        var cmp = CompareScalarValues(rowVal, comp.Value);
        if (cmp is null)
        {
            return comp.Operator == TreeFilterOperator.Neq;
        }

        return comp.Operator switch
        {
            TreeFilterOperator.Eq => cmp == 0,
            TreeFilterOperator.Neq => cmp != 0,
            TreeFilterOperator.Gt => cmp > 0,
            TreeFilterOperator.Gte => cmp >= 0,
            TreeFilterOperator.Lt => cmp < 0,
            TreeFilterOperator.Lte => cmp <= 0,
            _ => false
        };
    }

    private static int? CompareScalarValues(object? left, object? right)
    {
        if (left is null && right is null) return 0;
        if (left is null) return -1;
        if (right is null) return 1;

        if (TryAsDecimal(left, out var ld) && TryAsDecimal(right, out var rd))
        {
            return ld.CompareTo(rd);
        }

        if (TryAsDouble(left, out var ldbl) && TryAsDouble(right, out var rdbl))
        {
            return ldbl.CompareTo(rdbl);
        }

        if (left is bool lb && right is bool rb)
        {
            return lb.CompareTo(rb);
        }

        if (TryAsDateTimeOffset(left, out var ldt) && TryAsDateTimeOffset(right, out var rdt))
        {
            return ldt.CompareTo(rdt);
        }

        return string.Compare(
            Convert.ToString(left, CultureInfo.InvariantCulture),
            Convert.ToString(right, CultureInfo.InvariantCulture),
            StringComparison.Ordinal);
    }

    private static bool TryAsDecimal(object value, out decimal result)
    {
        switch (value)
        {
            case decimal d: result = d; return true;
            case sbyte or byte or short or ushort or int or uint or long or ulong:
                result = Convert.ToDecimal(value, CultureInfo.InvariantCulture);
                return true;
            default:
                result = 0m;
                return false;
        }
    }

    private static bool TryAsDouble(object value, out double result)
    {
        switch (value)
        {
            case double d: result = d; return true;
            case float f: result = f; return true;
            case decimal or sbyte or byte or short or ushort or int or uint or long or ulong:
                result = Convert.ToDouble(value, CultureInfo.InvariantCulture);
                return true;
            default:
                result = 0d;
                return false;
        }
    }

    private static bool TryAsDateTimeOffset(object value, out DateTimeOffset result)
    {
        switch (value)
        {
            case DateTimeOffset dto: result = dto; return true;
            case DateTime dt: result = new DateTimeOffset(dt); return true;
            case DateOnly d: result = new DateTimeOffset(d.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero); return true;
            case string s when DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out result):
                return true;
            default:
                result = default;
                return false;
        }
    }

    private static List<IReadOnlyDictionary<string, object?>> ApplyHttpOrdering(
        List<IReadOnlyDictionary<string, object?>> rows,
        IReadOnlyList<TreeOrder> orderBy,
        TableMetadata metadata)
    {
        if (rows.Count <= 1 || orderBy.Count == 0)
        {
            return rows;
        }

        var copy = new List<IReadOnlyDictionary<string, object?>>(rows);
        copy.Sort((a, b) =>
        {
            foreach (var ord in orderBy)
            {
                var canonical = metadata.GetColumn(ord.Column)?.ColumnName ?? ord.Column;
                a.TryGetValue(canonical, out var av);
                b.TryGetValue(canonical, out var bv);
                int cmp = CompareScalarValues(av, bv) ?? 0;
                if (cmp != 0)
                {
                    return ord.Descending ? -cmp : cmp;
                }
            }
            return 0;
        });

        return copy;
    }

    private static object? JsonNodeToObject(JsonNode? node)
    {
        if (node == null) return null;
        if (node is JsonValue val)
        {
            if (val.TryGetValue<long>(out var l)) return l;
            if (val.TryGetValue<double>(out var d)) return d;
            if (val.TryGetValue<bool>(out var b)) return b;
            if (val.TryGetValue<string>(out var s)) return s;
            return val.ToString();
        }
        return node;
    }

    private static JsonNode? ToJsonNode(object? value) => value switch
    {
        null or DBNull => null,
        string s => JsonValue.Create(s),
        bool b => JsonValue.Create(b),
        int i => JsonValue.Create(i),
        long l => JsonValue.Create(l),
        double d => JsonValue.Create(d),
        float f => JsonValue.Create(f),
        decimal m => JsonValue.Create(m),
        DateTime dt => JsonValue.Create(dt.ToString("O", CultureInfo.InvariantCulture)),
        DateTimeOffset dto => JsonValue.Create(dto.ToString("O", CultureInfo.InvariantCulture)),
        _ => JsonValue.Create(Convert.ToString(value, CultureInfo.InvariantCulture))
    };
}
