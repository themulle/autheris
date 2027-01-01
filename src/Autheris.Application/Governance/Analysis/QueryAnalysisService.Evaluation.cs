namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

public sealed partial class QueryAnalysisService
{
    private async Task EvaluateTableAndColumnsAsync(
        string rawDatasetName,
        IReadOnlyList<string> requestedColumns,
        IReadOnlyList<string> filterColumns,
        HashSet<string> providedFilterColumns,
        string queryName,
        ClaimsPrincipal effectivePrincipal,
        Sid effectiveSid,
        bool isAdmin,
        AnalysisScopeContext scopeContext,
        IReadOnlyList<Consent> activeConsents,
        IReadOnlyList<FieldSunsettingRule> sunsetRules,
        Dictionary<string, TableMetadata> tableLookup,
        bool selectAllColumns,
        SingleQueryAnalysisOutcome outcome,
        CancellationToken ct,
        IReadOnlyList<string>? extraValidationColumns = null)
    {
        if (!tableLookup.TryGetValue(rawDatasetName, out var table) ||
            !Autheris.Application.Catalog.CatalogTargetEligibility.IsEligibleTarget(table, allowDiscoveryHidden: true))
        {
            outcome.Diagnostics.Add(UnknownDatasetDiagnostic(rawDatasetName, queryName));
            return;
        }

        var canonicalDataset = FormatDatasetId(table.Identifier);
        var access = await ResolveTableAccessAsync(table, effectiveSid, isAdmin, scopeContext, activeConsents, ct).ConfigureAwait(false);

        // Name resolution already drops tables hidden from the principal; should one reach this point it gets the unknown answer, byte for byte.
        if (table.Table.DiscoveryHidden && !access.IsVisible)
        {
            outcome.Diagnostics.Add(UnknownDatasetDiagnostic(rawDatasetName, queryName));
            return;
        }

        if (!access.IsAllowed && !access.HasGrant)
        {
            outcome.MissingConsents.Add(new RequestableConsentItem(
                Dataset: canonicalDataset,
                Column: null,
                RequestedLevel: "READ",
                SuggestedPurpose: $"Read access to dataset '{canonicalDataset}' required by query '{queryName}'."));

            // Table-level stop, independent of the catalog visibility value: without read access, ownership or administrator class the
            // column stage (select * expansion, OutputColumns, UnknownColumn, column-level requests) would disclose which columns exist.
            if (!access.KnowsCatalog)
            {
                scopeContext.TableDecisions[table.Identifier] = TableAccessDecision.Denied(table.Identifier, "Missing read grant.");
                return;
            }
        }
        else if (!access.IsAllowed)
        {
            // A grant exists, but the execution refuses the table all the same (explicit deny, purpose, unresolved groups, ...).
            outcome.Diagnostics.Add(new QueryValidationDiagnostic(
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied,
                TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied),
                QueryName: queryName,
                BlocksExecution: true));
        }

        if (!string.IsNullOrWhiteSpace(table.Table.RlsExpression) || access.HasRowFilter)
        {
            outcome.HasRowFilters = true;
        }

        await EvaluateMandatoryVirtualFiltersAsync(
            table,
            canonicalDataset,
            providedFilterColumns,
            effectivePrincipal,
            effectiveSid,
            isAdmin,
            outcome,
            ct).ConfigureAwait(false);

        scopeContext.TableDecisions[table.Identifier] = access.IsAllowed
            ? TableAccessDecision.Allowed(
                table.Identifier,
                access.Levels,
                hasUnconstrainedColumnAllow: table.Columns.All(c => access.LevelOf(c) == ColumnAccessLevel.Clear))
            : TableAccessDecision.Denied(table.Identifier, "Access resolution denied or failed.");

        var emittedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (selectAllColumns)
        {
            foreach (var catalogCol in table.Columns)
            {
                var accessLevel = access.LevelOf(catalogCol);
                if (access.Hides(accessLevel))
                {
                    continue;
                }

                AddVisibleOutputColumn(
                    table.Identifier,
                    canonicalDataset,
                    queryName,
                    catalogCol,
                    accessLevel,
                    access.IsAllowed,
                    sunsetRules,
                    outcome,
                    emittedColumns);
            }
        }

        foreach (var colName in requestedColumns)
        {
            var catalogCol = table.Columns.FirstOrDefault(c =>
                string.Equals(c.ColumnName, colName, StringComparison.OrdinalIgnoreCase));

            var accessLevel = catalogCol is null
                ? ColumnAccessLevel.Deny
                : access.LevelOf(catalogCol);

            // Denied columns are treated identically to nonexistent columns: raw caller casing, no type, no access level, no hints.
            if (catalogCol == null || access.Hides(accessLevel))
            {
                outcome.Diagnostics.Add(new QueryValidationDiagnostic(
                    QueryDiagnosticCodes.UnknownColumn,
                    $"Column '{colName}' does not exist on dataset '{canonicalDataset}'.",
                    QueryName: queryName,
                    Dataset: canonicalDataset,
                    Column: colName));
                continue;
            }

            AddVisibleOutputColumn(
                table.Identifier,
                canonicalDataset,
                queryName,
                catalogCol,
                accessLevel,
                access.IsAllowed,
                sunsetRules,
                outcome,
                emittedColumns);
        }

        if (extraValidationColumns is { Count: > 0 })
        {
            foreach (var colName in extraValidationColumns)
            {
                var catalogCol = table.Columns.FirstOrDefault(c =>
                    string.Equals(c.ColumnName, colName, StringComparison.OrdinalIgnoreCase));

                var accessLevel = catalogCol is null
                    ? ColumnAccessLevel.Deny
                    : access.LevelOf(catalogCol);

                if (catalogCol == null || access.Hides(accessLevel))
                {
                    outcome.Diagnostics.Add(new QueryValidationDiagnostic(
                        QueryDiagnosticCodes.UnknownColumn,
                        $"Column '{colName}' does not exist on dataset '{canonicalDataset}'.",
                        QueryName: queryName,
                        Dataset: canonicalDataset,
                        Column: colName));
                }
            }
        }

        foreach (var filterColName in filterColumns.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var catalogCol = table.Columns.FirstOrDefault(c =>
                string.Equals(c.ColumnName, filterColName, StringComparison.OrdinalIgnoreCase));

            var filterAccess = catalogCol is null
                ? ColumnAccessLevel.Deny
                : access.LevelOf(catalogCol);

            if (catalogCol == null || access.Hides(filterAccess))
            {
                if (IsVirtualFilterParameter(table, canonicalDataset, filterColName))
                {
                    continue;
                }

                outcome.Diagnostics.Add(new QueryValidationDiagnostic(
                    QueryDiagnosticCodes.UnknownColumn,
                    $"Filter/join column '{filterColName}' does not exist on dataset '{canonicalDataset}'.",
                    QueryName: queryName,
                    Dataset: canonicalDataset,
                    Column: filterColName));
                continue;
            }

            if (access.IsAllowed && filterAccess != ColumnAccessLevel.Clear)
            {
                outcome.Diagnostics.Add(new QueryValidationDiagnostic(
                    QueryDiagnosticCodes.MaskedColumnInFilter,
                    $"Column '{canonicalDataset}.{catalogCol.ColumnName}' is masked for the target principal and cannot be used in a WHERE or JOIN predicate without cleartext consent.",
                    QueryName: queryName,
                    Dataset: canonicalDataset,
                    Column: catalogCol.ColumnName));

                outcome.MissingConsents.Add(new RequestableConsentItem(
                    Dataset: canonicalDataset,
                    Column: catalogCol.ColumnName,
                    RequestedLevel: "READ_CLEARTEXT",
                    SuggestedPurpose: $"Cleartext filter/join access on '{canonicalDataset}.{catalogCol.ColumnName}' required by query '{queryName}'."));
            }

            CheckDeprecatedField(table.Identifier, canonicalDataset, catalogCol, sunsetRules, outcome.DeprecatedFields);
        }
    }

    private static void AddVisibleOutputColumn(
        TableIdentifier tableId,
        string canonicalDataset,
        string queryName,
        TableColumn catalogCol,
        ColumnAccessLevel accessLevel,
        bool tableReadable,
        IReadOnlyList<FieldSunsettingRule> sunsetRules,
        SingleQueryAnalysisOutcome outcome,
        HashSet<string> emittedColumns)
    {
        if (!emittedColumns.Add(catalogCol.ColumnName))
        {
            return;
        }

        outcome.OutputColumns.Add(new AnalyzedOutputColumn(
            Dataset: canonicalDataset,
            Column: catalogCol.ColumnName,
            DataType: catalogCol.DataType,
            EffectiveAccessLevel: accessLevel));

        // Without read access to the table the READ request already covers the column.
        if (tableReadable && accessLevel != ColumnAccessLevel.Clear)
        {
            outcome.MissingConsents.Add(new RequestableConsentItem(
                Dataset: canonicalDataset,
                Column: catalogCol.ColumnName,
                RequestedLevel: "READ_CLEARTEXT",
                SuggestedPurpose: $"Unmasked cleartext access to column '{canonicalDataset}.{catalogCol.ColumnName}' for query '{queryName}'."));
        }

        CheckDeprecatedField(tableId, canonicalDataset, catalogCol, sunsetRules, outcome.DeprecatedFields);
    }

    /// <summary>The one answer for a dataset name the caller cannot use: a name that does not exist and a dataset hidden from the caller alike.</summary>
    private static QueryValidationDiagnostic UnknownDatasetDiagnostic(string rawDatasetName, string queryName) =>
        new(
            QueryDiagnosticCodes.UnknownTable,
            $"Dataset '{rawDatasetName}' does not exist in the catalog.",
            QueryName: queryName,
            Dataset: rawDatasetName);

    private async Task<HashSet<string>?> ResolveVisibleColumnSetAsync(
        TableMetadata table,
        Sid effectiveSid,
        bool isAdmin,
        AnalysisScopeContext scopeContext,
        IReadOnlyList<Consent> activeConsents,
        CancellationToken ct)
    {
        var access = await ResolveTableAccessAsync(table, effectiveSid, isAdmin, scopeContext, activeConsents, ct).ConfigureAwait(false);
        return access.IsAllowed || access.KnowsCatalog
            ? table.Columns.Where(c => !access.Hides(access.LevelOf(c))).Select(static c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null;
    }

    private async Task EvaluateMandatoryVirtualFiltersAsync(
        TableMetadata table,
        string canonicalDataset,
        HashSet<string> providedFilterColumns,
        ClaimsPrincipal effectivePrincipal,
        Sid effectiveSid,
        bool isAdmin,
        SingleQueryAnalysisOutcome outcome,
        CancellationToken ct)
    {
        IReadOnlyList<string>? requiredFilterCols = null;

        if (!_analysisOptions.MandatoryVirtualFilters.TryGetValue(canonicalDataset, out requiredFilterCols) &&
            !_analysisOptions.MandatoryVirtualFilters.TryGetValue($"{table.Identifier.Schema}.{table.Identifier.TableName}", out requiredFilterCols))
        {
            _analysisOptions.MandatoryVirtualFilters.TryGetValue(table.Identifier.TableName, out requiredFilterCols);
        }

        if (requiredFilterCols is { Count: > 0 })
        {
            outcome.HasMandatoryVirtualFilters = true;
            if (!isAdmin && requiredFilterCols.Any(req => !providedFilterColumns.Contains(req)))
            {
                outcome.IsBlockedByMandatoryFilter = true;
            }
        }

        if (_accessProfileRepository != null)
        {
            var profiles = await _accessProfileRepository.GetProfilesForSubjectAsync(effectiveSid.Value, ct).ConfigureAwait(false);
            if (profiles.Count > 0)
            {
                outcome.HasMandatoryVirtualFilters = true;
            }
        }
    }

    private bool IsVirtualFilterParameter(TableMetadata table, string canonicalDataset, string filterColName)
    {
        if (_analysisOptions.MandatoryVirtualFilters.TryGetValue(canonicalDataset, out var cols1) &&
            cols1.Contains(filterColName, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        if (_analysisOptions.MandatoryVirtualFilters.TryGetValue($"{table.Identifier.Schema}.{table.Identifier.TableName}", out var cols2) &&
            cols2.Contains(filterColName, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        if (_analysisOptions.MandatoryVirtualFilters.TryGetValue(table.Identifier.TableName, out var cols3) &&
            cols3.Contains(filterColName, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static void CheckDeprecatedField(
        TableIdentifier tableId,
        string canonicalDataset,
        TableColumn column,
        IReadOnlyList<FieldSunsettingRule> sunsetRules,
        List<DeprecatedFieldReference> deprecatedFields)
    {
        var dep = Autheris.Application.Mcp.Services.McpDatasetCatalog.ResolveFieldDeprecation(tableId, column, sunsetRules);
        if (dep != null)
        {
            deprecatedFields.Add(new DeprecatedFieldReference(
                Dataset: canonicalDataset,
                Column: column.ColumnName,
                DeprecatedSince: dep.DeprecatedSince,
                SunsetDate: dep.SunsetDate,
                ReplacementField: dep.ReplacementField,
                Reason: dep.Reason));
        }
    }

    private static void MergeOutcome(
        SingleQueryAnalysisOutcome source,
        List<QueryValidationDiagnostic> diagnostics,
        List<AnalyzedOutputColumn> outputColumns,
        HashSet<string> outputColumnKeys,
        List<DeprecatedFieldReference> deprecatedFields,
        HashSet<string> deprecatedKeys,
        List<RequestableConsentItem> missingConsents,
        HashSet<string> missingConsentKeys,
        Dictionary<string, int> rootFieldCosts,
        ref bool hasRowFilters,
        ref bool hasMandatoryVirtualFilters,
        ref bool isBlockedByMandatoryFilter,
        ref int totalEstimatedCost,
        ref int? totalEstimatedRows,
        List<AnalyzedFederatedTable>? federatedTables = null,
        List<AnalyzedKeySetPushdown>? keySetPushdowns = null,
        List<AnalyzedSubtree>? plannedSubtrees = null,
        List<CoLocatedGroupPlan>? coLocatedGroups = null,
        List<Autheris.Domain.Model.WebSqlIndexHint>? indexHints = null)
    {
        diagnostics.AddRange(source.Diagnostics);

        if (indexHints != null && source.IndexHints.Count > 0)
        {
            foreach (var hint in source.IndexHints)
            {
                if (!indexHints.Contains(hint))
                {
                    indexHints.Add(hint);
                }
            }
        }

        if (federatedTables != null && source.FederatedTables.Count > 0)
        {
            federatedTables.AddRange(source.FederatedTables);
        }

        if (keySetPushdowns != null && source.KeySetPushdowns.Count > 0)
        {
            keySetPushdowns.AddRange(source.KeySetPushdowns);
        }

        if (plannedSubtrees != null && source.Subtrees.Count > 0)
        {
            plannedSubtrees.AddRange(source.Subtrees);
        }

        if (coLocatedGroups != null && source.CoLocatedGroups.Count > 0)
        {
            coLocatedGroups.AddRange(source.CoLocatedGroups);
        }

        foreach (var (field, cost) in source.RootFieldCosts)
        {
            rootFieldCosts[field] = rootFieldCosts.TryGetValue(field, out var existing)
                ? (int)Math.Min((long)int.MaxValue, (long)existing + cost)
                : cost;
        }

        foreach (var col in source.OutputColumns)
        {
            var key = $"{col.Dataset}.{col.Column}";
            if (outputColumnKeys.Add(key))
            {
                outputColumns.Add(col);
            }
        }

        foreach (var dep in source.DeprecatedFields)
        {
            var key = $"{dep.Dataset}.{dep.Column}";
            if (deprecatedKeys.Add(key))
            {
                deprecatedFields.Add(dep);
            }
        }

        foreach (var mc in source.MissingConsents)
        {
            var key = $"{mc.Dataset}:{mc.Column ?? "*"}:{mc.RequestedLevel}";
            if (missingConsentKeys.Add(key))
            {
                missingConsents.Add(mc);
            }
            else if (mc.IsRequired && missingConsents.FindIndex(m => !m.IsRequired && m with { IsRequired = true, SuggestedPurpose = mc.SuggestedPurpose } == mc) is var known and >= 0)
            {
                // One statement executes without the grant, another one does not.
                missingConsents[known] = mc;
            }
        }

        if (source.HasRowFilters) hasRowFilters = true;
        if (source.HasMandatoryVirtualFilters) hasMandatoryVirtualFilters = true;
        if (source.IsBlockedByMandatoryFilter) isBlockedByMandatoryFilter = true;
        totalEstimatedCost = (int)Math.Min((long)totalEstimatedCost + source.EstimatedCost, int.MaxValue);
        if (source.EstimatedRows.HasValue)
        {
            totalEstimatedRows = (int)Math.Min((long)(totalEstimatedRows ?? 0) + source.EstimatedRows.Value, int.MaxValue);
        }
    }

    private sealed class SingleQueryAnalysisOutcome
    {
        public List<string> ExtractedTables { get; } = new();
        public List<QueryValidationDiagnostic> Diagnostics { get; } = new();
        public List<AnalyzedOutputColumn> OutputColumns { get; } = new();
        public List<DeprecatedFieldReference> DeprecatedFields { get; } = new();
        public List<RequestableConsentItem> MissingConsents { get; } = new();
        public Dictionary<string, int> RootFieldCosts { get; } = new(StringComparer.Ordinal);
        public List<AnalyzedFederatedTable> FederatedTables { get; } = new();
        public List<AnalyzedKeySetPushdown> KeySetPushdowns { get; } = new();
        public List<AnalyzedSubtree> Subtrees { get; } = new();
        public List<CoLocatedGroupPlan> CoLocatedGroups { get; } = new();
        public List<Autheris.Domain.Model.WebSqlIndexHint> IndexHints { get; } = new();
        public bool HasRowFilters { get; set; }
        public bool HasMandatoryVirtualFilters { get; set; }
        public bool IsBlockedByMandatoryFilter { get; set; }
        public int EstimatedCost { get; set; }
        public int? EstimatedRows { get; set; }
        public QueryStatementCost? StatementCost { get; set; }
        public TrinoSqlEngine.Ast.Nodes.SqlStatement? Statement { get; set; }
    }
}
