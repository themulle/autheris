namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class QueryAnalysisService
{
    /// <summary>
    /// The evaluated principal. <c>DecisionPrincipal</c> is the one the read decisions and the governed compile are made for; <c>Scopes</c>
    /// are its token scopes (empty for an impersonated target).
    /// </summary>
    private sealed record AnalysisScopeContext(
        IReadOnlySet<string> Scopes,
        bool TargetImpersonated,
        bool IsReadOnly,
        ClaimsPrincipal DecisionPrincipal,
        bool Simulated)
    {
        /// <summary>Access per table for the principal of this request (queries of one request run sequentially).</summary>
        public Dictionary<TableIdentifier, AnalyzedTableAccess> AccessCache { get; } = new();

        /// <summary>The columns that nested blocks of the accepted SQL statements select.</summary>
        public List<(TableMetadata Table, TableColumn Column)> NestedReads { get; } = [];

        /// <summary>Per-table decisions captured during evaluation so SQL explain subtree partitioning mirrors execution.</summary>
        public Dictionary<TableIdentifier, TableAccessDecision> TableDecisions { get; } = new();
    }

    /// <summary>
    /// What the analysis knows about one table: the read decision of the data path (<c>IsAllowed</c>, <c>Levels</c>, <c>HasRowFilter</c>),
    /// whether the principal holds a grant on it at all, and whether it may see the whole catalog entry (administrator, owner).
    /// </summary>
    private sealed record AnalyzedTableAccess(
        bool IsAllowed,
        bool HasGrant,
        bool KnowsCatalog,
        bool HasRowFilter,
        IReadOnlyDictionary<string, ColumnAccessLevel> Levels)
    {
        public bool IsVisible => IsAllowed || HasGrant || KnowsCatalog;

        public ColumnAccessLevel LevelOf(TableColumn column) =>
            Levels.TryGetValue(column.ColumnName, out var level) ? level : ColumnAccessLevel.Deny;

        /// <summary>A denied column is reported like a column that does not exist, except to a principal that may see the catalog entry.</summary>
        public bool Hides(ColumnAccessLevel level) => level == ColumnAccessLevel.Deny && !KnowsCatalog;
    }

    /// <summary>
    /// The access of the evaluated principal to <paramref name="table"/>, once per request. The levels are those of the read decision the
    /// execution makes (<see cref="GovernedReadAuthorizer"/>), so grants, unmask grants, ownership, protection classes, access profiles and
    /// every other policy count exactly as they do there; administrator and owner only widen what may be named, never the level. An
    /// impersonated target has no known token: the prediction is the minimum of the decision without scopes, the one with every scope named
    /// by a rule of the table and the one with the restricted scopes. A failed decision denies every column.
    /// </summary>
    private async Task<AnalyzedTableAccess> ResolveTableAccessAsync(
        TableMetadata table,
        Sid effectiveSid,
        bool isAdmin,
        AnalysisScopeContext scopeContext,
        IReadOnlyList<Consent> activeConsents,
        CancellationToken ct)
    {
        if (scopeContext.AccessCache.TryGetValue(table.Identifier, out var cached))
        {
            return cached;
        }

        var levels = CatalogColumnAccessResolver.AllDeny(table);
        var (allowed, hasRowFilter) = (false, false);
        try
        {
            var columns = table.Columns.Select(static c => c.ColumnName).ToList();
            var decisions = new List<TableAccessDecision>();
            foreach (var principal in DecisionPrincipals(table, activeConsents, scopeContext))
            {
                decisions.Add(_readAuthorizer.TryResolveSubject(principal, out _)
                    ? await _readAuthorizer.DecideReadAsync(principal, clientIp: null, table, AccessTransport.WebSql, columns, ct).ConfigureAwait(false)
                    : TableAccessDecision.Denied(table.Identifier, "The caller identity is incomplete."));
            }

            if (decisions.TrueForAll(static d => d.IsAllowed))
            {
                allowed = true;
                hasRowFilter = decisions.Exists(static d => d.HasRowFilter);
                foreach (var column in table.Columns)
                {
                    levels[column.ColumnName] = decisions.Min(d => Known(d.GetEffectiveColumnAccess(column.ColumnName, table)));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Fail closed; only the table and the exception type are logged (no consent content, scopes or values).
            _logger?.LogWarning("Access prediction failed for {Table} ({ExceptionType}); all columns denied.", table.Identifier.ToString(), ex.GetType().Name);
            (allowed, hasRowFilter, levels) = (false, false, CatalogColumnAccessResolver.AllDeny(table));
        }

        CatalogColumnAccessResolver.ApplyCatalogDenyRules(levels, table);
        var hasGrant = string.Equals(CatalogVisibility.ComputeAccessStatus(table.Identifier, activeConsents), "GRANTED", StringComparison.OrdinalIgnoreCase);
        var knowsCatalog = isAdmin || await IsOwnerAsync(table.Identifier, effectiveSid, scopeContext, ct).ConfigureAwait(false);
        return scopeContext.AccessCache[table.Identifier] = new AnalyzedTableAccess(allowed, hasGrant, knowsCatalog, hasRowFilter, levels);
    }

    private static List<QueryMaskedColumn>? MaskedColumnsOf(List<AnalyzedOutputColumn> outputColumns, AnalysisScopeContext scopeContext)
    {
        static bool IsMasked(ColumnAccessLevel level) => level is ColumnAccessLevel.Mask or ColumnAccessLevel.RowDependent;
        var masked = outputColumns.Where(static c => IsMasked(c.EffectiveAccessLevel)).Select(static c => new QueryMaskedColumn(c.Dataset, c.Column))
            .Concat(scopeContext.NestedReads
                .Where(r => scopeContext.AccessCache.TryGetValue(r.Table.Identifier, out var access) && access.IsAllowed && IsMasked(access.LevelOf(r.Column)))
                .Select(static r => new QueryMaskedColumn(FormatDatasetId(r.Table.Identifier), r.Column.ColumnName)))
            .Distinct()
            .ToList();
        return masked.Count > 0 ? masked : null;
    }

    private static ColumnAccessLevel Known(ColumnAccessLevel level) => Enum.IsDefined(level) ? level : ColumnAccessLevel.Deny;

    /// <summary>The principal the execution would decide for; for a simulated target one principal per scope set its token may carry.</summary>
    private IEnumerable<ClaimsPrincipal> DecisionPrincipals(TableMetadata table, IReadOnlyList<Consent> activeConsents, AnalysisScopeContext scopeContext)
    {
        if (!scopeContext.Simulated)
        {
            return [scopeContext.DecisionPrincipal];
        }

        var scopeSets = new List<IReadOnlySet<string>> { scopeContext.Scopes };
        if (scopeContext.TargetImpersonated)
        {
            scopeSets.Add(CatalogColumnAccessResolver.AllRuleScopes(table, activeConsents));
            scopeSets.Add(_restrictedScopes.Scopes);
        }

        return scopeSets
            .Where((scopes, index) => index == 0 || scopes.Count > 0)
            .Select(scopes => CreateScopeQuotaPrincipal(scopeContext.DecisionPrincipal, string.Join(' ', scopes)));
    }

    private async Task<bool> IsOwnerAsync(TableIdentifier table, Sid effectiveSid, AnalysisScopeContext scopeContext, CancellationToken ct)
    {
        if (scopeContext.IsReadOnly || _dataOwnershipRepository == null)
        {
            return false;
        }

        try
        {
            return await _dataOwnershipRepository.IsAuthorizedApproverForTableAsync(table, effectiveSid, ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return false;
        }
    }
}
