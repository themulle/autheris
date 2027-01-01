namespace Autheris.Application.Sql.Policy;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Sql.Catalog;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;

/// <summary>
/// Everything stage 3 of the governed pipeline decided for one statement (WP-X0l). <see cref="Decisions"/> is keyed by the canonical
/// physical identity of the catalog entry. <see cref="TablesWithoutRls"/> lists the tables that have no row policy at all.
/// </summary>
public sealed record GovernedPolicyInput(
    string DataSourceName,
    IReadOnlyDictionary<TableIdentity, TableAccessDecision> Decisions,
    IReadOnlySet<TableIdentity> TablesWithoutRls,
    GovernedSubqueryStrategy SubqueryStrategy)
{
    /// <summary>Catalog metadata of the tables, so that catalog-sensitive columns without an explicit level are checked for a typed mask.</summary>
    public IReadOnlyDictionary<TableIdentity, TableMetadata>? Metadata { get; init; }

    /// <summary>The <c>DataSources:Connections</c> key the data source resolves to (#668); the name itself when it is not mapped.</summary>
    public string ConnectionKey { get; init; } = DataSourceName;

    /// <summary>
    /// Governed DML write permit produced by the access decision point when compiling a write statement.
    /// </summary>
    public DmlWritePermit? WritePermit { get; init; }

    /// <summary>
    /// Optional internal count measure column injected server-side for metric-view min-group-size enforcement
    /// (stripped before returning rows; exempted from Nullify on Deny when not explicitly Masked).
    /// </summary>
    public string? MetricViewInternalCountColumn { get; init; }

    /// <summary>
    /// Principal fingerprint (value-free SHA-256) so compiled SQL templates are isolated across principal security attributes.
    /// </summary>
    public string? PrincipalCacheKey { get; init; }
}

/// <summary>
/// Assembles the typed <see cref="GovernancePolicy"/> of one statement from its access decisions and the verified catalog.
/// Fail closed per table: a table is part of the policy's catalog only when its decision is allowed, its row
/// filter and masks exist as typed policies, and the string and typed forms agree. Every other table is unknown to the compiler, which
/// rejects a reference to it with the same error as for a table that does not exist.
/// </summary>
public sealed class GovernancePolicyFactory(
    IGovernedCatalogProvider catalogs,
    ITableMetadataRepository tables,
    IOptions<GatewayOptions> options,
    Autheris.Application.Governance.Caching.GovernanceEpochProvider? epochProvider = null)
{
    private readonly IGovernedCatalogProvider _catalogs = catalogs ?? throw new ArgumentNullException(nameof(catalogs));
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IOptions<GatewayOptions> _options = options ?? throw new ArgumentNullException(nameof(options));

    /// <exception cref="SecurityException">The decisions carry row policies of different target dialects (a gateway defect).</exception>
    public async ValueTask<GovernancePolicy> CreateAsync(GovernedPolicyInput input, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(input.Decisions);
        ArgumentNullException.ThrowIfNull(input.TablesWithoutRls);
        ArgumentException.ThrowIfNullOrWhiteSpace(input.DataSourceName);

        var tables = input.Decisions.Values.Select(static d => d.Table).Distinct().ToList();

        // A typed row policy can read other tables in a subquery (correlated consent filters, virtual filters with a key source). The
        // compiler resolves those names against the same catalog, so the provider is asked for them too: it verifies them like any
        // other table (an unverifiable table is simply absent, and the policy that needs it denies its own table below).
        var policies = input.Decisions.ToDictionary(
            static d => d.Key, d => EffectiveTablePolicy.Of(d.Value, input.Metadata is { } all && all.TryGetValue(d.Key, out var known) ? known : null));
        var policyTables = policies.Values.SelectMany(static p => p.KeySourceTables).Distinct().ToList();
        var requested = new List<TableIdentifier>(tables);
        var records = new Dictionary<TableIdentifier, GovernanceRecord>();
        foreach (var name in policyTables)
        {
            foreach (var candidate in PolicySubqueryTables.Candidates(name, input.DataSourceName))
            {
                // M-2: only a candidate that the catalog provider can admit (a governance record of the statement's data source) is
                // requested. The catalog cache is keyed without the domain, so a homonymous candidate that can never be admitted would
                // evict the admitted one's entry and force a reload per statement. A record that cannot be read stays requested: it is
                // unusable below (fail closed), exactly as before.
                var record = await LoadRecordAsync(records, candidate, ct).ConfigureAwait(false);
                if ((record.Failed || record.Metadata is { } metadata && string.Equals(metadata.Table.SourceName, input.DataSourceName, StringComparison.OrdinalIgnoreCase))
                    && !requested.Contains(candidate))
                {
                    requested.Add(candidate);
                }
            }
        }

        var catalog = await _catalogs.GetCatalogAsync(new GovernedDataSource(input.DataSourceName, input.ConnectionKey), requested, ct).ConfigureAwait(false);

        // M-A1: a table that only a policy subquery reads is governed like a primary table: it must be active and have a governance
        // record. The policy that needs a table that violates this denies its own table (below).
        var unusableDependents = await FindUnusableDependentsAsync(input, policies.Values, catalog, requested, records, ct).ConfigureAwait(false);

        var rowPredicates = new Dictionary<TableIdentity, PolicyPredicate?>();
        var masks = new Dictionary<TableIdentity, ColumnMaskPolicy>();
        var perCellPolicies = new Dictionary<TableIdentity, PerCellTablePolicy>();
        var consentFiltered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var masked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        TargetSqlDialect? dialect = null;
        var names = new PolicyParameterScope(); // one statement binds the parameters of all its tables

        foreach (var (identity, policy) in policies)
        {
            if (!TryAdmit(catalog, unusableDependents, identity, policy, input, out var tableMasks))
            {
                continue;
            }

            var (rowPolicy, perCellPolicy) = (policy.RowPolicy, policy.Cells?.TypedPolicy);

            if (rowPolicy is not null)
            {
                if (dialect is { } known && known != rowPolicy.Dialect)
                {
                    throw new SecurityException("The row policies of one statement are not of one target dialect.");
                }

                dialect = rowPolicy.Dialect;
                if (input.WritePermit is null || PolicySubqueryTables.Names(rowPolicy.Predicate).Count > 0)
                {
                    consentFiltered.Add(identity.ToString());
                }
            }

            // No row policy and not declared without one: deny-all for this table (never "no policy").
            rowPredicates[identity] = rowPolicy is not null ? names.Add(rowPolicy.Predicate) : (input.TablesWithoutRls.Contains(identity) || perCellPolicy?.AnySignatureUnfiltered == true ? null : PolicyPredicate.DenyAll);
            if (perCellPolicy is not null)
            {
                perCellPolicies[identity] = new PerCellTablePolicy(
                    [.. perCellPolicy.Signatures.Select(s => s with { Scope = names.Add(s.Scope) })],
                    perCellPolicy.Columns,
                    perCellPolicy.NarrowingPredicate is { } narrowing ? names.Add(narrowing) : null);
                if (perCellPolicy.Signatures.Any(static s => PolicySubqueryTables.Names(s.Scope).Count > 0))
                {
                    consentFiltered.Add(identity.ToString());
                }
            }

            if (tableMasks is not null)
            {
                masks[identity] = names.Add(tableMasks);
                masked.Add(identity.ToString());
            }
        }

        var admitted = rowPredicates.Keys.ToHashSet();
        // The tables that the admitted policies read: resolvable for the compiler's policy subqueries, but never "admitted" (no decision,
        // so a user reference to one is still governed by stage 3 and by the deny-all default of the row policy provider).
        var dependents = new HashSet<TableIdentity>();
        foreach (var decision in policies)
        {
            if (admitted.Contains(decision.Key))
            {
                foreach (var name in decision.Value.KeySourceTables)
                {
                    if (catalog.Resolve(name) is { } entry)
                    {
                        dependents.Add(entry.Identity);
                    }
                }
            }
        }

        long governanceEpoch = epochProvider is not null
            ? await epochProvider.GetEpochAsync(ct).ConfigureAwait(false)
            : 0;
        var principalCacheKey = input.PrincipalCacheKey ?? ComputeDecisionCacheKey(input.Decisions);

        return new GovernancePolicy
        {
            RowFilters = new DecisionRowPolicyProvider(rowPredicates, dialect),
            Masks = new DecisionColumnMaskProvider(masks),
            PerCellColumns = new DecisionPerCellColumnProvider(perCellPolicies),
            Catalog = new AdmittedTableCatalog(catalog, admitted, dependents),
            TablesWithConsentRowFilter = consentFiltered.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            TablesWithMaskedColumns = masked.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            SubqueryStrategy = input.SubqueryStrategy,
            Write = input.WritePermit,
            PrincipalCacheKey = principalCacheKey,
            GovernanceEpoch = governanceEpoch
        };
    }

    public static string? ComputePrincipalCacheKey(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        var sid = principal.GetUserSid()?.Value ?? string.Empty;
        var groups = string.Join(',', principal.GetGroupSids().Select(static g => g.Value).OrderBy(static x => x, StringComparer.Ordinal));
        var roles = string.Join(',', principal.GetUserRoles().OrderBy(static x => x, StringComparer.Ordinal));
        var scopes = string.Join(',', Autheris.Domain.Security.TokenAccessScope.GetScopeSet(principal.Claims).OrderBy(static x => x, StringComparer.Ordinal));
        var realmKind = Autheris.Domain.Security.SecurityPrincipalContext.ReadPipelineRealmKind(principal)?.ToString() ?? string.Empty;
        var realmId = principal.FindFirst("autheris:realm")?.Value ?? string.Empty;
        var payload = $"{sid}\n{groups}\n{roles}\n{scopes}\n{realmKind}\n{realmId}";
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    private static string ComputeDecisionCacheKey(IReadOnlyDictionary<TableIdentity, TableAccessDecision> decisions)
    {
        var sb = new StringBuilder(128);
        foreach (var (table, d) in decisions.OrderBy(static kv => kv.Key.Schema, StringComparer.Ordinal).ThenBy(static kv => kv.Key.Table, StringComparer.Ordinal))
        {
            sb.Append(table.Schema).Append('.').Append(table.Table).Append(':').Append(d.IsAllowed ? '1' : '0');
            if (d.ColumnAccess is { Count: > 0 })
            {
                foreach (var ca in d.ColumnAccess.OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase))
                {
                    sb.Append('|').Append(ca.Key).Append('=').Append((int)ca.Value);
                }
            }

            sb.Append(';');
        }

        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    /// <summary>
    /// M-A1: the verified tables that the policies read in a subquery and that are inactive or have no governance record. Any failure to load the governance record counts as unusable (fail closed).
    /// </summary>
    private async ValueTask<HashSet<TableIdentity>> FindUnusableDependentsAsync(
        GovernedPolicyInput input, IEnumerable<EffectiveTablePolicy> policies, ITableCatalog catalog, List<TableIdentifier> requested, Dictionary<TableIdentifier, GovernanceRecord> records, CancellationToken ct)
    {
        var unusable = new HashSet<TableIdentity>();
        var checkedTables = new HashSet<TableIdentity>();
        var dataSources = _options.Value.DataSources;
        foreach (var policy in policies)
        {
            foreach (var name in policy.KeySourceTables)
            {
                if (catalog.Resolve(name) is not { } entry || !checkedTables.Add(entry.Identity))
                {
                    continue;
                }

                // L-1: the governance record that decides is the one the catalog provider can admit (its data source is the one of the
                // statement). Homonymous tables of other domains are candidates too, so every record that could be admitted is checked and
                // one unusable admittable record denies the table; no admittable record at all is unusable as well (fail closed).
                var admittable = 0;
                var usable = true;
                foreach (var candidate in requested.Where(r => string.Equals(r.Schema, entry.Identity.Schema, StringComparison.OrdinalIgnoreCase)
                                                               && string.Equals(r.TableName, entry.Identity.Table, StringComparison.OrdinalIgnoreCase)))
                {
                    var record = await LoadRecordAsync(records, candidate, ct).ConfigureAwait(false);
                    if (record.Failed)
                    {
                        usable = false;
                        break;
                    }

                    var metadata = record.Metadata;
                    if (metadata is null || !string.Equals(metadata.Table.SourceName, input.DataSourceName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    admittable++;
                    if (!metadata.Table.IsActive)
                    {
                        usable = false;
                        break;
                    }
                }

                if (!usable || admittable == 0)
                {
                    unusable.Add(entry.Identity);
                }
            }
        }

        return unusable;
    }

    /// <summary>The governance record of a candidate (read once per assembly); a read failure is remembered, never swallowed into "no record".</summary>
    private readonly record struct GovernanceRecord(TableMetadata? Metadata, bool Failed);

    private async ValueTask<GovernanceRecord> LoadRecordAsync(Dictionary<TableIdentifier, GovernanceRecord> records, TableIdentifier candidate, CancellationToken ct)
    {
        if (records.TryGetValue(candidate, out var known))
        {
            return known;
        }

        GovernanceRecord record;
        try
        {
            record = new GovernanceRecord(await _tables.GetTableMetadataAsync(candidate, ct).ConfigureAwait(false), false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            record = new GovernanceRecord(null, true);
        }

        records[candidate] = record;
        return record;
    }

    /// <summary>02 item 3: a text-only (or drifted) row filter and a text-only mask never reach the compiler.</summary>
    private static bool TryAdmit(
        ITableCatalog catalog,
        IReadOnlySet<TableIdentity> unusableDependents,
        TableIdentity identity,
        EffectiveTablePolicy policy,
        GovernedPolicyInput input,
        out ColumnMaskPolicy? masks)
    {
        masks = null;

        // Only a catalog entry that the provider verified can be admitted, under exactly the identity of the decision. A policy must never be
        // dropped silently: a table with a row policy cannot also be declared without one.
        if (!input.Decisions[identity].IsAllowed || !policy.IsTyped || catalog.Resolve(identity.ToQualifiedName()) is not { } entry || entry.Identity != identity
            || (policy.RowPolicy is not null && input.TablesWithoutRls.Contains(identity)))
        {
            return false;
        }

        // a policy that reads a table the catalog cannot verify cannot be enforced, so its own table is denied (fail closed,
        // reported like every other "table not usable" cause) instead of failing inside the compiler with another code.
        return !policy.KeySourceTables.Any(name => catalog.Resolve(name) is not { } dependent || unusableDependents.Contains(dependent.Identity))
            && TryBuildMasks(entry, policy, input.Metadata?.GetValueOrDefault(identity), input.MetricViewInternalCountColumn, out masks);
    }

    /// <summary>
    /// The typed masks of a table: the decision's typed mask for every column whose effective level is Mask, and a typed Nullify for
    /// every denied column (the legacy projection answered a denied column with NULL). Null when no column is masked.
    /// </summary>
    private static bool TryBuildMasks(
        TableCatalogEntry entry,
        EffectiveTablePolicy policy,
        TableMetadata? metadata,
        string? metricViewInternalCountColumn,
        out ColumnMaskPolicy? masks)
    {
        masks = null;
        var specs = new Dictionary<string, MaskSpec>(StringComparer.OrdinalIgnoreCase);
        bool isMetricView = metadata?.Table.ObjectKind == DiscoveryObjectKind.MetricView || entry.IsMetricView;
        foreach (var column in entry.Columns)
        {
            var access = policy.Level(column.Name);
            if (isMetricView &&
                !string.IsNullOrWhiteSpace(metricViewInternalCountColumn) &&
                string.Equals(column.Name, metricViewInternalCountColumn, StringComparison.OrdinalIgnoreCase))
            {
                if (access == ColumnAccessLevel.Mask)
                {
                    return false;
                }

                if (access == ColumnAccessLevel.Deny)
                {
                    // Internal server-side count column is stripped by MetricViewGroupSizeDataReader before client delivery.
                    continue;
                }
            }

            switch (access)
            {
                case ColumnAccessLevel.Deny:
                    specs[column.Name] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
                    break;
                case ColumnAccessLevel.Mask:
                    if (policy.MaskOf(column.Name) is not { } spec)
                    {
                        return false;
                    }

                    specs[column.Name] = spec;
                    break;
            }
        }

        masks = specs.Count == 0 ? null : new ColumnMaskPolicy(specs);
        return true;
    }

    /// <summary>
    /// The catalog of the admitted tables and of the tables their policies read in subqueries; everything else resolves to null, which the
    /// compiler rejects (fail closed).
    /// </summary>
    private sealed class AdmittedTableCatalog(ITableCatalog inner, IReadOnlySet<TableIdentity> admitted, IReadOnlySet<TableIdentity> dependents) : ITableCatalog
    {
        public TableCatalogEntry? Resolve(TrinoSqlEngine.Ast.Nodes.SqlQualifiedName name)
        {
            var entry = inner.Resolve(name);
            return entry is not null && (admitted.Contains(entry.Identity) || dependents.Contains(entry.Identity)) ? entry : null;
        }
    }
}

/// <summary>The tables that a typed row policy reads in its subqueries (correlated consent filters, virtual filters with a key source).</summary>
internal static class PolicySubqueryTables
{
    private sealed class Collector : TrinoSqlEngine.Ast.Visitors.SqlAstRewriter
    {
        public List<TrinoSqlEngine.Ast.Nodes.SqlQualifiedName> Names { get; } = [];

        public override TrinoSqlEngine.Ast.Nodes.SqlNode VisitNamedTableSource(TrinoSqlEngine.Ast.Nodes.NamedTableSource node)
        {
            Names.Add(node.Name);
            return node;
        }
    }

    // The assembly asks for the names of one predicate several times (request list, dependents check, admission); the predicate is
    // immutable, so the walk happens once per instance.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<PolicyPredicate, IReadOnlyList<TrinoSqlEngine.Ast.Nodes.SqlQualifiedName>> NameCache = new();

    /// <summary>Every table name of the predicate (a predicate without a subquery has none).</summary>
    public static IReadOnlyList<TrinoSqlEngine.Ast.Nodes.SqlQualifiedName> Names(PolicyPredicate predicate) =>
        NameCache.GetValue(predicate, static p =>
        {
            var collector = new Collector();
            collector.Visit(p.Expression);
            return collector.Names;
        });

    /// <summary>
    /// The governance identifiers a policy table name may stand for. The policy renders <c>schema.table</c>, without
    /// the data source, so the data source of the statement and the legacy <c>default</c> domain are tried. The provider verifies each
    /// candidate against the governance record and the database and omits the ones that do not exist.
    /// </summary>
    public static IEnumerable<TableIdentifier> Candidates(TrinoSqlEngine.Ast.Nodes.SqlQualifiedName name, string dataSource)
    {
        var parts = name.Parts;
        switch (parts.Count)
        {
            case 1:
                yield return new TableIdentifier(dataSource, "main", parts[0].Value);
                yield return new TableIdentifier("default", "main", parts[0].Value);
                break;
            case 2:
                yield return new TableIdentifier(dataSource, parts[0].Value, parts[1].Value);
                yield return new TableIdentifier("default", parts[0].Value, parts[1].Value);
                break;
            case 3:
                yield return new TableIdentifier(parts[0].Value, parts[1].Value, parts[2].Value);
                yield return new TableIdentifier(dataSource, parts[1].Value, parts[2].Value);
                break;
        }
    }
}

/// <summary>
/// Row policies of the admitted tables; a null entry means the table was declared without a row policy. A table without an entry gets
/// deny-all (never null, never "no policy").
/// </summary>
internal sealed class DecisionRowPolicyProvider(IReadOnlyDictionary<TableIdentity, PolicyPredicate?> predicates, TargetSqlDialect? dialect) : IPolicyPredicateProvider
{
    /// <summary>The target dialect of the typed policies (null when no table has one).</summary>
    public TargetSqlDialect? Dialect { get; } = dialect;

    public bool ShouldApplyPolicy(TableIdentity table) => !predicates.TryGetValue(table, out var predicate) || predicate is not null;

    public PolicyPredicate GetPredicate(TableIdentity table) =>
        predicates.TryGetValue(table, out var predicate) && predicate is not null ? predicate : PolicyPredicate.DenyAll;
}

internal sealed class DecisionPerCellColumnProvider(IReadOnlyDictionary<TableIdentity, PerCellTablePolicy> policies) : IPerCellColumnProvider
{
    public PerCellTablePolicy? GetPolicy(TableIdentity table) =>
        policies.TryGetValue(table, out var policy) ? policy : null;
}
