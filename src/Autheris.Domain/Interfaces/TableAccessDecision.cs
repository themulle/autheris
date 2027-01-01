namespace Autheris.Domain.Interfaces;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

public sealed record TableWriteDecision(
    WriteRowScope RowScope,
    IReadOnlySet<string> WritableColumns,
    long? MaxRowsPerStatement,
    IReadOnlyList<string> GrantIds,
    string? DenyCode = null,
    TableWritePolicy? Policy = null);

public sealed record TableAccessDecision(
    TableIdentifier Table,
    bool IsAllowed,
    IReadOnlyDictionary<string, ColumnAccessLevel> ColumnAccess,
    string? CombinedRowFilterSql,
    IReadOnlyList<string> DeniedReasons,
    bool HasUnconstrainedColumnAllow = false,
    IReadOnlyDictionary<string, object?>? RowFilterParameters = null,
    string? MandatoryRowPredicateSql = null,
    IReadOnlyList<string>? AppliedVirtualFilters = null
)
{
    public IReadOnlyDictionary<string, ColumnAccessLevel> ColumnAccess { get; init; } = NormalizeColumnAccess(ColumnAccess);

    /// <summary>Error code of a Virtual Filter that is applied but not (provably) enforced (F-GOV-14).</summary>
    public const string VirtualFilterEnforcementIncompleteCode = "VF_ENFORCEMENT_INCOMPLETE";

    /// <summary>
    /// The typed row policy (02 item 3). When set,<see cref="CombinedRowFilterSql"/> is its text projection and
    /// <see cref="RowFilterParameters"/> carries its values. It is only ever changed through the typed helpers below.
    /// </summary>
    public IRowPolicy? RowPolicy { get; internal init; }

    /// <summary>
    /// The one answer to "does the caller see only a part of the rows": true for a typed <see cref="RowPolicy"/>, a filter that exists as text
    /// and a mandatory policy. Scopes that decide about cells only (<see cref="PerCellColumns"/>) do not count.
    /// </summary>
    public bool HasRowFilter => RowPolicy is not null || !string.IsNullOrWhiteSpace(CombinedRowFilterSql) || HasMandatoryRowPolicy;

    /// <summary>True when a mandatory row policy (Virtual Filter) applies, typed or as text.</summary>
    public bool HasMandatoryRowPolicy => MandatoryRowPolicy is not null || !string.IsNullOrWhiteSpace(MandatoryRowPredicateSql);

    /// <summary>
    /// The inputs of the consent row filter (WP-X0l). The decision cache keeps them, so a cached decision can be turned into a typed
    /// <see cref="RowPolicy"/> again; null when the consents did not restrict rows.
    /// </summary>
    public Autheris.Domain.Model.ConsentRowFilterRecipe? ConsentFilterRecipe { get; init; }

    /// <summary>129 (BC-129-15): the caller attributes resolved for this decision (audit only; ids, outcomes and reason codes, no values).</summary>
    public IReadOnlyList<Autheris.Domain.Model.CallerAttributeAuditEntry>? CallerAttributes { get; init; }

    /// <summary>Set on a decision that was denied because a row policy value does not fit its column: for the log of the gateway, never for the caller.</summary>
    internal RowPolicyMisfit? RowPolicyMisfit { get; init; }

    /// <summary>Catalog epoch (structure + content version) under which this access decision was evaluated.</summary>
    public long? CatalogEpoch { get; init; }

    /// <summary>
    /// set for a caller that holds a restricted scope. A catalog-sensitive column is then only in clear when the clearance permits it
    /// (see <see cref="GetEffectiveColumnAccess"/>); <c>null</c> = unrestricted caller. Init-only, so <c>with</c> copies keep it.
    /// </summary>
    public Autheris.Domain.Model.RestrictedScopeClearance? ScopeClearance { get; init; }

    /// <summary>
    /// The effective column protection facts (global and local classifications, mask overrides and the resulting masking rules) that the
    /// decision point resolved once for this decision. Every consumer that asks "is this column sensitive" for this decision answers from
    /// it (see <see cref="IsColumnSensitive"/>); <c>null</c> on a decision that did not come from the decision point, which then answers
    /// from the metadata it is given.
    /// </summary>
    public Autheris.Domain.Model.EffectiveColumnPolicy? ColumnPolicy { get; init; }

    /// <summary>MISC-06: why a denied decision was denied. <see cref="TableAccessDenialKind.None"/> on an allowed decision.</summary>
    public TableAccessDenialKind DenialKind { get; init; }

    /// <summary>
    /// True when a fail-closed denial was caused by a transient infrastructure outage (such as an unavailable protection or access-profile
    /// source or degraded group resolution). Must still deny the active request, but must not be persisted into cross-request discovery
    /// views (#1063 §4c).
    /// </summary>
    public bool IsTransientFailure { get; init; }

    /// <summary>Structured trace of reasons that produced this decision (OD-30).</summary>
    public IReadOnlyList<DecisionReason> Reasons { get; init; } = [];

    /// <summary>
    /// The restrictions of explicit DENY consents (hard-denied columns, masked columns, deny row filters, a deny that could not be
    /// evaluated), always set by the consent stage and cached with the decision. Stages after the consent stage read this member,
    /// never <see cref="Reasons"/>, which only explain the decision.
    /// </summary>
    public Autheris.Domain.Model.ExplicitRestrictions ExplicitRestrictions { get; init; } = Autheris.Domain.Model.ExplicitRestrictions.None;

    /// <summary>Policy epoch at the time the decision was evaluated.</summary>
    public long PolicyEpoch { get; init; } = 0;

    /// <summary>Active grant records that contributed to this decision (OD-42).</summary>
    public IReadOnlyList<DecisionGrantRef> Grants { get; init; } = [];

    /// <summary>
    /// MISC-06: set only by the unified policy decision point after the full pipeline ran (contract, hooks, virtual filters,
    /// profiles). A pre-evaluated decision without this marker is never trusted by the aggregation service.
    /// </summary>
    internal bool EvaluatedByPdp { get; init; }

    /// <summary>
    /// Set only by the product definer execution path after resolving product-owned base tables.
    /// A decision with this marker is never trusted by aggregation as a pre-evaluated PDP decision.
    /// </summary>
    internal bool EvaluatedAsProductDefiner { get; init; }

    /// <summary>
    /// Populated by the unified policy decision point for DML write operations (INSERT / UPDATE / DELETE).
    /// </summary>
    public TableWriteDecision? WriteGrant { get; init; }

    /// <summary>
    /// True only when the unified policy decision point evaluated an allowed decision under the explicit
    /// <c>IsColumnMaskingDisabled</c> development/test switch. Defaults to <c>false</c> (fail closed).
    /// </summary>
    public bool MaskingDisabled { get; init; }

    /// <summary>The typed Virtual Filter policy behind <see cref="MandatoryRowPredicateSql"/> (null when it was added as text).</summary>
    public IRowPolicy? MandatoryRowPolicy { get; internal init; }

    /// <summary>The typed row policy before the Virtual Filter policy was added.</summary>
    public IRowPolicy? RowPolicyBeforeVirtualFilters { get; internal init; }

    /// <summary>Typed row policies added after the Virtual Filter policy, in order.</summary>
    public IReadOnlyList<IRowPolicy>? RowPoliciesAfterVirtualFilters { get; internal init; }

    /// <summary>
    /// Column names whose effective access varies per row (overlapping grants with different masking rules); discovery
    /// projects these as <see cref="Autheris.Domain.Model.DiscoveryColumnState.Masked"/> with <c>ClearInSomeRows = true</c>.
    /// </summary>
    public IReadOnlySet<string>? RowDependentColumns { get; init; }

    /// <summary>
    /// Contributing grant signatures paired with their unioned row scopes when multiple distinct signatures apply.
    /// </summary>
    public IReadOnlyList<GrantSignatureScope>? ColumnSignatures { get; init; }

    /// <summary>
    /// For a data product: the definition and the column classes this decision was made with. The reader serves only rows of that state; null
    /// (not decided as a product) is served nothing.
    /// </summary>
    public string? ProductBinding { get; init; }

    /// <summary>
    /// Typed per-cell column state compiled from <see cref="ColumnSignatures"/> for SQL CASE compilation and streaming evaluation.
    /// </summary>
    public IPerCellColumnPolicy? PerCellColumns { get; init; }

    /// <summary>Data-access audit entries for masked columns (column, classifications, maskFunction, keyRef — never key material).</summary>
    public IReadOnlyList<MaskedColumnAuditEntry> MaskedColumnsAudit { get; init; } = [];

    /// <summary>Columns whose catalog text is suppressed when masked for this caller.</summary>
    public IReadOnlySet<string>? HiddenCatalogTextColumns { get; init; }

    /// <summary>True when catalog text (description, display name, semantics, value profile, examples) must be omitted for <paramref name="columnName"/>.</summary>
    public bool IsCatalogTextHidden(string columnName) =>
        IsCatalogTextHidden(columnName, metadata: null);

    /// <summary>True when catalog text must be omitted for <paramref name="columnName"/> given effective column access on <paramref name="metadata"/>.</summary>
    public bool IsCatalogTextHidden(string columnName, TableMetadata? metadata) =>
        HiddenCatalogTextColumns is { Count: > 0 } hidden &&
        hidden.Contains(columnName) &&
        (metadata is not null ? GetEffectiveColumnAccess(columnName, metadata) : GetColumnAccess(columnName)) != ColumnAccessLevel.Clear;

    /// <summary>
    /// Typed variant of <see cref="WithAdditionalRowFilter"/>: AND-merges <paramref name="policy"/> into <see cref="RowPolicy"/> and
    /// re-projects the text. On a decision that carries only a string filter the text is composed and the decision stays string-only
    /// (and is therefore denied by <see cref="RequireTypedRowPolicy"/>). A parameter name that this decision binds to another value is renamed.
    /// </summary>
    /// <exception cref="System.Security.SecurityException">The policies cannot be combined (different dialects, a caller attribute with two values).</exception>
    public TableAccessDecision WithAdditionalRowPolicy(IRowPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy = policy.DistinctFrom(this);
        var projection = policy.Project();
        if (RowPolicy == null && !string.IsNullOrWhiteSpace(CombinedRowFilterSql))
        {
            return WithAdditionalRowFilter(projection.Sql) with { RowFilterParameters = MergeStrict(RowFilterParameters, projection.Parameters) };
        }

        var next = RowPolicy == null ? policy : RowPolicy.And(policy);
        var typed = WithPolicy(next) with { PerCellColumns = PerCellColumns?.WithNarrowing(policy) };
        return MandatoryRowPredicateSql == null
            ? typed
            : typed with
            {
                RowFiltersAfterVirtualFilters = [.. RowFiltersAfterVirtualFilters ?? [], projection.Sql],
                RowPoliciesAfterVirtualFilters = [.. RowPoliciesAfterVirtualFilters ?? [], policy]
            };
    }

    /// <summary>Typed variant of <see cref="WithMandatoryPredicate(string, IReadOnlyList{string}, IReadOnlyList{AppliedVirtualFilterBinding}?)"/>.</summary>
    public TableAccessDecision WithMandatoryPredicate(
        IRowPolicy policy,
        IReadOnlyList<string> appliedFilters,
        IReadOnlyList<AppliedVirtualFilterBinding>? appliedBindings = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(appliedFilters);
        if (MandatoryRowPredicateSql != null)
        {
            throw new InvalidOperationException("The decision already carries a Virtual Filter predicate.");
        }

        policy = policy.DistinctFrom(this);
        var projection = policy.Project();
        if (RowPolicy == null && !string.IsNullOrWhiteSpace(CombinedRowFilterSql))
        {
            return WithMandatoryPredicate(projection.Sql, appliedFilters, appliedBindings) with
            {
                RowFilterParameters = MergeStrict(RowFilterParameters, projection.Parameters)
            };
        }

        var next = RowPolicy == null ? policy : RowPolicy.And(policy);
        return WithPolicy(next) with
        {
            PerCellColumns = PerCellColumns?.WithNarrowing(policy),
            MandatoryRowPredicateSql = projection.Sql,
            MandatoryRowPolicy = policy,
            AppliedVirtualFilters = appliedFilters,
            AppliedVirtualFilterBindings = appliedBindings,
            RowFilterSqlBeforeVirtualFilters = CombinedRowFilterSql,
            RowPolicyBeforeVirtualFilters = RowPolicy,
            RowFiltersAfterVirtualFilters = null,
            RowPoliciesAfterVirtualFilters = null
        };
    }

    /// <summary>
    /// 02 item 3: the decision as the AST compiler may consume it. A decision whose row filter exists only as text, or whose text
    /// no longer equals the projection of its typed policy, is denied (no drift by construction). A decision without any row filter,
    /// and a denied decision, are returned unchanged.
    /// </summary>
    public TableAccessDecision RequireTypedRowPolicy()
    {
        if (!IsAllowed)
        {
            return this;
        }

        if (RowPolicy == null)
        {
            return string.IsNullOrWhiteSpace(CombinedRowFilterSql) && string.IsNullOrWhiteSpace(MandatoryRowPredicateSql)
                ? this
                : Denied(Table, TypedRowPolicyRequiredReason);
        }

        return string.Equals(CombinedRowFilterSql, RowPolicy.Project().Sql, StringComparison.Ordinal) && MandatoryFormsAgree()
            ? this
            : Denied(Table, TypedRowPolicyRequiredReason);
    }

    /// <summary>The text of the mandatory policy is the projection of its typed form, and the decision binds every parameter to the same value.</summary>
    private bool MandatoryFormsAgree()
    {
        if (MandatoryRowPredicateSql is null)
        {
            return true;
        }

        var text = MandatoryRowPolicy?.Project();
        return text is not null && string.Equals(text.Sql, MandatoryRowPredicateSql, StringComparison.Ordinal)
            && text.Parameters.All(p => RowFilterParameters is not null && RowFilterParameters.TryGetValue(p.Key, out var bound)
                && (bound is byte[] a && p.Value is byte[] b ? a.AsSpan().SequenceEqual(b) : Equals(bound, p.Value)));
    }

    /// <summary>
    /// The typed column masks (WP-X0f). Masked columns of the compiler path come from here; a mask that exists only as a dialect SQL
    /// string (rendered by the legacy consumers from the catalog rules) is not carried by the decision.
    /// </summary>
    public IColumnMaskPolicy? ColumnMasks { get; init; }

    /// <summary>
    /// WP-X0f, analogous to <see cref="RequireTypedRowPolicy"/>: a decision that masks a column (<see cref="ColumnAccessLevel.Mask"/>)
    /// without a typed mask for it is denied on the compiler path (fail closed). Catalog-sensitive columns that the decision does not
    /// list are covered by passing <paramref name="metadata"/>. A denied decision and a decision without masked columns are returned
    /// unchanged.
    /// </summary>
    public TableAccessDecision RequireTypedColumnMasks(TableMetadata? metadata = null)
    {
        if (!IsAllowed)
        {
            return this;
        }

        var masked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (column, level) in ColumnAccess)
        {
            if (level is ColumnAccessLevel.Mask or ColumnAccessLevel.RowDependent)
            {
                masked.Add(column);
            }
        }

        if (metadata != null)
        {
            foreach (var column in metadata.Columns)
            {
                if (GetEffectiveColumnAccess(column.ColumnName, metadata) == ColumnAccessLevel.Mask)
                {
                    masked.Add(column.ColumnName);
                }
            }
        }

        return masked.All(column => ColumnMasks?.HasMask(column) == true) ? this : Denied(Table, TypedColumnMaskRequiredReason);
    }

    /// <summary>Reason of a decision that the compiler path rejects because a masked column has no typed mask.</summary>
    public const string TypedColumnMaskRequiredReason = "A column mask is not available as a typed mask (fail-closed).";

    /// <summary>Reason of a decision that the compiler path rejects because its row filter is not (consistently) typed.</summary>
    public const string TypedRowPolicyRequiredReason = "The row-level policy is not available as a typed policy (fail-closed).";

    /// <summary>The same filter of the grants in another text form, for a decision without a typed policy; the other parts of the text stay.</summary>
    internal TableAccessDecision ReplaceConsentFilterText(string before, string after, Autheris.Domain.Model.ConsentRowFilterRecipe recipe) => this with
    {
        CombinedRowFilterSql = CombinedRowFilterSql?.Replace(before, after, StringComparison.Ordinal),
        ConsentFilterRecipe = recipe
    };

    /// <summary>
    /// The same decision with every typed row policy replaced by <paramref name="map"/> and the text and parameters projected again. The parts
    /// of a combined policy are mapped one by one, so the decision can still be split into the policies it was built from.
    /// </summary>
    internal TableAccessDecision MapRowPolicies(Func<IRowPolicy, IRowPolicy> map, Func<IPerCellColumnPolicy, IPerCellColumnPolicy> mapCells)
    {
        ArgumentNullException.ThrowIfNull(map);
        ArgumentNullException.ThrowIfNull(mapCells);
        var cells = PerCellColumns is null ? null : mapCells(PerCellColumns);
        if (RowPolicy is not { } current)
        {
            // One grant without a row scope: every row is visible, and the scopes of the other grants decide only about the cells.
            return ReferenceEquals(cells, PerCellColumns) ? this : this with { PerCellColumns = cells, ColumnSignatures = cells?.Signatures ?? ColumnSignatures };
        }

        var next = map(current);
        if (ReferenceEquals(next, current) && ReferenceEquals(cells, PerCellColumns))
        {
            return this;
        }

        var before = RowPolicyBeforeVirtualFilters is null ? null : map(RowPolicyBeforeVirtualFilters);
        var mandatory = MandatoryRowPolicy is null ? null : map(MandatoryRowPolicy);
        var after = RowPoliciesAfterVirtualFilters?.Select(map).ToList();
        return WithPolicy(next) with
        {
            PerCellColumns = cells,
            ColumnSignatures = ColumnSignatures is null ? null : cells?.Signatures ?? ColumnSignatures,
            RowPolicyBeforeVirtualFilters = before,
            RowFilterSqlBeforeVirtualFilters = before?.Project().Sql ?? RowFilterSqlBeforeVirtualFilters,
            MandatoryRowPolicy = mandatory,
            MandatoryRowPredicateSql = mandatory?.Project().Sql ?? MandatoryRowPredicateSql,
            RowPoliciesAfterVirtualFilters = after,
            RowFiltersAfterVirtualFilters = after?.Select(static p => p.Project().Sql).ToList() ?? RowFiltersAfterVirtualFilters,
        };
    }

    private TableAccessDecision WithPolicy(IRowPolicy next)
    {
        var projection = next.Project();
        var previous = RowPolicy?.Project().Parameters;
        var parameters = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in RowFilterParameters ?? new Dictionary<string, object?>())
        {
            if (previous == null || !previous.ContainsKey(name))
            {
                parameters[name] = value;
            }
        }

        foreach (var (name, value) in projection.Parameters)
        {
            parameters[name] = value;
        }

        return this with
        {
            RowPolicy = next,
            CombinedRowFilterSql = projection.Sql,
            RowFilterParameters = parameters
        };
    }

    private static IReadOnlyDictionary<string, object?> MergeStrict(
        IReadOnlyDictionary<string, object?>? left, IReadOnlyDictionary<string, object?> right)
    {
        var merged = new Dictionary<string, object?>(left ?? new Dictionary<string, object?>(), StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in right)
        {
            if (merged.TryGetValue(name, out var existing) && !Equals(existing, value))
            {
                throw new System.Security.SecurityException("Conflicting row-level security parameters.");
            }

            merged[name] = value;
        }

        return merged;
    }

    /// <summary>F-GOV-14 (M1): the (filter, binding) pairs behind <see cref="MandatoryRowPredicateSql"/>.</summary>
    public IReadOnlyList<AppliedVirtualFilterBinding>? AppliedVirtualFilterBindings { get; init; }

    /// <summary>F-GOV-14 (M1): the row filter before the Virtual Filter predicate was added (consent filters).</summary>
    public string? RowFilterSqlBeforeVirtualFilters { get; init; }

    /// <summary>F-GOV-14 (M1): row filters added after the Virtual Filter predicate (ABAC), in order.</summary>
    public IReadOnlyList<string>? RowFiltersAfterVirtualFilters { get; init; }

    /// <summary>
    /// Virtual filters (design 3.3): adds a restrictive predicate with AND. It narrows what the consents allow and can
    /// never be lifted by another consent (consent filters are combined with OR, this one is not). The applied pairs
    /// are kept so the gateway can enforce them itself (<see cref="WithoutEnforcedVirtualFilters"/>).
    /// </summary>
    public TableAccessDecision WithMandatoryPredicate(
        string predicateSql,
        IReadOnlyList<string> appliedFilters,
        IReadOnlyList<AppliedVirtualFilterBinding>? appliedBindings = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(predicateSql);
        ArgumentNullException.ThrowIfNull(appliedFilters);
        if (MandatoryRowPredicateSql != null)
        {
            throw new InvalidOperationException("The decision already carries a Virtual Filter predicate.");
        }

        return this with
        {
            CombinedRowFilterSql = Compose(CombinedRowFilterSql, predicateSql),
            MandatoryRowPredicateSql = predicateSql,
            AppliedVirtualFilters = appliedFilters,
            AppliedVirtualFilterBindings = appliedBindings,
            RowFilterSqlBeforeVirtualFilters = CombinedRowFilterSql,
            RowFiltersAfterVirtualFilters = null
        };
    }

    /// <summary>
    /// Adds a restrictive row filter with AND (<c>({combined}) AND ({added})</c>). Every code path that narrows the row
    /// filter of a decision after the Virtual Filter predicate must use this method, so the filter survives
    /// <see cref="WithoutEnforcedVirtualFilters"/>.
    /// </summary>
    public TableAccessDecision WithAdditionalRowFilter(string rowFilterSql)
    {
        if (string.IsNullOrWhiteSpace(rowFilterSql))
        {
            return this;
        }

        var combined = Compose(CombinedRowFilterSql, rowFilterSql);
        return MandatoryRowPredicateSql == null
            ? this with { CombinedRowFilterSql = combined }
            : this with { CombinedRowFilterSql = combined, RowFiltersAfterVirtualFilters = [.. RowFiltersAfterVirtualFilters ?? [], rowFilterSql] };
    }

    /// <summary>
    /// F-GOV-14 (M1): the residual decision once the gateway enforced the Virtual Filters itself. Only the Virtual
    /// Filter predicate is removed; every other row filter stays. Denies with
    /// <see cref="VirtualFilterEnforcementIncompleteCode"/> when <paramref name="enforced"/> is not exactly the set of
    /// applied pairs (by value identity, including the snapshot generation) or when the row filter text was changed
    /// without <see cref="WithAdditionalRowFilter"/>.
    /// </summary>
    public TableAccessDecision WithoutEnforcedVirtualFilters(IReadOnlyCollection<AppliedVirtualFilterBinding> enforced)
    {
        ArgumentNullException.ThrowIfNull(enforced);
        var applied = AppliedVirtualFilterBindings ?? [];
        if (MandatoryRowPredicateSql == null && applied.Count == 0 && enforced.Count == 0)
        {
            return this;
        }

        if (MandatoryRowPredicateSql == null || applied.Count == 0)
        {
            throw Incomplete("the decision does not identify the applied Virtual Filters");
        }

        var appliedKeys = applied.Select(a => a.Key).ToHashSet();
        var enforcedKeys = enforced.Select(e => e.Key).ToHashSet();
        if (!appliedKeys.SetEquals(enforcedKeys))
        {
            throw Incomplete("the enforcement does not cover exactly the applied Virtual Filters");
        }

        if (RowPolicy != null)
        {
            return WithoutEnforcedTyped();
        }

        var afters = RowFiltersAfterVirtualFilters ?? [];
        var expected = afters.Aggregate(Compose(RowFilterSqlBeforeVirtualFilters, MandatoryRowPredicateSql), Compose);
        if (!string.Equals(expected, CombinedRowFilterSql, StringComparison.Ordinal))
        {
            throw Incomplete("the row filter was changed outside the decision helpers");
        }

        var residual = afters.Aggregate(RowFilterSqlBeforeVirtualFilters, Compose);
        return this with
        {
            CombinedRowFilterSql = string.IsNullOrWhiteSpace(residual) ? null : residual,
            MandatoryRowPredicateSql = null,
            AppliedVirtualFilters = [],
            AppliedVirtualFilterBindings = [],
            RowFilterSqlBeforeVirtualFilters = null,
            RowFiltersAfterVirtualFilters = null
        };
    }

    private TableAccessDecision WithoutEnforcedTyped()
    {
        if (MandatoryRowPolicy == null || RowPolicy == null)
        {
            throw Incomplete("the Virtual Filter predicate was not added as a typed policy");
        }

        var afters = RowPoliciesAfterVirtualFilters ?? [];
        IRowPolicy? expected;
        IRowPolicy? residual;
        try
        {
            expected = RowPolicyBeforeVirtualFilters == null ? MandatoryRowPolicy : RowPolicyBeforeVirtualFilters.And(MandatoryRowPolicy);
            residual = RowPolicyBeforeVirtualFilters;
            foreach (var after in afters)
            {
                expected = expected.And(after);
                residual = residual == null ? after : residual.And(after);
            }
        }
        catch (System.Security.SecurityException)
        {
            throw Incomplete("the typed policies conflict");
        }

        if (!string.Equals(expected.Fingerprint, RowPolicy.Fingerprint, StringComparison.Ordinal) ||
            !string.Equals(expected.Project().Sql, CombinedRowFilterSql, StringComparison.Ordinal))
        {
            throw Incomplete("the row filter was changed outside the decision helpers");
        }

        var parameters = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var projected = RowPolicy.Project().Parameters;
        foreach (var (name, value) in RowFilterParameters ?? new Dictionary<string, object?>())
        {
            if (!projected.ContainsKey(name))
            {
                parameters[name] = value;
            }
        }

        if (residual != null)
        {
            foreach (var (name, value) in residual.Project().Parameters)
            {
                parameters[name] = value;
            }
        }

        return this with
        {
            RowPolicy = residual,
            CombinedRowFilterSql = residual?.Project().Sql,
            RowFilterParameters = parameters.Count == 0 ? null : parameters,
            MandatoryRowPredicateSql = null,
            MandatoryRowPolicy = null,
            RowPolicyBeforeVirtualFilters = null,
            RowPoliciesAfterVirtualFilters = null,
            AppliedVirtualFilters = [],
            AppliedVirtualFilterBindings = [],
            RowFilterSqlBeforeVirtualFilters = null,
            RowFiltersAfterVirtualFilters = null
        };
    }

    private GatewaySecurityException Incomplete(string why) =>
        new($"Virtual filters on '{Table}' are not enforced completely: {why}.", VirtualFilterEnforcementIncompleteCode);

    private static string? Compose(string? left, string? right) =>
        string.IsNullOrWhiteSpace(left) ? right : string.IsNullOrWhiteSpace(right) ? left : $"({left}) AND ({right})";

    /// <summary>
    /// True on an allow-only decision (see <c>AccessRequest.AllowOnly</c>): it carries no effective column facts, so every question about a
    /// column level is answered with <see cref="ColumnAccessLevel.Deny"/> (fail closed) instead of a level that was never computed.
    /// </summary>
    public bool ColumnStatesUnavailable { get; init; }

    public ColumnAccessLevel GetColumnAccess(string columnName)
    {
        if (ColumnStatesUnavailable)
        {
            return ColumnAccessLevel.Deny;
        }

        if (TryGetColumnAccess(columnName, out var lvl))
        {
            return lvl;
        }
        return HasUnconstrainedColumnAllow ? ColumnAccessLevel.Clear : ColumnAccessLevel.Deny;
    }

    /// <summary>
    /// The columns whose <c>Clear</c> in <see cref="ColumnAccess"/> is not a release (see <see cref="ColumnRuleOrigin"/>): it gives way to a
    /// classification or masking rule of the column. Compared ignoring case; <c>null</c> = none.
    /// </summary>
    public IReadOnlySet<string>? UnreleasedClearColumns { get; init; }

    /// <summary>True when a grant releases the column in clear, also while it is protected.</summary>
    public bool HasExplicitClear(string columnName) =>
        TryGetColumnAccess(columnName, out var lvl) && lvl == ColumnAccessLevel.Clear && UnreleasedClearColumns?.Contains(columnName) != true;

    /// <summary>
    /// The decision with every unreleased <c>Clear</c> of a protected column written as <c>Mask</c>, so that consumers of
    /// <see cref="ColumnAccess"/> see the effective level. Each of these columns gets the reason <see cref="SnapshotClearMaskedCode"/>.
    /// </summary>
    public TableAccessDecision WithSettledColumns(TableMetadata metadata)
    {
        if (!IsAllowed || UnreleasedClearColumns is not { Count: > 0 } unreleased)
        {
            return this;
        }

        var masked = unreleased
            .Where(c => GetColumnAccess(c) == ColumnAccessLevel.Clear && GetEffectiveColumnAccess(c, metadata) == ColumnAccessLevel.Mask)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (masked.Count == 0)
        {
            return this;
        }

        var access = new Dictionary<string, ColumnAccessLevel>(ColumnAccess, StringComparer.OrdinalIgnoreCase);
        masked.ForEach(c => access[c] = ColumnAccessLevel.Mask);
        return this with
        {
            ColumnAccess = access,
            Reasons = [.. Reasons, .. masked.Select(static c => new DecisionReason(DecisionStep.Narrowing, SnapshotClearMaskedCode, "Consent", null, c))]
        };
    }

    /// <summary>Reason code of a column that a grant recorded as clear while it was unprotected and that is masked now.</summary>
    public const string SnapshotClearMaskedCode = "SNAPSHOT_CLEAR_MASKED";

    private bool TryGetColumnAccess(string columnName, out ColumnAccessLevel level)
    {
        if (ColumnAccess.TryGetValue(columnName, out level))
        {
            return true;
        }

        if (ColumnAccess is Dictionary<string, ColumnAccessLevel> dict &&
            ReferenceEquals(dict.Comparer, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        var found = false;
        var strictest = ColumnAccessLevel.Clear;
        foreach (var (key, value) in ColumnAccess)
        {
            if (string.Equals(key, columnName, StringComparison.OrdinalIgnoreCase) &&
                (!found || RestrictivenessRank(value) < RestrictivenessRank(strictest)))
            {
                strictest = value;
                found = true;
            }
        }

        level = strictest;
        return found;
    }

    private static IReadOnlyDictionary<string, ColumnAccessLevel> NormalizeColumnAccess(
        IReadOnlyDictionary<string, ColumnAccessLevel>? raw)
    {
        if (raw is null)
        {
            return new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        }

        if (raw is Dictionary<string, ColumnAccessLevel> dict &&
            ReferenceEquals(dict.Comparer, StringComparer.OrdinalIgnoreCase))
        {
            return dict;
        }

        var normalized = new Dictionary<string, ColumnAccessLevel>(raw.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in raw)
        {
            if (!normalized.TryGetValue(key, out var existing) || RestrictivenessRank(value) < RestrictivenessRank(existing))
            {
                normalized[key] = value;
            }
        }

        return normalized;
    }

    private static int RestrictivenessRank(ColumnAccessLevel level) => level switch
    {
        ColumnAccessLevel.Deny => 0,
        ColumnAccessLevel.Mask => 1,
        ColumnAccessLevel.RowDependent => 2,
        ColumnAccessLevel.Clear => 3,
        _ => -1
    };

    /// <summary>
    /// SEC H-10/C-03: Single source of truth for the effective access level of a column, used for projection AND filtering.
    /// Deny stays Deny; catalog-sensitive columns (classified or carrying a column mask rule) are masked unless a grant releases them (<see cref="HasExplicitClear"/>).
    /// Filtering on a column is only permitted when this method returns <see cref="ColumnAccessLevel.Clear"/>.
    /// </summary>
    public ColumnAccessLevel GetEffectiveColumnAccess(string columnName, TableMetadata? metadata)
    {
        var access = GetColumnAccess(columnName);
        if (access == ColumnAccessLevel.Deny)
        {
            return ColumnAccessLevel.Deny;
        }

        if (access == ColumnAccessLevel.RowDependent)
        {
            return ColumnAccessLevel.Mask;
        }

        var readsAsOwner = access == ColumnAccessLevel.Clear && Grants.Any(static g => g.Source == GrantSourceKind.Owner);
        if (!readsAsOwner
            && (ColumnPolicy?.MaskingRules ?? metadata?.ColumnMaskingRules)?.TryGetValue(columnName, out var rule) == true
            && rule.AwaitingDecision)
        {
            return ColumnAccessLevel.Mask;
        }

        // a restricted-scope caller also needs the scope-specific clearance, not only the base Clear.
        var explicitClear = HasExplicitClear(columnName) || readsAsOwner;
        if (IsColumnSensitive(columnName, metadata)
            && (!explicitClear || (ScopeClearance is { } clearance && !clearance.Permits(columnName))))
        {
            return ColumnAccessLevel.Mask;
        }

        return access;
    }

    /// <summary>True when the catalog marks the column sensitive via classifications (or legacy fallback when unclassified).</summary>
    public static bool IsCatalogSensitive(string columnName, TableMetadata? metadata) =>
        ClassificationMetadata.IsColumnSensitive(metadata, columnName);

    /// <summary>
    /// Whether <paramref name="columnName"/> is sensitive for this decision: from the effective facts the decision point attached
    /// (<see cref="ColumnPolicy"/>), else from <paramref name="metadata"/>.
    /// </summary>
    public bool IsColumnSensitive(string columnName, TableMetadata? metadata) =>
        ColumnPolicy is { } policy ? policy.IsProtected(columnName) : IsCatalogSensitive(columnName, metadata);

    /// <summary>
    /// The one rule for a channel that hands out the data unprocessed (a proxy or a file catalog) and so can neither filter rows nor
    /// mask or drop a column: true when the decision restricts rows (row filter, typed row policy, mandatory predicate, per-cell columns)
    /// or any column of <paramref name="metadata"/> (including a column that only carries a masking rule) is not plainly in clear.
    /// </summary>
    public bool RestrictsRawAccess(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        return HasRowFilter
            || PerCellColumns is not null
            || ColumnAccess.Values.Any(static level => level != ColumnAccessLevel.Clear)
            || !HasUnconstrainedColumnAllow
            || metadata.Columns.Any(column => GetEffectiveColumnAccess(column.ColumnName, metadata) != ColumnAccessLevel.Clear)
            || (ColumnPolicy?.MaskingRules ?? metadata.ColumnMaskingRules).Keys.Any(column => GetEffectiveColumnAccess(column, metadata) != ColumnAccessLevel.Clear);
    }

    /// <summary>
    /// The decision of a caller whom the table baseline already admits, derived from the consent-stage decision with <c>with</c> so that
    /// every other member the consent stage set (epochs, restricted-scope clearance, explicit restrictions) is kept. Only the row and
    /// column outcome of the grants is replaced: the baseline gives every row and every column, narrowed by the explicit restrictions.
    /// </summary>
    public TableAccessDecision AsBaselineAllow(
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        string? rowFilterSql,
        Autheris.Domain.Model.ConsentRowFilterRecipe? filterRecipe,
        IReadOnlyList<DecisionGrantRef> grants,
        IReadOnlyList<DecisionReason> reasons,
        Autheris.Domain.Model.RestrictedScopeClearance? scopeClearance) =>
        this with
        {
            IsAllowed = true,
            DeniedReasons = [],
            DenialKind = TableAccessDenialKind.None,
            IsTransientFailure = false,
            ColumnAccess = columnAccess,
            HasUnconstrainedColumnAllow = true,
            CombinedRowFilterSql = rowFilterSql,
            RowFilterParameters = null,
            RowPolicy = null,
            ConsentFilterRecipe = filterRecipe,
            ColumnSignatures = null,
            RowDependentColumns = null,
            PerCellColumns = null,
            ColumnMasks = null,
            CallerAttributes = null,
            Grants = grants,
            Reasons = reasons,
            ScopeClearance = ScopeClearance ?? scopeClearance
        };

    /// <summary>
    /// true when the column is catalog-sensitive with an explicit<c>Clear</c> that the restricted-scope clearance does not
    /// permit, so the effective level is <c>Mask</c> only because of the scope restriction (used to tell a caller what to request).
    /// </summary>
    public bool IsMaskedByScopeRestriction(string columnName, TableMetadata? metadata) =>
        ScopeClearance is { } clearance
        && HasExplicitClear(columnName)
        && IsColumnSensitive(columnName, metadata)
        && !clearance.Permits(columnName);

    public static TableAccessDecision Denied(TableIdentifier table, params string[] reasons) =>
        new(table, false, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), null, reasons, false) { DenialKind = TableAccessDenialKind.Policy };

    public static TableAccessDecision Allowed(
        TableIdentifier table,
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        string? rowFilterSql = null,
        bool hasUnconstrainedColumnAllow = false,
        IReadOnlyDictionary<string, object?>? rowFilterParameters = null) =>
        new(table, true, columnAccess, rowFilterSql, Array.Empty<string>(), hasUnconstrainedColumnAllow, rowFilterParameters);
}

public enum DecisionStep
{
    Precondition,
    Protection,
    ExplicitDeny,
    Grant,
    Narrowing,
    DefaultDeny
}

public enum GrantSourceKind
{
    ConsentRequest = 0,
    AccessProfile = 1,
    Owner = 2,
    Bulk = 3,
    Declarative = 4,
    AccessPlan = 5,
    OpenMetadataSync = 6,

    /// <summary>No grant: the protection class of the table allows the read. The id names the class and the kind of caller.</summary>
    ProtectionClass = 7
}

public readonly record struct DecisionReason(
    DecisionStep Step,
    string Code,
    string? SourceKind,
    string? SourceId,
    string? Column = null);

public readonly record struct DecisionGrantRef(
    string GrantId,
    GrantSourceKind Source,
    DateTimeOffset ValidFrom,
    DateTimeOffset? ValidUntil = null)
{
    /// <summary>The start of the grant; null for a read by the protection class, which has none.</summary>
    internal DateTimeOffset? GrantedFrom => Source == GrantSourceKind.ProtectionClass ? null : ValidFrom;
}

public sealed record MaskedColumnAuditEntry(
    [property: System.Text.Json.Serialization.JsonPropertyName("column")] string Column,
    [property: System.Text.Json.Serialization.JsonPropertyName("classifications")] IReadOnlyList<string> Classifications,
    [property: System.Text.Json.Serialization.JsonPropertyName("maskFunction")] string MaskFunction,
    [property: System.Text.Json.Serialization.JsonPropertyName("keyRef")] string? KeyRef = null);

/// <summary>The column whose row policy value does not fit, and the grants that contributed to the decision.</summary>
internal sealed record RowPolicyMisfit(string Column, IReadOnlyList<string> GrantIds);
