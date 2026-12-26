namespace Autheris.Application.VirtualFilters;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.VirtualFilters.Federation;

/// <summary>One caller and one object for the virtual filter resolution.</summary>
public sealed record MandatoryFilterQuery(
    Sid UserSid,
    IReadOnlySet<Sid> GroupSids,
    IReadOnlySet<string> Roles,
    TableMetadata Metadata,
    FilterObjectKinds ObjectKind = FilterObjectKinds.Relation,
    IReadOnlySet<Sid>? AllUserSids = null);

/// <summary>
/// Result of the virtual filter resolution: nothing, a deny (object uncovered, or a filter could not be evaluated),
/// or a predicate (AND of the applying filters, in the target dialect, over the alias <c>autheris_target</c>).
/// </summary>
public sealed record MandatoryFilterOutcome(bool IsDenied, string? DenyReason, string? PredicateSql, IReadOnlyList<string> AppliedFilters)
{
    public static readonly MandatoryFilterOutcome None = new(false, null, null, Array.Empty<string>());

    public static MandatoryFilterOutcome Deny(string reason) => new(true, reason, null, Array.Empty<string>());

    /// <summary>F-GOV-14 (M1): the effective (filter, binding) pairs behind <see cref="PredicateSql"/>, one per identity.</summary>
    public IReadOnlyList<AppliedVirtualFilterBinding> AppliedBindings { get; init; } = Array.Empty<AppliedVirtualFilterBinding>();

    /// <summary>
    /// WP-X0g: the typed form of <see cref="PredicateSql"/> (every key value a bound policy parameter), or null when a predicate
    /// builder has no typed form. The text stays for the legacy consumers until X1.
    /// </summary>
    public TrinoSqlEngine.Governance.PolicyPredicate? TypedPredicate { get; init; }

    /// <summary>
    /// 129 (A-1, A-4): the caller attributes the typed predicate needs bound (its slots). Names only: the memoized outcome never holds a
    /// value, so it can be served to the next caller with the same key tuple (BC-129-05).
    /// </summary>
    public IReadOnlyList<string> CallerAttributes { get; init; } = Array.Empty<string>();

    /// <summary>
    /// 129 (BC-129-05): a filter with caller placeholders contributes the constant<c>(1 = 0)</c> to <see cref="PredicateSql"/>. Without a typed
    /// predicate the text is not authoritative for it, so the decision point denies the table instead of falling back to the text.
    /// </summary>
    public bool CallerAttributesTextConstant { get; init; }

    public bool Equals(MandatoryFilterOutcome? other) =>
        other is not null && IsDenied == other.IsDenied && DenyReason == other.DenyReason &&
        PredicateSql == other.PredicateSql && TypedPredicate?.Fingerprint == other.TypedPredicate?.Fingerprint && AppliedFilters.SequenceEqual(other.AppliedFilters) &&
        AppliedBindings.SequenceEqual(other.AppliedBindings) && CallerAttributes.SequenceEqual(other.CallerAttributes) &&
        CallerAttributesTextConstant == other.CallerAttributesTextConstant;

    public override int GetHashCode() => HashCode.Combine(IsDenied, DenyReason, PredicateSql);
}

/// <summary>Why one binding of a profile applies to an object or not (phase 6, effective-filters).</summary>
public sealed record BindingExplanation(
    string Filter,
    string Pattern,
    bool Applies,
    string? Reason,
    IReadOnlyList<string> MissingColumns,
    string? SupersededBy);

/// <summary>One profile of the caller and its effect on the object.</summary>
public sealed record ProfileExplanation(string Profile, string Scope, bool InScope, UncoveredPolicy? Uncovered, IReadOnlyList<BindingExplanation> Bindings);

/// <summary>Full explanation of the virtual filter resolution for one caller and one object.</summary>
public sealed record MandatoryFilterExplanation(long Generation, MandatoryFilterOutcome Outcome, IReadOnlyList<ProfileExplanation> Profiles)
{
    /// <summary>allow (no or applying filters), deny (an evaluation error) or unmatched-deny (uncovered object).</summary>
    public string Decision => !Outcome.IsDenied ? "allow" : Outcome.DenyReason?.Contains("uncovered", StringComparison.Ordinal) == true ? "unmatched-deny" : "deny";
}

/// <summary>Current virtual filters and profiles; reloads when the generation changes.</summary>
public interface IVirtualFilterSnapshotProvider
{
    ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default);

    /// <summary>Forces the next <see cref="GetAsync"/> to compare the generation (after a local write).</summary>
    void Invalidate();
}

/// <summary>
/// A snapshot source that also knows the enforceable snapshot: SQL filters whose referenced tables left the governance container recorded
/// when they were saved are dropped (a profile that binds one denies until it is saved again).
/// </summary>
public interface IEnforceableVirtualFilterSnapshots
{
    ValueTask<VirtualFilterSnapshot> GetEnforceableAsync(CancellationToken ct = default);
}

/// <summary>Every enforcement path reads the snapshot from here; a provider without ownership data serves the plain snapshot.</summary>
public static class VirtualFilterSnapshotProviderExtensions
{
    public static ValueTask<VirtualFilterSnapshot> GetEnforceableAsync(this IVirtualFilterSnapshotProvider provider, CancellationToken ct = default) =>
        provider is IEnforceableVirtualFilterSnapshots enforceable ? enforceable.GetEnforceableAsync(ct) : provider.GetAsync(ct);
}

/// <summary>SQL of one applying filter for one object (dialect of the object's data source, alias <c>autheris_target</c>).</summary>
public interface IVirtualFilterPredicateBuilder
{
    string Build(VirtualFilter filter, FilterBinding binding, TableMetadata target, DatabaseDialect dialect);

    /// <summary>
    /// WP-X0g: typed form of <see cref="Build"/>; its policy parameters are named <paramref name="parameterPrefix"/> plus a counter so
    /// that predicates of several filters merge. Null (the default) means the builder has no typed form and the resolver keeps the text only.
    /// </summary>
    TrinoSqlEngine.Governance.PolicyPredicate? BuildTyped(
        VirtualFilter filter, FilterBinding binding, TableMetadata target, DatabaseDialect dialect, string parameterPrefix) => null;
}

/// <summary>Restrictive row predicates from virtual filters (design 3.3): never grants, only narrows.</summary>
public interface IMandatoryRowFilterResolver
{
    ValueTask<MandatoryFilterOutcome> ResolveAsync(MandatoryFilterQuery query, CancellationToken ct = default);

    /// <summary>
    /// Whether any Virtual Filter profile exists. A caller without a subject identity cannot be matched to a
    /// grantee, so a channel that would otherwise substitute an anonymous identity must deny when this is true. An
    /// implementation that cannot tell answers true (fail closed).
    /// </summary>
    ValueTask<bool> HasActiveProfilesAsync(CancellationToken ct = default);
}

/// <summary>Explicit "no virtual filters" (tests and tools); production wiring always uses <see cref="MandatoryRowFilterResolver"/>.</summary>
public sealed class NullMandatoryRowFilterResolver : IMandatoryRowFilterResolver
{
    public static readonly NullMandatoryRowFilterResolver Instance = new();

    public ValueTask<MandatoryFilterOutcome> ResolveAsync(MandatoryFilterQuery query, CancellationToken ct = default) =>
        ValueTask.FromResult(MandatoryFilterOutcome.None);

    public ValueTask<bool> HasActiveProfilesAsync(CancellationToken ct = default) => ValueTask.FromResult(false);
}

/// <summary>Marker recorded for a referenced table that is in no valid container.</summary>
public static class ReferencedContainerKeys
{
    public const string Unassigned = "unassigned";
}

/// <summary>Columns a filter needs on the protected object.</summary>
public static class VirtualFilterColumns
{
    /// <summary>
    /// The key columns (renamed by the binding's column map) and, when the filter has a validity window, the binding's
    /// time column. A window without a time column cannot be enforced and is rejected (fail closed).
    /// </summary>
    public static IReadOnlyList<string> RequiredTargetColumns(VirtualFilter filter, FilterBinding binding)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(binding);

        if (filter.Sql != null)
        {
            if (binding.ColumnMap is { Count: > 0 } || binding.TimeColumn != null)
            {
                throw new InvalidOperationException($"The virtual filter '{filter.Name}' is defined in sql; a column map or time column does not apply to it.");
            }

            return filter.SqlTargetColumns;
        }

        var columns = filter.TargetKeyColumns
            .Select(key => binding.ColumnMap != null && binding.ColumnMap.TryGetValue(key, out var mapped) ? mapped : key)
            .ToList();

        if (filter.ValidFromColumn != null || filter.ValidToColumn != null)
        {
            if (binding.TimeColumn == null)
            {
                throw new InvalidOperationException($"The virtual filter '{filter.Name}' has a validity window; its binding needs a time column.");
            }

            columns.Add(binding.TimeColumn);
        }

        return columns;
    }
}

/// <summary>
/// Virtual filters, phase 3: resolves the restrictive predicate for a caller and an object from the caller's access
/// profiles. A binding applies when its pattern (or the profile scope) matches the object, the object kind is
/// included, the object lies in the filter's data source and has every column the filter needs. Applying filters are
/// combined with AND (sorted by name, order of configuration has no effect); <c>supersedes</c> removes a replaced
/// filter where both apply. An object in a profile's scope that no binding covers follows the profile's uncovered
/// policy. Any evaluation error denies (fail closed). Results are memoized per generation.
/// </summary>
public sealed class MandatoryRowFilterResolver : IMandatoryRowFilterResolver
{
    private readonly IVirtualFilterSnapshotProvider _snapshots;
    private readonly IVirtualFilterPredicateBuilder _predicates;
    // bounded per-user memo (5,000 users x 100 tables would otherwise grow to hundreds of MB); a miss re-resolves.
    private readonly Autheris.Application.State.Caching.BoundedCache<VirtualFilterMemoKey, MandatoryFilterOutcome> _memo = new(50_000);
    private readonly Autheris.Application.State.Caching.BoundedCache<string, ObjectPattern> _patterns = new(10_000, comparer: StringComparer.Ordinal);
    private readonly ITableMetadataRepository? _catalog;
    private readonly SqlDataSourceOptions? _dataSources;
    private long _memoGeneration = -1;
    private long _memoClearedAtTick = Environment.TickCount64;

    /// <summary>
    /// VF-08: the memo is keyed by the virtual filter generation only, so catalog changes (table columns, source type)
    /// do not invalidate it. Entries therefore live at most this long.
    /// </summary>
    internal TimeSpan MemoTtl { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Test seam: how pattern texts are parsed, so tests can simulate a regex match timeout deterministically.</summary>
    internal Func<string, ObjectPattern> PatternParser { get; set; } = ObjectPattern.Parse;

    /// <param name="snapshots">Current filters and profiles.</param>
    /// <param name="predicates">Builds the SQL of one applying filter.</param>
    /// <param name="catalog">
    /// SR-L-11: the catalog of the source tables of the filters. Production wiring always supplies it; tests may leave it out.
    /// </param>
    /// <param name="options">Gateway options.</param>
    public MandatoryRowFilterResolver(
        IVirtualFilterSnapshotProvider snapshots,
        IVirtualFilterPredicateBuilder predicates,
        ITableMetadataRepository? catalog = null,
        Microsoft.Extensions.Options.IOptions<GatewayOptions>? options = null)
    {
        _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));
        _predicates = predicates ?? throw new ArgumentNullException(nameof(predicates));
        _catalog = catalog;
        _dataSources = options?.Value?.DataSources;
    }

    public async ValueTask<MandatoryFilterOutcome> ResolveAsync(MandatoryFilterQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        VirtualFilterSnapshot snapshot;
        try
        {
            snapshot = await _snapshots.GetEnforceableAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Without the current filters nothing can be decided safely.
            return MandatoryFilterOutcome.Deny($"Virtual filters could not be loaded ({ex.GetType().Name}).");
        }

        if (snapshot.Profiles.Count == 0)
        {
            return MandatoryFilterOutcome.None;
        }

        var nowTick = Environment.TickCount64;
        var generationChanged = Interlocked.Exchange(ref _memoGeneration, snapshot.Generation) != snapshot.Generation;
        if (generationChanged || nowTick - Interlocked.Read(ref _memoClearedAtTick) >= (long)MemoTtl.TotalMilliseconds)
        {
            Interlocked.Exchange(ref _memoClearedAtTick, nowTick);
            _memo.Clear();
            TargetPatternMatcher.ClearCache();
        }

        var key = new VirtualFilterMemoKey(snapshot.Generation, query);
        if (_memo.TryGetValue(key, out var cached))
        {
            return cached;
        }

        var outcome = Resolve(snapshot, query, trace: null);
        _memo[key] = outcome;
        return outcome;
    }

    public async ValueTask<bool> HasActiveProfilesAsync(CancellationToken ct = default)
    {
        try
        {
            var snapshot = await _snapshots.GetAsync(ct).ConfigureAwait(false);
            return snapshot.Profiles.Any(p => p.Status == FilterApprovalStatus.Active);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return true;   // without the current profiles nothing can be ruled out (fail closed)
        }
    }

    /// <summary>Same resolution as <see cref="ResolveAsync"/>, with the reason for every profile and binding (no memo).</summary>
    public async ValueTask<MandatoryFilterExplanation> ExplainAsync(MandatoryFilterQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var snapshot = await _snapshots.GetEnforceableAsync(ct).ConfigureAwait(false);
        var trace = new List<ProfileExplanation>();

        var outcome = Resolve(snapshot, query, trace);
        return new MandatoryFilterExplanation(snapshot.Generation, outcome, trace);
    }

    private MandatoryFilterOutcome Resolve(VirtualFilterSnapshot snapshot, MandatoryFilterQuery query, List<ProfileExplanation>? trace)
    {
        var table = query.Metadata.Identifier;
        var selection = HardPolicySelector.Select(
            snapshot,
            query.UserSid,
            query.GroupSids,
            query.AllUserSids,
            query.Metadata,
            query.ObjectKind,
            allowCrossSourceKeySet: trace != null, // the reads enforce such a key set themselves; the explanation has to name it
            Pattern,
            withTrace: trace != null);
        trace?.AddRange(selection.Trace);
        if (selection.Denial is { } denial)
        {
            return MandatoryFilterOutcome.Deny($"{denial.TextPrefix}: {denial.Detail}");
        }

        var effective = selection.Effective;
        if (effective.Count == 0)
        {
            return MandatoryFilterOutcome.None;
        }

        string? currentFilter = null;
        try
        {
            var parts = new List<string>(effective.Count);
            var typedParts = new List<TrinoSqlEngine.Governance.PolicyPredicate>(effective.Count);
            bool typedComplete = true;
            var distinctPredicates = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < effective.Count; i++)
            {
                var (filter, binding, _) = effective[i];
                currentFilter = filter.Name;
                if (filter.EvaluationMode == RowPolicyEvaluationMode.KeySet && query.Metadata.Table?.DataSourceType != DataSourceType.HttpDeclarative
                    && !string.Equals(table.Domain, filter.Source, StringComparison.OrdinalIgnoreCase))
                {
                    continue; // its keys come from another source: there is no predicate over this source to show
                }

                var pred = _predicates.Build(filter, binding, query.Metadata, query.Metadata.Dialect);

                // The prefix carries the position in the effective order, so parameter names of different filters never collide;
                // an exception here denies (fail closed), it never falls back to the text.
                var typedPrefix = $"{SqlFilterCompiler.DefaultTypedParameterPrefix}{i}_";
                var typed = _predicates.BuildTyped(filter, binding, query.Metadata, query.Metadata.Dialect, typedPrefix);
                // A caller attribute filter's text is the constant (1 = 0) for every such filter: dedupe by filter and binding, never by text (two different
                // filters must both stay in the typed predicate).
                var dedupeKey = CallerPlaceholders.Contains(filter.Sql) ? $"{pred}\u0001{filter.Name}\u0001{binding.TargetPattern}" : pred;
                if (distinctPredicates.Add(dedupeKey))
                {
                    parts.Add(pred);
                    if (typed == null)
                    {
                        typedComplete = false;
                    }
                    else
                    {
                        typedParts.Add(typed);
                    }
                }
            }

            var predicate = parts.Count == 0 ? null : parts.Count == 1 ? parts[0] : string.Join(" AND ", parts.Select(p => $"({p})"));
            var appliedBindings = effective
                .Select(a => new AppliedVirtualFilterBinding(a.Filter, a.Binding, snapshot.Generation))
                .Distinct()
                .ToList();
            var callerAttributes = typedParts.SelectMany(Autheris.Application.Identity.Attributes.CallerAttributeBinder.SlotAttributes).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            return new MandatoryFilterOutcome(false, null, predicate, effective.Select(a => a.Filter.Name).Distinct(StringComparer.Ordinal).ToList())
            {
                AppliedBindings = appliedBindings,
                TypedPredicate = typedComplete && typedParts.Count > 0 ? typedParts.Aggregate((left, right) => left.And(right)) : null,
                CallerAttributes = callerAttributes,
                CallerAttributesTextConstant = effective.Any(a => CallerPlaceholders.Contains(a.Filter.Sql))
            };
        }
        catch (VirtualFilterBindingException ex)
        {
            return MandatoryFilterOutcome.Deny($"{ex.Code}: {ex.Message}");
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            return MandatoryFilterOutcome.Deny($"{VirtualFilterErrorCodes.BindingMisconfigured}: the filter '{currentFilter}' could not be evaluated for '{table.ToString()}' ({ex.Message}).");
        }
    }

    private ObjectPattern Pattern(string text) => _patterns.GetOrAdd(text, PatternParser);
}
