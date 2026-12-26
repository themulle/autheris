using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Health;

/// <summary>
/// Fails readiness when the database schema version exceeds the highest governance migration step known to this binary,
/// preventing stale-code nodes from serving after a breaking purge or policy migration. That is a pod-local condition (replicas
/// running the newer binary can serve). The governance database itself is shared by all replicas: when a re-read fails or times
/// out, the last verdict stands, so a database outage never fails readiness once the schema was verified. Before the first
/// successful read the check is not ready.
/// Every step states the lowest schema version a build must know to serve next to it (<c>min_compatible_version</c> of the history). A
/// replica that satisfies all steps it does not know stays ready and reports degraded; a step without that statement is not compatible.
/// With <c>GovernanceDb:Migrations:AllowNewerSchema</c> (the setting that also lets this binary start against a newer schema) any newer schema
/// is reported as degraded and the replica stays ready; when a step states that this binary is too old, the detail names the step and its
/// reason and an error is logged.
/// </summary>
public sealed class GovernanceSchemaVersionReadinessCheck
{
    public const string ComponentName = "GovernanceSchemaVersion";

    private readonly Func<CancellationToken, Task<int>> _readAppliedMaxVersionAsync;
    private readonly int _highestKnownVersion;
    private readonly ILogger<GovernanceSchemaVersionReadinessCheck>? _logger;

    public GovernanceSchemaVersionReadinessCheck(
        MigrationPurgeStore purgeStore,
        IGovernanceSqlDialect dialect,
        IOptions<GatewayOptions> options,
        ILogger<GovernanceSchemaVersionReadinessCheck>? logger = null)
        : this(
            (purgeStore ?? throw new ArgumentNullException(nameof(purgeStore))).GetAppliedSchemaMaxVersionAsync,
            ResolveHighestKnownVersion(dialect ?? throw new ArgumentNullException(nameof(dialect))),
            logger)
    {
        ReadNewerStepsAsync = purgeStore.GetNewerSchemaStepsAsync;
        AllowNewerSchema = GovernanceMigrationRunnerBase.GetMigrationOptions(options).AllowNewerSchema;
    }

    public GovernanceSchemaVersionReadinessCheck(
        Func<CancellationToken, Task<int>> readAppliedMaxVersionAsync,
        int highestKnownVersion,
        ILogger<GovernanceSchemaVersionReadinessCheck>? logger = null)
    {
        _readAppliedMaxVersionAsync = readAppliedMaxVersionAsync ?? throw new ArgumentNullException(nameof(readAppliedMaxVersionAsync));
        _highestKnownVersion = Math.Max(1, highestKnownVersion);
        _logger = logger;
    }

    public int HighestKnownVersion => _highestKnownVersion;

    /// <summary>A schema newer than this binary keeps the replica ready (the operator states that every unknown step is additive).</summary>
    internal bool AllowNewerSchema { get; init; }

    /// <summary>Limit of one schema version read, well below the 5 s readiness probe timeout.</summary>
    internal TimeSpan ReadTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>The applied steps above the given version. Null: nothing is known about them, so none of them is compatible.</summary>
    internal Func<int, CancellationToken, Task<IReadOnlyList<NewerSchemaStep>>>? ReadNewerStepsAsync { get; init; }

    /// <param name="Applied">The highest applied version.</param>
    /// <param name="Refusing">The newer step that does not allow this binary, the most demanding one first; null when all allow it.</param>
    private sealed record SchemaState(int Applied, NewerSchemaStep? Refusing);

    private int _overrideLoggedFor;

    // last successful read; null = never verified in this process
    private SchemaState? _last;

    public async Task<HealthCheckComponentResult> EvaluateAsync(CancellationToken ct = default)
    {
        SchemaState state;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(ReadTimeout);
        try
        {
            var applied = await _readAppliedMaxVersionAsync(timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
            state = new SchemaState(applied, applied > _highestKnownVersion ? await FindRefusingStepAsync(applied, timeout.Token).ConfigureAwait(false) : null);
            Volatile.Write(ref _last, state);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var last = Volatile.Read(ref _last);
            if (last is null)
            {
                _logger?.LogWarning(ex, "Governance schema version readiness check failed before the first successful verification.");
                return new HealthCheckComponentResult(ComponentName, false, "Governance schema version not verified yet.", AffectsReadiness: true);
            }

            // The shared governance database is unreachable: keep the last verdict (degraded detail, no readiness change).
            _logger?.LogDebug(ex, "Governance schema version re-read failed; keeping the last verified version {AppliedVersion}.", last.Applied);
            return Verdict(last, reread: false);
        }

        return Verdict(state, reread: true);
    }

    private async Task<NewerSchemaStep?> FindRefusingStepAsync(int applied, CancellationToken ct)
    {
        if (ReadNewerStepsAsync is not { } read)
        {
            return new NewerSchemaStep(applied, "unknown", null, null);
        }

        var steps = await read(_highestKnownVersion, ct).WaitAsync(ct).ConfigureAwait(false);
        if (steps.Count == 0)
        {
            return new NewerSchemaStep(applied, "unknown", null, null);
        }

        // A step that states its reason comes before one that states nothing.
        return steps
            .Where(s => !s.Allows(_highestKnownVersion))
            .OrderByDescending(static s => s.MinCompatibleVersion ?? 0)
            .ThenBy(static s => s.Version)
            .FirstOrDefault();
    }

    private static string Describe(NewerSchemaStep step) => step.MinCompatibleVersion is { } oldest
        ? $"step {step.Version:D4} ({step.Name}) states that only builds from schema version {oldest} on may keep serving: {step.Reason ?? "no reason given"}"
        : $"step {step.Version:D4} ({step.Name}) does not state which older builds may keep serving";

    private HealthCheckComponentResult Verdict(SchemaState state, bool reread)
    {
        var appliedMax = state.Applied;
        if (appliedMax > _highestKnownVersion && state.Refusing is null)
        {
            return new HealthCheckComponentResult(
                ComponentName,
                true,
                $"degraded: governance schema version {appliedMax} is newer than this binary (max {_highestKnownVersion}); every newer step states that this binary may keep serving.",
                AffectsReadiness: true);
        }

        if (state.Refusing is { } refusing && AllowNewerSchema)
        {
            if (refusing.MinCompatibleVersion is not null && Interlocked.Exchange(ref _overrideLoggedFor, appliedMax) != appliedMax)
            {
                _logger?.LogError(
                    "This replica serves next to governance schema version {AppliedVersion} only because of GovernanceDb:Migrations:AllowNewerSchema, although it is too old: {Step}. Upgrade it.",
                    appliedMax,
                    Describe(refusing));
            }

            return new HealthCheckComponentResult(
                ComponentName,
                true,
                $"degraded: governance schema version {appliedMax} is newer than this binary (max {_highestKnownVersion}); {Describe(refusing)}. Accepted by AllowNewerSchema.",
                AffectsReadiness: true);
        }

        if (state.Refusing is { } step)
        {
            if (reread)
            {
                _logger?.LogError(
                    "Readiness failed: governance database schema version {AppliedVersion} exceeds binary maximum {KnownMax}; {Step}.",
                    appliedMax,
                    _highestKnownVersion,
                    Describe(step));
            }

            return new HealthCheckComponentResult(
                ComponentName,
                false,
                $"Governance schema version {appliedMax} is newer than this binary supports (max {_highestKnownVersion}); {Describe(step)}.",
                AffectsReadiness: true);
        }

        return new HealthCheckComponentResult(
            ComponentName,
            true,
            reread
                ? $"Governance schema version {appliedMax} supported (binary max {_highestKnownVersion})."
                : $"degraded: governance schema version could not be re-read; last verified version {appliedMax} supported (binary max {_highestKnownVersion}).",
            AffectsReadiness: true);
    }

    public static int ResolveHighestKnownVersion(IGovernanceSqlDialect dialect)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        var engine = dialect is PostgreSqlGovernanceDialect ? "postgresql" : "sqlserver";
        var steps = SqlMigrationStep.LoadEmbedded(engine);
        return steps.Count == 0 ? 1 : steps.Max(s => s.Version);
    }
}
