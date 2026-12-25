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
/// is reported as degraded and the replica stays ready.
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
        ReadRequiredVersionAsync = purgeStore.GetRequiredSchemaVersionAsync;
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

    /// <summary>The lowest version a build must know to serve next to the steps above the given version. Null: no step above it is compatible.</summary>
    internal Func<int, CancellationToken, Task<int>>? ReadRequiredVersionAsync { get; init; }

    private sealed record SchemaState(int Applied, int Required);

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
            var required = applied > _highestKnownVersion && !AllowNewerSchema && ReadRequiredVersionAsync is { } readRequired
                ? await readRequired(_highestKnownVersion, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false)
                : applied;
            state = new SchemaState(applied, required);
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

    private HealthCheckComponentResult Verdict(SchemaState state, bool reread)
    {
        var appliedMax = state.Applied;
        if (appliedMax > _highestKnownVersion && state.Required <= _highestKnownVersion)
        {
            return new HealthCheckComponentResult(
                ComponentName,
                true,
                $"degraded: governance schema version {appliedMax} is newer than this binary (max {_highestKnownVersion}); every newer step states that this binary may keep serving.",
                AffectsReadiness: true);
        }

        if (appliedMax > _highestKnownVersion && AllowNewerSchema)
        {
            return new HealthCheckComponentResult(
                ComponentName,
                true,
                $"degraded: governance schema version {appliedMax} is newer than this binary (max {_highestKnownVersion}); accepted by AllowNewerSchema.",
                AffectsReadiness: true);
        }

        if (appliedMax > _highestKnownVersion)
        {
            if (reread)
            {
                _logger?.LogError(
                    "Readiness failed: governance database schema version {AppliedVersion} exceeds binary maximum {KnownMax}.",
                    appliedMax,
                    _highestKnownVersion);
            }

            return new HealthCheckComponentResult(
                ComponentName,
                false,
                $"Governance schema version {appliedMax} is newer than this binary supports (max {_highestKnownVersion}).",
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
