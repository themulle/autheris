namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// F-SQL-02: Loads declared procedure contracts and activates them once all declared tables and policies satisfy
/// static declared-only governance rules (fail-closed, 503).
/// </summary>
public sealed class ProcedureRegistrationService : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan DisabledRetryInterval = TimeSpan.FromMinutes(1);

    private readonly record struct SyncedProcedureKey(string TenantId, string Name)
    {
        public bool Equals(SyncedProcedureKey other) =>
            string.Equals(TenantId, other.TenantId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Name, other.Name, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode()
        {
            var h = new HashCode();
            h.Add(TenantId, StringComparer.OrdinalIgnoreCase);
            h.Add(Name, StringComparer.OrdinalIgnoreCase);
            return h.ToHashCode();
        }
    }

    private readonly ProcedureDefinitionLoader _loader;
    private readonly IProcedureRegistry _registry;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<ProcedureRegistrationService>? _logger;
    private readonly ConcurrentDictionary<SyncedProcedureKey, string> _syncedHashes = new();
    private DateTimeOffset _lastScan = DateTimeOffset.MinValue;

    public ProcedureRegistrationService(
        ProcedureDefinitionLoader loader,
        IProcedureRegistry registry,
        IServiceScopeFactory scopeFactory,
        IOptions<GatewayOptions> options,
        ILogger<ProcedureRegistrationService>? logger = null)
    {
        _loader = loader ?? throw new ArgumentNullException(nameof(loader));
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger;
    }

    /// <summary>
    /// Loads the declarations synchronously so a legacy <c>*.proc.sql</c> file stops the host start.
    /// Any other load failure only logs; no endpoint is registered then (fail-closed).
    /// </summary>
    public override Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            _loader.LoadFromDirectory();
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException or InvalidOperationException))
        {
            _logger?.LogError(ex, "Stored procedure declarations could not be loaded.");
        }

        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(PollInterval);
        do
        {
            try
            {
                await ValidateDueAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger?.LogError(ex, "Stored procedure validation round failed.");
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    /// <summary>Re-scans the directory and reconciles Git-synced declarations from the governance store, then validates all due entries.</summary>
    internal async Task ValidateDueAsync(CancellationToken ct)
    {
        // the directory is re-scanned once per revalidation interval, before validating: new and changed declarations
        // enter Pending, removed ones leave the registry.
        var interval = TimeSpan.FromMinutes(_options.Value.SqlEndpoints.Procedures.RevalidationIntervalMinutes);
        var now = DateTimeOffset.UtcNow;
        if (now - _lastScan >= interval)
        {
            _lastScan = now;
            _loader.Rescan();
        }

        using var scope = _scopeFactory.CreateScope();
        await ReconcileSyncedProceduresAsync(scope.ServiceProvider, ct).ConfigureAwait(false);

        var due = _registry.GetAll()
            .Where(r => r.State == ProcedureState.Pending
                || r.ValidatedAt == null
                || now - r.ValidatedAt >= (r.State == ProcedureState.Disabled ? DisabledRetryInterval : interval))
            .ToList();

        if (due.Count == 0)
        {
            return;
        }

        var audit = scope.ServiceProvider.GetService<IAuditLogRepository>();
        var tableRepository = scope.ServiceProvider.GetService<ITableMetadataRepository>();
        var virtualFilters = scope.ServiceProvider.GetService<IVirtualFilterSnapshotProvider>();
        VirtualFilterSnapshot? filterSnapshot = null;
        bool snapshotLoaded = false;

        foreach (var entry in due)
        {
            ct.ThrowIfCancellationRequested();

            if (entry.Definition.RlsMode == ProcedureRlsMode.SessionContext
                && entry.Definition.RowScopeKey.Count == 0
                && virtualFilters != null
                && !snapshotLoaded)
            {
                filterSnapshot = await virtualFilters.GetAsync(ct).ConfigureAwait(false);
                snapshotLoaded = true;
            }

            var outcome = await ProcedureContractValidator.ValidateAsync(
                entry.Definition, tableRepository, filterSnapshot, ct).ConfigureAwait(false);

            if (!outcome.IsValid || outcome.ValidationResult is null)
            {
                if (outcome.IsHardDisable)
                {
                    await MarkDisabledAsync(entry, [outcome.FailureCode!], audit, ct).ConfigureAwait(false);
                }
                else
                {
                    var reason = outcome.FailureDetail is null
                        ? outcome.FailureCode!
                        : $"{outcome.FailureCode}: {outcome.FailureDetail}";
                    _registry.TryMarkPending(entry.Definition, reason);
                }

                continue;
            }

            // Review P-7: only the exact definition that was snapshotted may be activated.
            if (!_registry.TryMarkActive(entry.Definition, outcome.ValidationResult))
            {
                continue;
            }

            if (entry.State != ProcedureState.Active)
            {
                _logger?.LogInformation("Declared procedure endpoint '{Endpoint}' activated.", entry.Definition.Name);
            }
        }
    }

    private async Task ReconcileSyncedProceduresAsync(IServiceProvider services, CancellationToken ct)
    {
        var repository = services.GetService<IProcedureDefinitionRepository>();
        if (repository is null)
        {
            return;
        }

        var activeRows = await repository.ListActiveAsync(ct).ConfigureAwait(false);
        var orderedRows = activeRows
            .OrderBy(static r => r.TenantId.Value, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static r => r.Name, StringComparer.OrdinalIgnoreCase);
        var presentKeys = new HashSet<SyncedProcedureKey>();
        foreach (var row in orderedRows)
        {
            ct.ThrowIfCancellationRequested();

            var key = new SyncedProcedureKey(row.TenantId.Value, row.Name);
            if (!presentKeys.Add(key))
            {
                continue;
            }

            if (_loader.IsDirectoryManaged(row.Name))
            {
                _syncedHashes.TryRemove(key, out _);
                continue;
            }

            if (_syncedHashes.TryGetValue(key, out var knownHash)
                && string.Equals(knownHash, row.YamlHash, StringComparison.Ordinal)
                && _registry.TryGet(row.TenantId, row.Name, out var existing)
                && string.Equals(existing?.Definition.TenantId, row.TenantId.Value, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                var definition = ProcedureDefinitionParser.ParseYaml(
                    row.YamlContent, row.Name, allowRlsNone: _loader.AllowRlsNone, maxTimeoutSeconds: _loader.MaxTimeoutSeconds)
                    with { TenantId = row.TenantId.Value };
                // Stored definitions were probed at sync time and the file loader never produces them; a source that is re-pointed
                // to another dialect is probed again at the next sync.
                var policyRejection = _loader.CheckPolicy(definition, admitPostgreSqlWrite: true);
                if (policyRejection != null)
                {
                    _logger?.LogWarning("Synced procedure declaration '{Procedure}' rejected: {Reason}", row.Name, policyRejection);
                    ForgetSynced(key);
                    continue;
                }

                _registry.Register(row.TenantId, definition);
                _syncedHashes[key] = row.YamlHash;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _logger?.LogWarning(ex, "Synced procedure declaration '{Procedure}' is invalid and was skipped.", row.Name);
                ForgetSynced(key);
            }
        }

        foreach (var known in _syncedHashes.Keys.Where(k => !presentKeys.Contains(k)).ToList())
        {
            ForgetSynced(known);
        }
    }

    private void ForgetSynced(SyncedProcedureKey key)
    {
        _syncedHashes.TryRemove(key, out _);
        if (!_loader.IsDirectoryManaged(key.Name))
        {
            _registry.Unregister(new TenantId(key.TenantId), key.Name);
        }
    }

    private async Task MarkDisabledAsync(
        RegisteredProcedure entry,
        IReadOnlyList<string> errors,
        IAuditLogRepository? audit,
        CancellationToken ct)
    {
        string reason = string.Join(" | ", errors.OrderBy(e => e, StringComparer.Ordinal));
        bool wasAlreadyDisabled = entry.State == ProcedureState.Disabled;

        if (!_registry.TryMarkDisabled(entry.Definition, reason))
        {
            return;
        }

        if (!wasAlreadyDisabled)
        {
            _logger?.LogWarning("Procedure endpoint '{Endpoint}' disabled: {Reason}", entry.Definition.Name, reason);
        }
        else if (!string.Equals(entry.DisabledReason, reason, StringComparison.Ordinal))
        {
            _logger?.LogDebug("Procedure endpoint '{Endpoint}' disabled reason changed: {Reason}", entry.Definition.Name, reason);
        }
        else
        {
            _logger?.LogDebug("Procedure endpoint '{Endpoint}' still disabled: {Reason}", entry.Definition.Name, reason);
        }

        if (audit != null && entry.State != ProcedureState.Disabled)
        {
            await audit.RecordAuditEventAsync(
                new AuditLogEntry
                {
                    TenantId = TenantId.Platform, // startup validation audit (DT-A-6)
                    EventType = "PROCEDURE_DISABLED",
                    ActorSid = new Sid("system:procedure-validator"),
                    TargetTable = entry.Definition.ProcedureName,
                    Decision = "DENY",
                    TraceId = Guid.NewGuid().ToString("N"),
                    DetailsJson = JsonSerializer.Serialize(new { endpoint = entry.Definition.Name, errors })
                },
                ct).ConfigureAwait(false);
        }
    }
}
