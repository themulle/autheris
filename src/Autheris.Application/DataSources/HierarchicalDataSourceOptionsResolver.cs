namespace Autheris.Application.DataSources;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Threading;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Options.Observability;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Thread-safe, zero-allocation hierarchical options resolver (BL-05).
/// Combines global defaults, safety ceilings, and per-source overrides into precomputed, immutable profiles.
/// Hot path lookups are lock-free O(1) against a <see cref="FrozenDictionary{TKey,TValue}"/>.
/// </summary>
public sealed class HierarchicalDataSourceOptionsResolver : IDataSourceOptionsResolver, IDisposable
{
    private readonly IOptionsMonitor<DataSourceConfigurationOptions> _dataSourceOptions;
    private readonly IOptionsMonitor<GatewayOptions>? _gatewayOptions;
    private readonly IOptionsMonitor<TelemetryOptions>? _telemetryOptions;
    private readonly IOptionsMonitor<DataSourceEnablementSettings>? _enablementOptions;
    private readonly ILogger<HierarchicalDataSourceOptionsResolver>? _logger;
    private readonly List<IDisposable> _subscriptions = new();
    private readonly object _syncRoot = new();

    // profiles and the default profile are swapped together as one immutable snapshot.
    private sealed record Snapshot(FrozenDictionary<string, EffectiveDataSourceProfile> Profiles, EffectiveDataSourceProfile DefaultProfile, FrozenSet<string> Enabled);

    private volatile Snapshot _snapshot = null!;
    private volatile Exception? _lastRebuildError;
    private long _generation;

    // The first snapshot is the ceiling for the whole process lifetime (guarded by _syncRoot): a reload can only remove sources. The
    // SQL pre-checks read the options bound at startup, so an addition or a changed default would otherwise enable a source on the gate
    // channels only.
    private bool _ceilingFixed;
    private string _ceilingDefault = string.Empty;
    private FrozenSet<string> _ceilingEnabled = FrozenSet<string>.Empty;

    /// <inheritdoc />
    public long Generation => Interlocked.Read(ref _generation);

    /// <inheritdoc />
    public bool IsConfigurationStale => _lastRebuildError is not null;

    /// <inheritdoc />
    public Exception? LastRebuildError => _lastRebuildError;

    public HierarchicalDataSourceOptionsResolver(
        IOptionsMonitor<DataSourceConfigurationOptions> dataSourceOptions,
        IOptionsMonitor<GatewayOptions>? gatewayOptions = null,
        IOptionsMonitor<TelemetryOptions>? telemetryOptions = null,
        ILogger<HierarchicalDataSourceOptionsResolver>? logger = null,
        IOptionsMonitor<DataSourceEnablementSettings>? enablementOptions = null)
    {
        _enablementOptions = enablementOptions;
        _dataSourceOptions = dataSourceOptions ?? throw new ArgumentNullException(nameof(dataSourceOptions));
        _gatewayOptions = gatewayOptions;
        _telemetryOptions = telemetryOptions;
        _logger = logger;

        Rebuild();

        var subConfig = _dataSourceOptions.OnChange(_ => RebuildKeepingLastGood());
        if (subConfig != null) _subscriptions.Add(subConfig);

        if (_gatewayOptions != null)
        {
            var subGateway = _gatewayOptions.OnChange(_ => RebuildKeepingLastGood());
            if (subGateway != null) _subscriptions.Add(subGateway);
        }
        if (_enablementOptions != null)
        {
            var subEnablement = _enablementOptions.OnChange(_ => RebuildKeepingLastGood());
            if (subEnablement != null) _subscriptions.Add(subEnablement);
        }
        if (_telemetryOptions != null)
        {
            var subTelemetry = _telemetryOptions.OnChange(_ => RebuildKeepingLastGood());
            if (subTelemetry != null) _subscriptions.Add(subTelemetry);
        }
    }

    /// <inheritdoc />
    public EffectiveDataSourceProfile Resolve(string? dataSourceName)
    {
        var snapshot = _snapshot;
        if (string.IsNullOrWhiteSpace(dataSourceName))
        {
            return snapshot.DefaultProfile;
        }

        if (snapshot.Profiles.TryGetValue(dataSourceName, out var profile))
        {
            return profile;
        }

        return snapshot.DefaultProfile;
    }

    /// <inheritdoc />
    public bool TryResolve(string? dataSourceName, out EffectiveDataSourceProfile profile)
    {
        var snapshot = _snapshot;
        if (string.IsNullOrWhiteSpace(dataSourceName))
        {
            profile = snapshot.DefaultProfile;
            return false;
        }

        if (snapshot.Profiles.TryGetValue(dataSourceName, out var resolved))
        {
            profile = resolved;
            return true;
        }

        profile = snapshot.DefaultProfile;
        return false;
    }

    /// <summary>
    /// a failed rebuild (for example an options source that throws) keeps the last good snapshot instead of failing open or
    /// leaving a half-built map.
    /// </summary>
    private void RebuildKeepingLastGood()
    {
        try
        {
            Rebuild();
        }
        catch (Exception ex)
        {
            _lastRebuildError = ex;
            _logger?.LogError(ex, "Failed to rebuild hierarchical data source options. Keeping last known good snapshot.");
        }
    }

    /// <inheritdoc />
    public bool IsEnabled(string? logicalName)
    {
        // O(1), allocation-free: an oversize or blank name is never enabled; the set holds the default plus the allowlist (OrdinalIgnoreCase)
        return !string.IsNullOrWhiteSpace(logicalName)
            && logicalName.Length <= DataSourceEnablement.MaxNameLength
            && _snapshot.Enabled.Contains(logicalName);
    }

    /// <inheritdoc />
    public string CanonicalName(string? dataSourceName)
    {
        var webSql = _gatewayOptions?.CurrentValue?.WebSql;
        return webSql == null
            ? string.IsNullOrWhiteSpace(dataSourceName) ? string.Empty : dataSourceName
            : DataSourceAllowlistGuard.MapDataSource(webSql, dataSourceName);
    }

    private void Rebuild()
    {
        lock (_syncRoot)
        {
            var config = _dataSourceOptions.CurrentValue ?? new DataSourceConfigurationOptions();
            var gateway = _gatewayOptions?.CurrentValue;
            var telemetry = _telemetryOptions?.CurrentValue;
            var ceilings = config.Ceilings ?? new DataSourceSafetyCeilingsOptions();

            var defaultProfile = BuildProfile(
                dataSourceName: "default",
                profileOptions: config.Defaults,
                fallbackDefaults: config.Defaults,
                connectionOptions: null,
                gateway: gateway,
                telemetry: telemetry,
                ceilings: ceilings,
                isGlobalDefault: true);

            var dict = new Dictionary<string, EffectiveDataSourceProfile>(StringComparer.OrdinalIgnoreCase);

            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (config.Profiles != null)
            {
                foreach (var name in config.Profiles.Keys)
                {
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        names.Add(name);
                    }
                }
            }

            if (gateway?.DataSources?.Connections != null)
            {
                foreach (var name in gateway.DataSources.Connections.Keys)
                {
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        names.Add(name);
                    }
                }
            }

            // 10 / decision 5: every configured WebSQL source name gets a profile built from Defaults, so a legitimately
            // configured source never reads as unknown. Explicit profiles are never overwritten (the map is keyed by name).
            AddWebSqlSourceNames(gateway?.WebSql, names);
            var enabledNames = ResolveEnabledNames(gateway);
            foreach (var enabled in enabledNames)
            {
                AddName(enabled, names);
            }

            foreach (var name in names)
            {
                DataSourceProfileOptions? profileOptions = null;
                config.Profiles?.TryGetValue(name, out profileOptions);

                DataSourceConnectionOptions? connOptions = null;
                gateway?.DataSources?.Connections?.TryGetValue(name, out connOptions);

                var profile = BuildProfile(
                    dataSourceName: name,
                    profileOptions: profileOptions,
                    fallbackDefaults: config.Defaults,
                    connectionOptions: connOptions,
                    gateway: gateway,
                    telemetry: telemetry,
                    ceilings: ceilings,
                    isGlobalDefault: false);

                dict[name] = profile;
            }

            var enabledSet = enabledNames.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
            _snapshot = new Snapshot(dict.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase), defaultProfile, enabledSet);
            _lastRebuildError = null;

            // after the swap: a cache that sees the new generation also sees the new snapshot
            Interlocked.Increment(ref _generation);
        }
    }

    /// <summary>
    /// The enabled names for the next snapshot. The dedicated enablement settings win; without them the gateway options are the source.
    /// The first snapshot is the ceiling: later reloads can only remove sources, an added name or a changed default name needs a restart
    /// (warned without any configured value). Settings that fail validation never replace the last good set; with no valid first
    /// snapshot nothing is enabled for the process lifetime.
    /// </summary>
    private IReadOnlyList<string> ResolveEnabledNames(GatewayOptions? gateway)
    {
        var settings = _enablementOptions is not null
            ? _enablementOptions.CurrentValue
            : gateway is null ? null : DataSourceEnablementSettings.From(gateway);

        var valid = settings is not null && DataSourceEnablement.TryValidate(settings, out _);
        if (!_ceilingFixed)
        {
            _ceilingFixed = true;
            if (!valid)
            {
                return [];
            }

            var first = DataSourceEnablement.EnabledNames(settings!);
            _ceilingDefault = settings!.DefaultDataSourceName;
            _ceilingEnabled = first.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
            return first;
        }

        if (!valid)
        {
            var reason = settings is null ? "missing settings" : DataSourceEnablement.TryValidate(settings, out var error) ? string.Empty : error;
            _logger?.LogWarning("Rejected a data source enablement reload ({Reason}). Keeping the last good enablement snapshot.", reason);
            return [.. _snapshot.Enabled];
        }

        var restartNeeded = !string.Equals(settings!.DefaultDataSourceName, _ceilingDefault, StringComparison.OrdinalIgnoreCase);
        var names = new List<string>(settings.Allowlist.Count + 1);
        if (!string.IsNullOrWhiteSpace(_ceilingDefault))
        {
            names.Add(_ceilingDefault);
        }

        foreach (var entry in settings.Allowlist)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            if (_ceilingEnabled.Contains(entry))
            {
                names.Add(entry);
            }
            else
            {
                restartNeeded = true;
            }
        }

        if (restartNeeded)
        {
            _logger?.LogWarning("A data source enablement reload added a source or changed the default data source. Restart required to apply additions or default changes; only removals apply live.");
        }

        return names;
    }

    private static void AddWebSqlSourceNames(WebSqlOptions? webSql, HashSet<string> names)
    {
        if (webSql == null)
        {
            return;
        }

        AddName(webSql.DefaultDataSourceName, names);

        if (webSql.DataSourceMappings != null)
        {
            foreach (var mapped in webSql.DataSourceMappings.Values)
            {
                AddName(mapped, names);
            }
        }

        if (webSql.TenantDataSourceAllowlist != null)
        {
            foreach (var list in webSql.TenantDataSourceAllowlist.Values)
            {
                if (list == null) continue;
                foreach (var name in list)
                {
                    AddName(name, names);
                }
            }
        }
    }

    private static void AddName(string? name, HashSet<string> names)
    {
        if (!string.IsNullOrWhiteSpace(name))
        {
            names.Add(name);
        }
    }

    /// <summary>Overall statement deadline when neither the profile nor <c>Defaults</c> sets <c>QueryTimeoutSeconds</c>.</summary>
    public const int DefaultQueryTimeoutSeconds = 300;

    private static EffectiveDataSourceProfile BuildProfile(
        string dataSourceName,
        DataSourceProfileOptions? profileOptions,
        DataSourceProfileOptions fallbackDefaults,
        DataSourceConnectionOptions? connectionOptions,
        GatewayOptions? gateway,
        TelemetryOptions? telemetry,
        DataSourceSafetyCeilingsOptions ceilings,
        bool isGlobalDefault)
    {
        // -------------------------------------------------------------------------
        // Dual administrative opt-in required for ceiling relaxation
        // -------------------------------------------------------------------------
        bool relaxed = (profileOptions?.AllowCeilingRelaxation == true) && ceilings.AllowGlobalCeilingRelaxation;

        // 1. Cost & Quota
        double rawCostMultiplier = profileOptions?.QueryCostMultiplier
            ?? fallbackDefaults.QueryCostMultiplier
            ?? 1.0;
        double costMultiplier = Math.Clamp(rawCostMultiplier, 0.01, 1000.0);

        int rawComplexity = profileOptions?.MaxAllowedComplexity
            ?? fallbackDefaults.MaxAllowedComplexity
            ?? 1000;
        int complexityCeiling = Math.Max(1, ceilings.MaxAllowedComplexityCeiling);
        int complexity = relaxed ? Math.Max(1, rawComplexity) : Math.Clamp(rawComplexity, 1, complexityCeiling);

        long rawBudget = profileOptions?.MaxAggregateRowBudget
            ?? fallbackDefaults.MaxAggregateRowBudget
            ?? 100_000L;
        long budgetCeiling = Math.Max(1L, ceilings.MaxAggregateRowBudgetCeiling);
        long budget = relaxed ? Math.Max(1L, rawBudget) : Math.Clamp(rawBudget, 1L, budgetCeiling);

        // the overall wall-clock deadline of a governed read (open, execute and streaming every row to the client); the per-call
        // command timeout is a separate, shorter busy timeout, so it is no fallback here.
        int rawQueryTimeout = profileOptions?.QueryTimeoutSeconds
            ?? fallbackDefaults.QueryTimeoutSeconds
            ?? DefaultQueryTimeoutSeconds;
        int queryTimeoutCeiling = Math.Max(1, ceilings.QueryTimeoutCeilingSeconds);
        int queryTimeoutSec = relaxed ? Math.Max(1, rawQueryTimeout) : Math.Clamp(rawQueryTimeout, 1, queryTimeoutCeiling);
        TimeSpan queryTimeout = TimeSpan.FromSeconds(queryTimeoutSec);

        // 2. Logging & Telemetry
        string rawLogLevel = profileOptions?.MinimumLogLevel
            ?? fallbackDefaults.MinimumLogLevel
            ?? telemetry?.DataSourceDefaults?.MinimumLogLevel
            ?? "Information";

        if (!Enum.TryParse<LogLevel>(rawLogLevel, ignoreCase: true, out var parsedLogLevel))
        {
            parsedLogLevel = LogLevel.Information;
        }

        // Telemetry redaction ceiling precedence
        bool allowStatementText = (telemetry?.Redaction?.AllowStatementText ?? true) && (gateway?.Logging?.AllowStatementText ?? true);
        bool rawLogSql = profileOptions?.LogGeneratedSql
            ?? fallbackDefaults.LogGeneratedSql
            ?? gateway?.Logging?.LogGeneratedSql
            ?? false;
        bool logSql = allowStatementText && rawLogSql;

        double rawRatio = profileOptions?.SamplingRatio
            ?? fallbackDefaults.SamplingRatio
            ?? telemetry?.Sampling?.Ratio
            ?? 1.0;
        double samplingRatio = Math.Clamp(rawRatio, 0.0, 1.0);

        OutboundPropagationMode propagation = profileOptions?.OutboundPropagation ?? fallbackDefaults.OutboundPropagation;
        if (propagation == OutboundPropagationMode.Inherit)
        {
            propagation = (telemetry?.Propagation?.Enabled ?? true)
                ? OutboundPropagationMode.Always
                : OutboundPropagationMode.Never;
        }

        // 3. Operational Guardrails
        long rawMaxRows = profileOptions?.MaxResponseRows
            ?? fallbackDefaults.MaxResponseRows
            ?? gateway?.RowLimits?.Trino?.DefaultMaxRows
            ?? 10_000L;
        long maxRowsCeiling = Math.Max(1L, ceilings.MaxResponseRowsCeiling);
        long maxRows = relaxed ? Math.Max(1L, rawMaxRows) : Math.Clamp(rawMaxRows, 1L, maxRowsCeiling);

        long rawMaxBytes = profileOptions?.MaxResponseBytes
            ?? fallbackDefaults.MaxResponseBytes
            ?? 10_485_760L; // 10 MB default
        long maxBytesCeiling = Math.Max(1L, ceilings.MaxResponseBytesCeiling);
        long maxBytes = relaxed ? Math.Max(1L, rawMaxBytes) : Math.Clamp(rawMaxBytes, 1L, maxBytesCeiling);

        int rawCmdTimeout = profileOptions?.CommandTimeoutSeconds
            ?? fallbackDefaults.CommandTimeoutSeconds
            ?? connectionOptions?.CommandTimeoutSeconds
            ?? 30;
        int cmdTimeoutCeiling = Math.Max(1, ceilings.CommandTimeoutCeilingSeconds);
        int cmdTimeoutSec = relaxed ? Math.Max(1, rawCmdTimeout) : Math.Clamp(rawCmdTimeout, 1, cmdTimeoutCeiling);
        TimeSpan commandTimeout = TimeSpan.FromSeconds(cmdTimeoutSec);

        int? minPool = profileOptions?.MinPoolSize ?? fallbackDefaults.MinPoolSize;
        int? maxPool = profileOptions?.MaxPoolSize ?? fallbackDefaults.MaxPoolSize;

        IsolationLevel defaultIso = profileOptions?.DefaultIsolationLevel
            ?? fallbackDefaults.DefaultIsolationLevel
            ?? (connectionOptions?.ReadUncommitted == true ? IsolationLevel.ReadUncommitted : IsolationLevel.ReadCommitted);

        // 01 / decision 13: a profile without the key inherits Defaults, then All; an explicit None stays None.
        DataSourceTransportFlags transports = profileOptions?.AllowedTransports
            ?? fallbackDefaults.AllowedTransports
            ?? DataSourceTransportFlags.All;

        // 4. Caching & Staging Guardrails
        bool cachingEnabled = profileOptions?.CachingEnabled
            ?? fallbackDefaults.CachingEnabled
            ?? true;

        int rawStagingTtl = profileOptions?.StagingTtlSeconds
            ?? fallbackDefaults.StagingTtlSeconds
            ?? 3600;
        int stagingTtlCeiling = Math.Max(1, ceilings.StagingTtlCeilingSeconds);
        int stagingTtlSec = relaxed ? Math.Max(1, rawStagingTtl) : Math.Clamp(rawStagingTtl, 1, stagingTtlCeiling);
        TimeSpan stagingTtl = TimeSpan.FromSeconds(stagingTtlSec);

        int rawKeyLimit = profileOptions?.MaxKeySetImportLimit
            ?? fallbackDefaults.MaxKeySetImportLimit
            ?? 1000;
        int keyLimitCeiling = Math.Max(1, ceilings.MaxKeySetImportLimitCeiling);
        int keyLimit = relaxed ? Math.Max(1, rawKeyLimit) : Math.Clamp(rawKeyLimit, 1, keyLimitCeiling);

        return new EffectiveDataSourceProfile(
            DataSourceName: dataSourceName,
            QueryCostMultiplier: costMultiplier,
            MaxAllowedComplexity: complexity,
            MaxAggregateRowBudget: budget,
            QueryTimeout: queryTimeout,
            MinimumLogLevel: parsedLogLevel.ToString(),
            LogGeneratedSql: logSql,
            SamplingRatio: samplingRatio,
            OutboundPropagation: propagation,
            MaxResponseRows: maxRows,
            MaxResponseBytes: maxBytes,
            CommandTimeout: commandTimeout,
            MinPoolSize: minPool,
            MaxPoolSize: maxPool,
            DefaultIsolationLevel: defaultIso,
            AllowedTransports: transports,
            CachingEnabled: cachingEnabled,
            StagingTtl: stagingTtl,
            MaxKeySetImportLimit: keyLimit,
            CeilingRelaxed: relaxed,
            IsUnresolved: isGlobalDefault);
    }

    public void Dispose()
    {
        foreach (var sub in _subscriptions)
        {
            sub.Dispose();
        }
        _subscriptions.Clear();
    }
}
