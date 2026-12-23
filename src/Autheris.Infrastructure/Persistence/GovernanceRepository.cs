namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Unified governance repository.
/// Persists and queries governance metadata across supported engines using <see cref="IGovernanceSqlDialect"/>.
/// Enforces safe parameterization and confidentiality in logging.
/// </summary>
public partial class GovernanceRepository : IGovernanceRepository, IDatasetSettingsRepository, IConsentDescriptionRepository, Migrations.IGovernanceStoreInitializer, IGovernanceDbSession, Autheris.Application.Catalog.ICatalogVersionFlusher
{
    private readonly IIndividualGrantLimits _grantLimits;
    internal long MetadataCacheTtlTicks { get; }

    // Bounded (a 10k-table catalog must not grow the cache without limit); a miss just reloads the metadata.
    private readonly Autheris.Application.State.Caching.BoundedCache<string, (TableMetadata? Metadata, long CachedAtTicks, long Epoch)> _metadataCache;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<TableIdentifier, long> _deferredEpochTables = new();
    private long _deferredEpochSeq;
    private readonly CatalogKeyDefinitionStore.KeyTableProbe _keyTables = new();
    private readonly IGovernanceSqlDialect _dialect;
    private readonly ILogger? _logger;
    private readonly IEventBus? _eventBus;
    private readonly GatewayOptions? _options;
    private readonly IEpochValidationService? _epochValidationService;
    private readonly Autheris.Application.Identity.Attributes.IConsentMaterializationGuard? _materializationGuard;
    private readonly Func<AuditLogEntry, DbTransaction?, CancellationToken, Task>? _auditRecorder;
    private readonly Action<string>? _metadataInvalidator;
    private readonly Action<DbTransaction>? _onTransactionCommitted;
    private readonly Action<DbTransaction>? _onTransactionRolledBack;
    private readonly Microsoft.Extensions.Hosting.IHostEnvironment? _environment;
    private readonly Autheris.Application.Governance.Grants.Records.IGrantWriter? _grantWriter;
    private readonly IGovernanceWriteInvalidator _writeInvalidator;
    private int _initialized;
    private volatile bool _ready;

    /// <summary>
    /// Test seam: runs inside decision transactions between locked read and guarded state transition.
    /// </summary>
    internal Func<DbConnection, DbTransaction, CancellationToken, Task>? ConsentStatusUpdateSeam { get; set; }

    public GovernanceRepository(
        IEpochValidationService epochValidationService,
        IOptions<GatewayOptions> options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secretProvider,
        Autheris.Application.Audit.IAuditChainAnchorStore auditAnchorStore,
        ICallerContextProvider callerContextProvider,
        ILogger<GovernanceRepository>? logger = null,
        IEventBus? eventBus = null,
        Autheris.Application.Identity.Attributes.IConsentMaterializationGuard? materializationGuard = null,
        Autheris.Application.Governance.Grants.Records.IGrantWriter? grantWriter = null,
        IGovernanceWriteInvalidator? writeInvalidator = null,
        IIndividualGrantLimits? individualGrantLimits = null)
        : this(
            ResolveDialectForLegacyCtor(options),
            epochValidationService ?? throw new ArgumentNullException(nameof(epochValidationService)),
            options ?? throw new ArgumentNullException(nameof(options)),
            environment ?? throw new ArgumentNullException(nameof(environment)),
            secretProvider ?? throw new ArgumentNullException(nameof(secretProvider)),
            auditAnchorStore ?? throw new ArgumentNullException(nameof(auditAnchorStore)),
            callerContextProvider ?? throw new ArgumentNullException(nameof(callerContextProvider)),
            logger,
            eventBus,
            materializationGuard,
            grantWriter,
            writeInvalidator,
            individualGrantLimits)
    {
    }

    private static IGovernanceSqlDialect ResolveDialectForLegacyCtor(IOptions<GatewayOptions>? options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var connStr = options.Value?.GovernanceDb?.ConnectionString ?? string.Empty;
        return options.Value?.GovernanceDb?.Provider?.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) == true
            ? new SqlServerGovernanceDialect(connStr)
            : new PostgreSqlGovernanceDialect(connStr);
    }

    public GovernanceRepository(
        IGovernanceSqlDialect dialect,
        IEpochValidationService epochValidationService,
        IOptions<GatewayOptions> options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secretProvider,
        Autheris.Application.Audit.IAuditChainAnchorStore auditAnchorStore,
        ICallerContextProvider callerContextProvider,
        ILogger<GovernanceRepository>? logger = null,
        IEventBus? eventBus = null,
        Autheris.Application.Identity.Attributes.IConsentMaterializationGuard? materializationGuard = null,
        Autheris.Application.Governance.Grants.Records.IGrantWriter? grantWriter = null,
        IGovernanceWriteInvalidator? writeInvalidator = null,
        IIndividualGrantLimits? individualGrantLimits = null)
        : this(dialect,
               epochValidationService ?? throw new ArgumentNullException(nameof(epochValidationService)),
               options ?? throw new ArgumentNullException(nameof(options)),
               (ILogger?)logger,
               materializationGuard,
               auditRecorder: null,
               metadataInvalidator: null,
               onTransactionCommitted: null,
               onTransactionRolledBack: null,
               eventBus,
               auditAnchorStore ?? throw new ArgumentNullException(nameof(auditAnchorStore)),
               secretProvider ?? throw new ArgumentNullException(nameof(secretProvider)),
               environment ?? throw new ArgumentNullException(nameof(environment)),
               callerContextProvider ?? throw new ArgumentNullException(nameof(callerContextProvider)),
               grantWriter,
               writeInvalidator,
               individualGrantLimits)
    {
    }

    internal GovernanceRepository(
        IGovernanceSqlDialect dialect,
        IEpochValidationService? epochValidationService = null,
        IOptions<GatewayOptions>? options = null,
        ILogger? logger = null,
        Autheris.Application.Identity.Attributes.IConsentMaterializationGuard? materializationGuard = null,
        Func<AuditLogEntry, DbTransaction?, CancellationToken, Task>? auditRecorder = null,
        Action<string>? metadataInvalidator = null,
        Action<DbTransaction>? onTransactionCommitted = null,
        Action<DbTransaction>? onTransactionRolledBack = null,
        IEventBus? eventBus = null,
        Autheris.Application.Audit.IAuditChainAnchorStore? auditAnchorStore = null,
        IKeyVaultSecretProvider? secretProvider = null,
        Microsoft.Extensions.Hosting.IHostEnvironment? environment = null,
        ICallerContextProvider? callerContextProvider = null,
        Autheris.Application.Governance.Grants.Records.IGrantWriter? grantWriter = null,
        IGovernanceWriteInvalidator? writeInvalidator = null,
        IIndividualGrantLimits? individualGrantLimits = null)
    {
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
        _eventBus = eventBus;
        _epochValidationService = epochValidationService;
        _options = options?.Value;
        var cacheOptions = _options?.Catalog?.Cache ?? new CatalogCacheOptions();
        MetadataCacheTtlTicks = TimeSpan.FromSeconds(cacheOptions.MetadataTtlSeconds).Ticks;
        _metadataCache = new(cacheOptions.MetadataMaxEntries, comparer: StringComparer.OrdinalIgnoreCase);
        _logger = logger;
        _materializationGuard = materializationGuard;
        _auditRecorder = auditRecorder;
        _metadataInvalidator = metadataInvalidator;
        _onTransactionCommitted = onTransactionCommitted;
        _onTransactionRolledBack = onTransactionRolledBack;
        _environment = environment;
        _grantWriter = grantWriter;
        _writeInvalidator = writeInvalidator ?? new GovernanceWriteInvalidator(epochValidationService, eventBus: eventBus, noticeLogger: LogCatalogNotice);
        _ready = environment == null;
        InitializeAuditFields(options, auditAnchorStore, secretProvider, environment, callerContextProvider);
    }

    internal IGovernanceSqlDialect Dialect => _dialect;

    IGovernanceSqlDialect IGovernanceDbSession.Dialect => _dialect;

    Task<DbDataReader> IGovernanceDbSession.ExecuteReaderAsync(DbCommand command, string fragmentId, CancellationToken ct) => ExecuteReaderAsync(command, fragmentId, ct);

    Task<int> IGovernanceDbSession.ExecuteNonQueryAsync(DbCommand command, string fragmentId, CancellationToken ct) => ExecuteNonQueryAsync(command, fragmentId, ct);

    Task<object?> IGovernanceDbSession.ExecuteScalarAsync(DbCommand command, string fragmentId, CancellationToken ct) => ExecuteScalarAsync(command, fragmentId, ct);

    Task IGovernanceDbSession.CommitTransactionAsync(DbTransaction tx, CancellationToken ct) => CommitTransactionAsync(tx, ct);

    Task IGovernanceDbSession.RollbackTransactionAsync(DbTransaction tx, CancellationToken ct) => RollbackTransactionAsync(tx, ct);

    Task<T> IGovernanceDbSession.WriteWithAuditAsync<T>(
        Func<DbConnection, DbTransaction, Task<T>> write,
        Func<T, bool> applied,
        IReadOnlyList<AuditLogEntry> audit,
        CancellationToken ct) => WriteWithAuditAsync(write, applied, audit, ct);

    IGovernanceWriteInvalidator IGovernanceDbSession.WriteInvalidator => _writeInvalidator;

    IIndividualGrantLimits IGovernanceDbSession.GrantLimits => _grantLimits;

    Task IGovernanceDbSession.EnlistAuditEventAsync(AuditLogEntry entry, DbTransaction tx, CancellationToken ct) => EnlistAuditEventAsync(entry, tx, ct);

    Task IGovernanceDbSession.FlushDeferredAuditAsync(DbTransaction tx, CancellationToken ct) => FlushDeferredAuditAsync(tx, ct);

    void IGovernanceDbSession.NotifyTransactionCommitted(DbTransaction tx) => NotifyTransactionCommitted(tx);

    Task<Autheris.Application.Catalog.CatalogVersion> IGovernanceDbSession.BumpCatalogVersionAsync(DbConnection conn, DbTransaction tx, long structureDelta, long contentDelta, CancellationToken ct) =>
        BumpCatalogVersionInternalAsync(conn, tx, structureDelta, contentDelta, ct);

    Task IGovernanceDbSession.PublishCatalogChangedEventAsync(Autheris.Application.Catalog.CatalogVersion version, CancellationToken ct) =>
        PublishCatalogChangedEventAsync(version, ct);

    Task IGovernanceDbSession.FlushScopePendingAsync(CancellationToken ct) => FlushScopePendingAsync(ct);

    Task<IReadOnlyList<Autheris.Application.Catalog.CatalogTableUpsertResult>> IGovernanceDbSession.UpsertValidatedBatchAsync(TableMetadata[] validated, CancellationToken ct) =>
        UpsertValidatedBatchAsync(validated, ct);

    KeyDefinitionDialect IGovernanceDbSession.KeyDialect => KeyDialect;

    CatalogKeyDefinitionStore.KeyTableProbe IGovernanceDbSession.KeyTableProbe => KeyTableProbe;

    string IGovernanceDbSession.InsertColumnSql => InsertColumnSql;

    GatewayOptions? IGovernanceDbSession.OptionsSnapshot => OptionsSnapshot;

    ILogger? IGovernanceDbSession.CatalogLogger => CatalogLogger;

    long IGovernanceDbSession.MetadataCacheTtlTicks => MetadataCacheTtlTicks;

    Autheris.Application.State.Caching.BoundedCache<string, (TableMetadata? Metadata, long CachedAtTicks, long Epoch)> IGovernanceDbSession.MetadataCache => MetadataCache;

    Func<CancellationToken, Task>? IGovernanceDbSession.AfterMetadataSnapshotForTesting => AfterMetadataSnapshotForTesting;

    Autheris.Application.Catalog.CatalogWriteScope? IGovernanceDbSession.TryGetActiveCatalogWriteScope() =>
        Autheris.Application.Catalog.CatalogWriteScopeContext.TryGetActive(this);

    void IGovernanceDbSession.LogCatalogNotice(string message) => LogCatalogNotice(message);

    void IGovernanceDbSession.InvalidateTableMetadata(string tableKey) => InvalidateTableMetadata(tableKey);

    Task<long> IGovernanceDbSession.IncrementTableEpochAsync(DbConnection conn, DbTransaction tx, TableIdentifier table, CancellationToken ct, long? changeVersion) =>
        IncrementTableEpochInternalAsync(conn, tx, table, ct, changeVersion);

    void IGovernanceDbSession.RecordDeferredEpochTables(IEnumerable<TableIdentifier> tables) => RecordDeferredEpochTables(tables);

    Task IGovernanceDbSession.InvalidateTableEpochAsync(TableIdentifier table, CancellationToken ct) => InvalidateTableEpochAsync(table, ct);

    Task IGovernanceDbSession.InvalidateTableEpochsAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct) => InvalidateTableEpochsAsync(tables, ct);

    Task<List<(Guid Id, TableIdentifier Identifier, Table Table)>> IGovernanceDbSession.LoadActiveTablesAsync(DbCommand cmd, CancellationToken ct) =>
        LoadActiveTablesAsync(cmd, ct);

    Task<(List<(Guid Id, TableIdentifier Identifier, Table Table)> Tables, List<TableIdentifier?> RawKeys)> IGovernanceDbSession.LoadActiveTableRowsAsync(DbCommand cmd, CancellationToken ct) =>
        LoadActiveTableRowsAsync(cmd, ct);

    Task<(Dictionary<Guid, List<TableColumn>> ColumnsByTable, Dictionary<Guid, Dictionary<string, MaskingRule>> MaskingRulesByTable, HashSet<Guid> CorruptedTableIds)> IGovernanceDbSession.LoadBatchTableColumnsAsync(DbCommand cmd, CancellationToken ct) =>
        LoadBatchTableColumnsAsync(cmd, ct);

    Task<List<TableMetadata>> IGovernanceDbSession.AssembleTableMetadataListAsync(
        DbConnection conn,
        List<(Guid Id, TableIdentifier Identifier, Table Table)> activeTables,
        Dictionary<Guid, List<TableColumn>> columnsByTable,
        Dictionary<Guid, Dictionary<string, MaskingRule>> maskingRulesByTable,
        HashSet<Guid> corruptedTableIds,
        Dictionary<Guid, long>? epochs,
        Func<Guid, string, (bool Hit, TableMetadata? Metadata)>? tryGetCached,
        CancellationToken ct) =>
        AssembleTableMetadataListAsync(conn, activeTables, columnsByTable, maskingRulesByTable, corruptedTableIds, epochs, tryGetCached, ct);

    Task<List<TableMetadata>> IGovernanceDbSession.ApplyDatasetCatalogOverlayAsync(List<TableMetadata> result, CancellationToken ct) =>
        ApplyDatasetCatalogOverlayAsync(result, ct);

    Task<TableMetadata?> IGovernanceDbSession.GetTableMetadataCoreAsync(
        TableIdentifier table,
        IReadOnlyDictionary<Guid, CatalogKeyDefinitionStore.TableKeyRows>? prefetchedKeys,
        CancellationToken ct,
        bool probeCache) =>
        GetTableMetadataCoreAsync(table, prefetchedKeys, ct, probeCache);

    string? IGovernanceDbSession.MigrationConnectionString => MigrationConnectionString;

    byte[]? IGovernanceDbSession.AuditHmacKey => _auditHmacKey;

    byte[]? IGovernanceDbSession.LegacyAuditHmacKey => _auditKeyRing.LegacyKey;

    ValueTask<DbConnection> IGovernanceDbSession.OpenUncheckedConnectionAsync(CancellationToken ct) =>
        OpenUncheckedConnectionAsync(ct);

    Task IGovernanceDbSession.RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct) =>
        RecordAuditEventAsync(entry, ct);

    void IGovernanceDbSession.OnTransactionRolledBack(DbTransaction tx) =>
        OnTransactionRolledBack(tx);

    Task<Autheris.Application.ConsentRequests.Events.ConsentEventWrite> IGovernanceDbSession.BuildGrantEventWriteAsync(
        DbConnection conn,
        DbTransaction tx,
        string eventType,
        string status,
        Guid grantId,
        Guid routingConsentId,
        TableIdentifier tableId,
        DateTimeOffset occurredAt,
        Guid? previousGrantId,
        bool requireRoutingRow,
        CancellationToken ct) =>
        BuildGrantEventWriteAsync(conn, tx, eventType, status, grantId, routingConsentId, tableId, occurredAt, previousGrantId, requireRoutingRow, ct);

    Task IGovernanceDbSession.AppendConsentEventInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        Autheris.Application.ConsentRequests.Events.ConsentEventWrite entry,
        CancellationToken ct) =>
        AppendConsentEventInTransactionAsync(conn, tx, entry, ct);

    Task IGovernanceDbSession.EmitGrantRevokedEventsInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        IReadOnlyList<PendingGrantRevokedEvent> revokedEvents,
        CancellationToken ct,
        bool requireRoutingRow) =>
        EmitGrantRevokedEventsInTransactionAsync(conn, tx, revokedEvents, ct, requireRoutingRow);

    Task<Consent?> IGovernanceDbSession.GetConsentByIdAsync(Guid consentId, CancellationToken ct) =>
        GetConsentByIdAsync(consentId, ct);

    Task<Autheris.Application.Catalog.CatalogVersion> IGovernanceDbSession.GetCatalogVersionAsync(CancellationToken ct) =>
        GetCatalogVersionAsync(ct);

    Task<ConsentRequest?> IGovernanceDbSession.GetConsentRequestAsync(Guid requestId, CancellationToken ct) =>
        GetConsentRequestAsync(requestId, ct);

    string IGovernanceDbSession.SelectRequestStatusForUpdateSql => SelectRequestStatusForUpdateSql;

    Func<DbConnection, DbTransaction, CancellationToken, Task>? IGovernanceDbSession.ConsentStatusUpdateSeam => ConsentStatusUpdateSeam;

    Task IGovernanceDbSession.FlushAuditChannelAsync(CancellationToken ct) =>
        FlushAuditChannelAsync(ct);

    AuditChainAnchor? IGovernanceDbSession.TryLoadVerifiedAnchor() =>
        TryLoadVerifiedAnchor(out _);

    Autheris.Application.Governance.Grants.Records.IGrantWriter IGovernanceDbSession.RequireGrantWriter() =>
        RequireGrantWriter();

    internal Task<long> AppendConsentEventInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        Autheris.Application.ConsentRequests.Events.ConsentEventWrite entry,
        CancellationToken ct) =>
        GovernanceConsentEventOutbox.AppendConsentEventInTransactionAsync(conn, tx, entry, _dialect, ct);

    private GovernanceConsentWorkflowConfigRepository? _consentWorkflowConfigStore;

    public Task<ConsentRequest?> GetConsentRequestByExternalReferenceAsync(Guid externalSystemId, string externalReference, CancellationToken ct = default) =>
        (_consentWorkflowConfigStore ??= new GovernanceConsentWorkflowConfigRepository(this)).GetConsentRequestByExternalReferenceAsync(externalSystemId, externalReference, ct);

    public Task<ConsentRequest> RejectExternalConsentRequestAsync(
        Guid requestId,
        ExternalDecisionAttribution attribution,
        Sid effectiveApproverSid,
        string reason,
        CancellationToken ct = default) =>
        (_consentWorkflowConfigStore ??= new GovernanceConsentWorkflowConfigRepository(this)).RejectExternalConsentRequestAsync(requestId, attribution, effectiveApproverSid, reason, ct);

    public Task<Autheris.Application.Common.Interfaces.ConsentRequestPage> QueryConsentRequestsAsync(
        Autheris.Application.Common.Interfaces.ConsentRequestPageQuery query,
        CancellationToken ct = default) =>
        (_consentWorkflowConfigStore ??= new GovernanceConsentWorkflowConfigRepository(this)).QueryConsentRequestsAsync(query, ct);

    /// <summary>A write and its audit entries in one transaction: entries follow an applied write and commit with it (fail closed both ways).</summary>
    internal async Task<T> WriteWithAuditAsync<T>(
        Func<DbConnection, DbTransaction, Task<T>> write,
        Func<T, bool> applied,
        IReadOnlyList<AuditLogEntry> audit,
        CancellationToken ct)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await write(conn, tx).ConfigureAwait(false);
            if (!applied(result))
            {
                await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
                return result;
            }

            foreach (var entry in audit)
            {
                await EnlistAuditEventAsync(entry, tx, ct).ConfigureAwait(false);
            }

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return result;
        }
        catch
        {
            await RollbackTransactionAsync(tx, ct).ConfigureAwait(false);
            throw;
        }
    }

    internal IGovernanceWriteInvalidator WriteInvalidator => _writeInvalidator;

    internal ILogger? CatalogLogger => _logger;

    internal GatewayOptions? OptionsSnapshot => _options;

    internal CatalogKeyDefinitionStore.KeyTableProbe KeyTableProbe => _keyTables;

    internal Autheris.Application.State.Caching.BoundedCache<string, (TableMetadata? Metadata, long CachedAtTicks, long Epoch)> MetadataCache => _metadataCache;

    /// <summary>Whether schema verification and store initialization completed in this process (pod-local readiness).</summary>
    internal bool IsInitialized => _ready;

    internal string? MigrationConnectionString => _options?.GovernanceDb?.MigrationConnectionString;

    internal void InvalidateMetadataCacheForTesting() => _metadataCache.Clear();

    /// <summary>Test seam: runs after a metadata read loaded its snapshot and before the result is cached.</summary>
    internal Func<CancellationToken, Task>? AfterMetadataSnapshotForTesting { get; set; }

    /// <summary>Test seam: a positive key-table probe is cached per instance; this models a fresh instance.</summary>
    internal void ResetKeyTableProbeForTesting() => _keyTables.Reset();

    private void ThrowIfNotReady()
    {
        if (!_ready)
        {
            throw new Migrations.GovernanceStoreNotReadyException(nameof(GovernanceRepository));
        }
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _initialized, 1) == 1)
        {
            return;
        }

        try
        {
            await InitializeAuditAsync(ct).ConfigureAwait(false);
            var shouldSeed = _options?.GovernanceDb?.SeedDemoData ?? (_environment != null && (string.Equals(_environment.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase) || string.Equals(_environment.EnvironmentName, "Test", StringComparison.OrdinalIgnoreCase)));
            if (shouldSeed)
            {
                SeedInitialCatalog();
            }

            _ready = true;
        }
        catch
        {
            Volatile.Write(ref _initialized, 0);
            throw;
        }
    }

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        if (!_ready)
        {
            return false;
        }

        try
        {
            await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT 1;";
            var res = await ExecuteScalarAsync(cmd, "Governance.Ping", ct).ConfigureAwait(false);
            return res != null;
        }
        catch
        {
            return false;
        }
    }

    public async ValueTask<DbConnection> OpenConnectionAsync(CancellationToken ct = default)
    {
        ThrowIfNotReady();
        var conn = _dialect.CreateConnection();
        await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
        return conn;
    }

    /// <summary>
    /// Opens an unchecked connection directly from the dialect, used for schema migrations and initialization
    /// before the store is marked ready.
    /// </summary>
    internal async ValueTask<DbConnection> OpenUncheckedConnectionAsync(CancellationToken ct = default)
    {
        var conn = _dialect.CreateConnection();
        await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
        return conn;
    }

    /// <summary>
    /// Opens an unchecked connection directly from the dialect, used for schema migrations and initialization
    /// before the store is marked ready.
    /// </summary>
    internal DbConnection OpenUncheckedConnection()
    {
        var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        return conn;
    }

    public DbConnection OpenConnection()
    {
        ThrowIfNotReady();
        var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        return conn;
    }

    /// <summary>
    /// Executes a reader command, logging fragment-id and duration only.
    /// Never logs parameter values or full command text with parameters.
    /// </summary>
    internal async Task<DbDataReader> ExecuteReaderAsync(DbCommand command, string fragmentId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentException.ThrowIfNullOrWhiteSpace(fragmentId);

        var sw = Stopwatch.StartNew();
        try
        {
            var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            sw.Stop();
            _logger?.LogDebug("Executed {FragmentId} in {ElapsedMs}ms", fragmentId, sw.ElapsedMilliseconds);
            return reader;
        }
        catch (Exception ex)
        {
            sw.Stop();
            LogExecutionFailure(ex, fragmentId, sw.ElapsedMilliseconds);
            throw;
        }
    }

    /// <summary>
    /// Executes a non-query command, logging fragment-id and duration only.
    /// </summary>
    internal async Task<int> ExecuteNonQueryAsync(DbCommand command, string fragmentId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentException.ThrowIfNullOrWhiteSpace(fragmentId);

        var sw = Stopwatch.StartNew();
        try
        {
            var rows = await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            sw.Stop();
            _logger?.LogDebug("Executed {FragmentId} in {ElapsedMs}ms: {RowCount} rows affected", fragmentId, sw.ElapsedMilliseconds, rows);
            return rows;
        }
        catch (Exception ex)
        {
            sw.Stop();
            LogExecutionFailure(ex, fragmentId, sw.ElapsedMilliseconds);
            throw;
        }
    }

    /// <summary>
    /// Executes a scalar command, logging fragment-id and duration only.
    /// </summary>
    internal async Task<object?> ExecuteScalarAsync(DbCommand command, string fragmentId, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentException.ThrowIfNullOrWhiteSpace(fragmentId);

        var sw = Stopwatch.StartNew();
        try
        {
            var result = await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
            sw.Stop();
            _logger?.LogDebug("Executed {FragmentId} in {ElapsedMs}ms", fragmentId, sw.ElapsedMilliseconds);
            return result;
        }
        catch (Exception ex)
        {
            sw.Stop();
            LogExecutionFailure(ex, fragmentId, sw.ElapsedMilliseconds);
            throw;
        }
    }

    // Only exception type and engine error code are logged; never the exception object (Message/Detail may echo values).
    private void LogExecutionFailure(Exception ex, string fragmentId, long elapsedMs)
    {
        string code = ex is Npgsql.PostgresException pg ? pg.SqlState : ex is Microsoft.Data.SqlClient.SqlException sql ? sql.Number.ToString(System.Globalization.CultureInfo.InvariantCulture) : "n/a";
        _logger?.LogError("Execution failed for {FragmentId} after {ElapsedMs}ms ({ExceptionType}, code {ErrorCode})", fragmentId, elapsedMs, ex.GetType().Name, code);
    }

    /// <summary>
    /// Commits a governance transaction: appends its deferred audit entries first (the chain lock is taken here, as the last lock of
    /// the transaction), then commits and runs the commit bookkeeping.
    /// </summary>
    internal async Task CommitTransactionAsync(DbTransaction tx, CancellationToken ct)
    {
        await FlushDeferredAuditAsync(tx, ct).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        NotifyTransactionCommitted(tx);
    }

    /// <summary>The bookkeeping that follows a successful commit (audit chain tail and anchor); it may throw after the data is committed.</summary>
    internal void NotifyTransactionCommitted(DbTransaction tx)
    {
        _onTransactionCommitted?.Invoke(tx);
        OnTransactionCommitted(tx);
    }

    internal async Task RollbackTransactionAsync(DbTransaction tx, CancellationToken ct = default)
    {
        try
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
        }
        finally
        {
            _onTransactionRolledBack?.Invoke(tx);
            OnTransactionRolledBack(tx);
        }
    }

    internal void InvalidateTableMetadata(string tableKey)
    {
        _metadataCache.TryRemove(tableKey, out _);
        _metadataInvalidator?.Invoke(tableKey);
    }

    internal async Task<long> IncrementTableEpochInternalAsync(
        DbConnection conn,
        DbTransaction tx,
        TableIdentifier table,
        CancellationToken ct,
        long? changeVersion = null)
    {
        InvalidateTableMetadata(table.ToString().ToLowerInvariant());
        await using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            // Transitional: replace engine-type branch with dialect members once the epoch statements move into the dialect.
            if (_dialect is PostgreSqlGovernanceDialect)
            {
                cmd.CommandText = @"UPDATE POLICY_EPOCHS
                                    SET epoch = epoch + 1,
                                        change_version = COALESCE(@changeVersion, change_version),
                                        updated_at = @now
                                    WHERE LOWER(domain) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)
                                    RETURNING epoch";
            }
            else
            {
                cmd.CommandText = @"UPDATE POLICY_EPOCHS
                                    SET epoch = epoch + 1,
                                        change_version = COALESCE(@changeVersion, change_version),
                                        updated_at = @now
                                    OUTPUT inserted.epoch
                                    WHERE LOWER(domain) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)";
            }
            cmd.AddBound("@domain", table.Domain);
            cmd.AddBound("@schema", table.Schema);
            cmd.AddBound("@table", table.TableName);
            cmd.AddBound("@changeVersion", (object?)changeVersion ?? DBNull.Value, System.Data.DbType.Int64);
            cmd.AddBound("@now", UtcTimestamp.Now());

            var scalar = await ExecuteScalarAsync(cmd, "Epochs.IncrementExisting", ct).ConfigureAwait(false);
            if (scalar != null && scalar != DBNull.Value)
            {
                return Convert.ToInt64(scalar);
            }
        }

        await using (var insertCmd = conn.CreateCommand())
        {
            insertCmd.Transaction = tx;
            // Transitional: replace engine-type branch with dialect members once the epoch statements move into the dialect.
            if (_dialect is PostgreSqlGovernanceDialect)
            {
                insertCmd.CommandText = @"INSERT INTO POLICY_EPOCHS (table_id, domain, schema_name, table_name, epoch, change_version, updated_at)
                                          SELECT id, source_name, schema_name, table_name, 2, COALESCE(@changeVersion, 0), @now
                                          FROM TABLES
                                          WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)
                                          ON CONFLICT (table_id) DO UPDATE SET epoch = POLICY_EPOCHS.epoch + 1, change_version = COALESCE(@changeVersion, POLICY_EPOCHS.change_version), updated_at = EXCLUDED.updated_at
                                          RETURNING epoch";
            }
            else
            {
                insertCmd.CommandText = @"MERGE POLICY_EPOCHS WITH (HOLDLOCK) AS target
                                          USING (SELECT id AS table_id, source_name AS domain, schema_name, table_name FROM TABLES
                                                 WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)) AS source
                                          ON target.table_id = source.table_id
                                          WHEN MATCHED THEN UPDATE SET epoch = target.epoch + 1, change_version = COALESCE(@changeVersion, target.change_version), updated_at = @now
                                          WHEN NOT MATCHED THEN INSERT (table_id, domain, schema_name, table_name, epoch, change_version, updated_at)
                                              VALUES (source.table_id, source.domain, source.schema_name, source.table_name, 2, COALESCE(@changeVersion, 0), @now)
                                          OUTPUT inserted.epoch;";
            }
            insertCmd.AddBound("@domain", table.Domain);
            insertCmd.AddBound("@schema", table.Schema);
            insertCmd.AddBound("@table", table.TableName);
            insertCmd.AddBound("@changeVersion", (object?)changeVersion ?? DBNull.Value, System.Data.DbType.Int64);
            insertCmd.AddBound("@now", UtcTimestamp.Now());

            var insScalar = await ExecuteScalarAsync(insertCmd, "Epochs.InsertOrIncrement", ct).ConfigureAwait(false);
            if (insScalar != null && insScalar != DBNull.Value)
            {
                return Convert.ToInt64(insScalar);
            }
        }

        return 0;
    }

    internal async Task SetTableEpochChangeVersionInternalAsync(
        DbConnection conn,
        DbTransaction tx,
        TableIdentifier table,
        long changeVersion,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = CatalogSql.UpdateTableEpochChangeVersionSql;
        cmd.AddBound("@changeVersion", changeVersion, System.Data.DbType.Int64);
        cmd.AddBound("@now", UtcTimestamp.Now());
        cmd.AddBound("@domain", table.Domain);
        cmd.AddBound("@schema", table.Schema);
        cmd.AddBound("@table", table.TableName);
        await ExecuteNonQueryAsync(cmd, "Epochs.SetChangeVersion", ct).ConfigureAwait(false);
    }

    internal void RecordDeferredEpochTable(TableIdentifier table)
    {
        var seq = Interlocked.Increment(ref _deferredEpochSeq);
        _deferredEpochTables.AddOrUpdate(table, seq, (_, _) => seq);
    }

    internal void RecordDeferredEpochTables(IEnumerable<TableIdentifier> tables)
    {
        foreach (var table in tables)
        {
            RecordDeferredEpochTable(table);
        }
    }

    internal List<(TableIdentifier Table, long Seq)> SnapshotDeferredEpochTables()
    {
        var list = new List<(TableIdentifier Table, long Seq)>();
        foreach (var kv in _deferredEpochTables)
        {
            list.Add((kv.Key, kv.Value));
        }

        return list;
    }

    internal void ClearDeferredEpochTables(IReadOnlyList<(TableIdentifier Table, long Seq)> flushed)
    {
        for (var i = 0; i < flushed.Count; i++)
        {
            var entry = flushed[i];
            _deferredEpochTables.TryRemove(new KeyValuePair<TableIdentifier, long>(entry.Table, entry.Seq));
        }
    }

    internal Task InvalidateTableEpochAsync(TableIdentifier table, CancellationToken ct) =>
        InvalidateTableEpochsAsync([table], ct);

    /// <summary>
    /// Bumps the epoch of every table in <paramref name="tables"/> and broadcasts one full governance change for all of them
    /// instead of one broadcast per table.
    /// </summary>
    internal Task InvalidateTableEpochsAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct) =>
        tables.Count == 0
            ? Task.CompletedTask
            : _writeInvalidator.InvalidateTablesAsync(tables, metadataInvalidator: InvalidateTableMetadata, ct: ct);
}

/// <summary>
/// Parameter binding shared by the engine-neutral SQL cores.
/// Values are always bound parameters; nothing here concatenates caller data into SQL.
/// </summary>
internal static class SqlCoreBinding
{
    public static DbParameter AddBound(this DbCommand cmd, string name, object? value, System.Data.DbType? dbType = null)
    {
        var parameter = cmd.CreateParameter();
        parameter.ParameterName = name;
        // Instants are always bound in UTC (Npgsql rejects other offsets for TIMESTAMPTZ; SQL Server would keep them).
        parameter.Value = value is DateTimeOffset instant ? UtcTimestamp.ToDb(instant) : value ?? DBNull.Value;
        if (dbType.HasValue)
        {
            parameter.DbType = dbType.Value;
        }

        cmd.Parameters.Add(parameter);
        return parameter;
    }
    /// <summary>Binds an instant (UTC) to a typed instant column (TIMESTAMPTZ / DATETIMEOFFSET); null binds NULL.</summary>
    public static DbParameter AddBoundTimestamp(this DbCommand cmd, string name, DateTimeOffset? value) =>
        cmd.AddBound(name, UtcTimestamp.ToDb(value), System.Data.DbType.DateTimeOffset);
}
