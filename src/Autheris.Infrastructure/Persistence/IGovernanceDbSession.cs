namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Caching;
using Autheris.Application.State.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

/// <summary>
/// The shared connection and transaction seam of the governance stores. A store that owns one governance area is registered on its
/// own narrow interface and reaches the database only through this seam, never through the concrete repository type.
/// </summary>
/// <remarks>
/// <para><see cref="OpenConnectionAsync"/> refuses to open a connection before schema verification completed (pod-local readiness).</para>
/// <para><see cref="CommitTransactionAsync"/> appends the deferred audit entries of the transaction, commits and runs the commit
/// bookkeeping; <see cref="RollbackTransactionAsync"/> rolls back and runs the rollback bookkeeping. Stores must use both instead of
/// committing or rolling back the transaction themselves.</para>
/// <para>The execute helpers log only the fragment id, the duration and the engine error code, never parameter values or SQL text.</para>
/// </remarks>
public interface IGovernanceDbSession
{
    /// <summary>The SQL dialect of the governance database.</summary>
    IGovernanceSqlDialect Dialect { get; }

    /// <summary>Opens a governance connection; throws while the store is not ready.</summary>
    ValueTask<DbConnection> OpenConnectionAsync(CancellationToken ct = default);

    /// <summary>Executes a reader command, logging the fragment id and the duration only.</summary>
    Task<DbDataReader> ExecuteReaderAsync(DbCommand command, string fragmentId, CancellationToken ct = default);

    /// <summary>Executes a non-query command, logging the fragment id and the duration only.</summary>
    Task<int> ExecuteNonQueryAsync(DbCommand command, string fragmentId, CancellationToken ct = default);

    /// <summary>Executes a scalar command, logging the fragment id and the duration only.</summary>
    Task<object?> ExecuteScalarAsync(DbCommand command, string fragmentId, CancellationToken ct = default);

    /// <summary>Flushes the deferred audit of <paramref name="tx"/>, commits it and runs the commit bookkeeping.</summary>
    Task CommitTransactionAsync(DbTransaction tx, CancellationToken ct);

    /// <summary>Rolls <paramref name="tx"/> back and runs the rollback bookkeeping.</summary>
    Task RollbackTransactionAsync(DbTransaction tx, CancellationToken ct = default);

    /// <summary>A write and its audit entries in one transaction: entries follow an applied write and commit with it (fail closed both ways).</summary>
    Task<T> WriteWithAuditAsync<T>(
        Func<DbConnection, DbTransaction, Task<T>> write,
        Func<T, bool> applied,
        IReadOnlyList<AuditLogEntry> audit,
        CancellationToken ct = default);

    /// <summary>The write invalidator shared by stores that mutate governance tables.</summary>
    IGovernanceWriteInvalidator WriteInvalidator { get; }

    /// <summary>Operator-configured limits for individual access-profile grants.</summary>
    IIndividualGrantLimits GrantLimits { get; }

    /// <summary>Defers an audit entry onto the transaction; it is chained and written by <see cref="FlushDeferredAuditAsync"/> before commit.</summary>
    Task EnlistAuditEventAsync(AuditLogEntry entry, DbTransaction tx, CancellationToken ct = default);

    /// <summary>Chains and writes deferred audit entries for <paramref name="tx"/> before commit.</summary>
    Task FlushDeferredAuditAsync(DbTransaction tx, CancellationToken ct);

    /// <summary>Runs commit bookkeeping (audit chain tail and anchor) after a transaction commits.</summary>
    void NotifyTransactionCommitted(DbTransaction tx);

    /// <summary>Bumps the catalog structure/content version inside <paramref name="tx"/>.</summary>
    Task<CatalogVersion> BumpCatalogVersionAsync(DbConnection conn, DbTransaction tx, long structureDelta, long contentDelta, CancellationToken ct);

    /// <summary>Publishes the <c>catalog:changed</c> event for <paramref name="version"/> after commit.</summary>
    Task PublishCatalogChangedEventAsync(CatalogVersion version, CancellationToken ct);

    /// <summary>Flushes any pending catalog write-scope version bump.</summary>
    Task FlushScopePendingAsync(CancellationToken ct);

    /// <summary>Writes a pre-validated batch of catalog table metadata entries.</summary>
    Task<IReadOnlyList<CatalogTableUpsertResult>> UpsertValidatedBatchAsync(TableMetadata[] validated, CancellationToken ct);

    /// <summary>Key-definition SQL dialect for catalog key and index persistence.</summary>
    internal KeyDefinitionDialect KeyDialect { get; }

    /// <summary>Cached probe for catalog key-definition tables.</summary>
    internal CatalogKeyDefinitionStore.KeyTableProbe KeyTableProbe { get; }

    /// <summary>Engine-specific SQL for inserting a catalog column row.</summary>
    internal string InsertColumnSql { get; }

    /// <summary>Snapshot of the gateway options configured for this store.</summary>
    internal GatewayOptions? OptionsSnapshot { get; }

    /// <summary>Logger for catalog persistence notices.</summary>
    internal ILogger? CatalogLogger { get; }

    /// <summary>TTL in ticks for cached structural table metadata entries.</summary>
    internal long MetadataCacheTtlTicks { get; }

    /// <summary>Bounded cache of structural table metadata entries keyed by lower-case identifier.</summary>
    internal BoundedCache<string, (TableMetadata? Metadata, long CachedAtTicks, long Epoch)> MetadataCache { get; }

    /// <summary>Optional test hook invoked after reading a metadata snapshot during batch hydration.</summary>
    internal Func<CancellationToken, Task>? AfterMetadataSnapshotForTesting { get; }

    /// <summary>Returns the active <see cref="CatalogWriteScope"/> for this store, if any.</summary>
    internal CatalogWriteScope? TryGetActiveCatalogWriteScope();

    /// <summary>Emits a catalog persistence warning notice.</summary>
    internal void LogCatalogNotice(string message);

    /// <summary>Invalidates a single table metadata cache entry by lower-case key.</summary>
    internal void InvalidateTableMetadata(string tableKey);

    /// <summary>Increments a table's policy epoch inside <paramref name="tx"/>.</summary>
    internal Task<long> IncrementTableEpochAsync(DbConnection conn, DbTransaction tx, TableIdentifier table, CancellationToken ct, long? changeVersion = null);

    /// <summary>Records tables whose deferred <c>POLICY_EPOCHS.change_version</c> must be stamped on scope flush.</summary>
    internal void RecordDeferredEpochTables(IEnumerable<TableIdentifier> tables);

    /// <summary>Invalidates caches and notifies replicas after a single table's epoch bumps.</summary>
    internal Task InvalidateTableEpochAsync(TableIdentifier table, CancellationToken ct);

    /// <summary>Invalidates caches and notifies replicas after multiple tables' epochs bump.</summary>
    internal Task InvalidateTableEpochsAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct);

    /// <summary>Reads active table rows for the supplied command.</summary>
    internal Task<List<(Guid Id, TableIdentifier Identifier, Table Table)>> LoadActiveTablesAsync(DbCommand cmd, CancellationToken ct);

    /// <summary>Reads active table rows and the key of every raw row read (including rows skipped as invalid).</summary>
    internal Task<(List<(Guid Id, TableIdentifier Identifier, Table Table)> Tables, List<TableIdentifier?> RawKeys)> LoadActiveTableRowsAsync(DbCommand cmd, CancellationToken ct);

    /// <summary>Reads columns, masking rules and corrupted table ids for the supplied batch command.</summary>
    internal Task<(Dictionary<Guid, List<TableColumn>> ColumnsByTable, Dictionary<Guid, Dictionary<string, MaskingRule>> MaskingRulesByTable, HashSet<Guid> CorruptedTableIds)> LoadBatchTableColumnsAsync(DbCommand cmd, CancellationToken ct);

    /// <summary>Assembles full <see cref="TableMetadata"/> objects from preloaded table and column batches.</summary>
    internal Task<List<TableMetadata>> AssembleTableMetadataListAsync(
        DbConnection conn,
        List<(Guid Id, TableIdentifier Identifier, Table Table)> activeTables,
        Dictionary<Guid, List<TableColumn>> columnsByTable,
        Dictionary<Guid, Dictionary<string, MaskingRule>> maskingRulesByTable,
        HashSet<Guid> corruptedTableIds,
        Dictionary<Guid, long>? epochs,
        Func<Guid, string, (bool Hit, TableMetadata? Metadata)>? tryGetCached,
        CancellationToken ct);

    /// <summary>Applies a fresh dataset catalog overlay to every row in <paramref name="result"/>.</summary>
    internal Task<List<TableMetadata>> ApplyDatasetCatalogOverlayAsync(List<TableMetadata> result, CancellationToken ct);

    /// <summary>Loads structural metadata for a single table, optionally probing the cache.</summary>
    internal Task<TableMetadata?> GetTableMetadataCoreAsync(
        TableIdentifier table,
        IReadOnlyDictionary<Guid, CatalogKeyDefinitionStore.TableKeyRows>? prefetchedKeys,
        CancellationToken ct,
        bool probeCache = true);

    /// <summary>Separate DDL migration connection string, when configured.</summary>
    internal string? MigrationConnectionString { get; }

    /// <summary>Active HMAC key used to sign audit entries and purge checkpoints.</summary>
    internal byte[]? AuditHmacKey { get; }

    /// <summary>Legacy HMAC key used to sign audit entries written during runtime migrations.</summary>
    internal byte[]? LegacyAuditHmacKey { get; }

    /// <summary>Opens a governance connection without checking readiness (used by migration runners before initialization).</summary>
    internal ValueTask<DbConnection> OpenUncheckedConnectionAsync(CancellationToken ct = default);

    /// <summary>Records an audit event outside an existing transaction.</summary>
    internal Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default);

    /// <summary>Runs rollback bookkeeping (clearing deferred audit entries) for <paramref name="tx"/>.</summary>
    internal void OnTransactionRolledBack(DbTransaction tx);

    /// <summary>Reads routing metadata and builds a consent event write payload inside <paramref name="tx"/>.</summary>
    internal Task<ConsentEventWrite> BuildGrantEventWriteAsync(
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
        CancellationToken ct);

    /// <summary>Appends a consent event row inside <paramref name="tx"/>.</summary>
    internal Task AppendConsentEventInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        ConsentEventWrite entry,
        CancellationToken ct);

    /// <summary>Emits grant-revoked consent events for <paramref name="revokedEvents"/> inside <paramref name="tx"/>.</summary>
    internal Task EmitGrantRevokedEventsInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        IReadOnlyList<PendingGrantRevokedEvent> revokedEvents,
        CancellationToken ct,
        bool requireRoutingRow = false);

    /// <summary>Loads a consent by id.</summary>
    internal Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct);

    /// <summary>Reads the current catalog version.</summary>
    internal Task<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct);

    /// <summary>Loads a consent request by id.</summary>
    internal Task<Autheris.Domain.Model.ConsentRequest?> GetConsentRequestAsync(Guid requestId, CancellationToken ct);

    /// <summary>Engine-specific SQL for reading a consent request status with a row lock.</summary>
    internal string SelectRequestStatusForUpdateSql { get; }

    /// <summary>Test seam invoked inside decision transactions between locked read and guarded state transition.</summary>
    internal Func<DbConnection, DbTransaction, CancellationToken, Task>? ConsentStatusUpdateSeam { get; }

    /// <summary>Drains queued audit entries so subsequent chain reads see every committed entry.</summary>
    internal Task FlushAuditChannelAsync(CancellationToken ct);

    /// <summary>Loads the current end anchor if it exists and its signature is valid; otherwise <c>null</c>.</summary>
    internal Autheris.Application.Audit.AuditChainAnchor? TryLoadVerifiedAnchor();

    /// <summary>Returns the configured grant-record writer, or throws <see cref="Autheris.Application.Governance.Grants.Records.GrantRecordUnavailableException"/>.</summary>
    internal Autheris.Application.Governance.Grants.Records.IGrantWriter RequireGrantWriter();
}

/// <summary>Command construction shared by the governance stores.</summary>
internal static class GovernanceDbCommands
{
    /// <summary>Creates a command on <paramref name="connection"/>, enlisted in <paramref name="transaction"/>, with <paramref name="sql"/> as its text.</summary>
    public static DbCommand CreateGovernanceCommand(this DbConnection connection, DbTransaction? transaction, string sql)
    {
        var cmd = connection.CreateCommand();
        if (transaction is not null)
        {
            cmd.Transaction = transaction;
        }

        cmd.CommandText = sql;
        return cmd;
    }
}
