namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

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
