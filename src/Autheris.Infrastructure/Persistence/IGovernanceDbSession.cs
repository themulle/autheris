namespace Autheris.Infrastructure.Persistence;

using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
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
