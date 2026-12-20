namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class ProcedureInvoker
{
    /// <summary>
    /// Runs a write procedure (<see cref="ProcedureKind.Procedure"/> only) as a stored procedure call with typed parameters. The security
    /// context goes into the session first. On PostgreSQL the session transaction exists for the session settings only and is committed
    /// after a successful call; on SQL Server the procedure commits itself. On Databricks there is no session and no transaction: the call is
    /// one <c>CALL</c> statement and the procedure owns its atomicity.
    /// With <paramref name="maxAffectedRows"/> the call runs in a transaction on SQL Server and PostgreSQL that is committed only when the
    /// driver reports an affected-row count within the cap; a larger count or no count (<c>SET NOCOUNT ON</c>, a PostgreSQL <c>CALL</c>)
    /// rolls the call back (fail closed). Databricks cannot roll back a call, so a cap is refused there before any database access.
    /// </summary>
    public async Task<ProcedureWriteOutcome> ExecuteWriteAsync(
        ProcedureDefinition definition,
        IReadOnlyDictionary<string, object?> clientValues,
        ProcedureSecurityContext security,
        long? maxAffectedRows,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentNullException.ThrowIfNull(clientValues);
        ArgumentNullException.ThrowIfNull(security);
        if (definition.Kind != ProcedureKind.Procedure)
        {
            throw new InvalidOperationException("Only stored procedures can be executed as write procedures.");
        }

        if (maxAffectedRows is <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxAffectedRows), "The affected-row cap must be positive when set.");
        }

        var settings = _options.Value.SqlEndpoints.Procedures;
        var (connection, connOptions) = await _connections.OpenAsync(definition, ct).ConfigureAwait(false);
        await using (connection.ConfigureAwait(false))
        {
            if (!DataSourceProvider.TryResolveDialect(connOptions.Provider, out var dialect) || !ProcedureConnectionProvider.IsAdmittedDialect(dialect))
            {
                throw new InvalidOperationException(ProcedureConnectionProvider.UnsupportedDialectMessage(_connections.ResolveName(definition)));
            }

            DbTransaction? transaction = null;
            try
            {
                if (dialect == DatabaseDialect.SqlServer)
                {
                    await using var init = connection.CreateCommand();
                    init.CommandType = CommandType.Text;
                    init.CommandTimeout = 30;
                    init.CommandText = "SET XACT_ABORT ON; SET LOCK_TIMEOUT " + settings.LockTimeoutMs.ToString(CultureInfo.InvariantCulture) + ";";
                    await init.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    await _sessionInitializer.InitializeSessionAsync(connection, tx: null, dialect, userSid: security.UserSid, purpose: security.Purpose, ct: ct).ConfigureAwait(false);
                    if (maxAffectedRows is not null)
                    {
                        // the procedure's own BEGIN/COMMIT nests inside this transaction, so a call over the cap can still be rolled back.
                        transaction = await connection.BeginTransactionAsync(ct).ConfigureAwait(false);
                    }
                }
                else if (dialect == DatabaseDialect.PostgreSql)
                {
                    transaction = await _sessionInitializer.InitializeSessionAsync(
                        connection, dialect, userSid: security.UserSid, purpose: security.Purpose, requireTransaction: true, ct: ct).ConfigureAwait(false);
                }

                // Defense in depth: a capped call without a transaction to roll back (Databricks; the caller refuses it before this point)
                // never runs uncapped.
                if (maxAffectedRows is not null && transaction is null)
                {
                    throw new InvalidOperationException("An affected-row cap needs a transaction to roll the call back.");
                }

                await using var cmd = connection.CreateCommand();
                cmd.Transaction = transaction;
                cmd.CommandTimeout = Math.Max(1, Math.Min(definition.TimeoutSeconds, settings.MaxTimeoutSeconds));
                TryEnableBindByName(cmd);
                if (dialect == DatabaseDialect.Databricks)
                {
                    // no transaction: the procedure owns atomicity (the caller refuses a row cap it cannot enforce).
                    ConfigureDatabricksCall(cmd, definition, clientValues, security, connOptions);
                }
                else
                {
                    BuildArguments(cmd, definition, clientValues, security, dialect, "@");
                    EnsureIdentifier(definition.ProcedureName, allowSchema: true);
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.CommandText = definition.ProcedureName;
                }

                try
                {
                    var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                    if (maxAffectedRows is { } cap && (affected < 0 || affected > cap))
                    {
                        await transaction!.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                        throw new ProcedureWriteRowCapExceededException(affected >= 0 ? affected : null, cap);
                    }

                    if (transaction != null)
                    {
                        await transaction.CommitAsync(ct).ConfigureAwait(false);
                    }

                    return new ProcedureWriteOutcome(affected >= 0 ? affected : null);
                }
                catch (DbException ex) when (TryGetBusinessError(ex, definition, out int? errorNumber, out string? sqlState))
                {
                    throw new ProcedureBusinessException(errorNumber, sqlState);
                }
            }
            finally
            {
                if (transaction != null)
                {
                    await transaction.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }
}
