namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>One <c>pg_proc</c> row of the probe query.</summary>
internal readonly record struct PgProcRow(char Kind, bool SecurityDefiner, bool Variadic, string[]? Config, string[]? ArgModes, string[]? ArgNames);

/// <summary>
/// Checks a PostgreSQL write procedure target against the catalog before a product may use it: exactly one procedure (no overload),
/// no function, no OUT, INOUT or variadic argument, the declared argument names in the declared order, and no SECURITY DEFINER
/// without a pinned <c>search_path</c>. The query is one constant text with bound values and returns catalog data only. The probe
/// runs on every sync; the source owner is the trusted party for DDL after the sync (a target that later turns into a function or
/// changes its parameters makes the call fail with a generic database error, never a wrong execution).
/// </summary>
public sealed class PostgreSqlProcedureTargetProbe : IProcedureTargetProbe
{
    internal const string NotFound = "PG_TARGET_NOT_FOUND";
    internal const string Ambiguous = "PG_TARGET_AMBIGUOUS";
    internal const string NotProcedure = "PG_TARGET_NOT_PROCEDURE";
    internal const string OutParameter = "PG_OUT_PARAMETER";
    internal const string VariadicParameter = "PG_VARIADIC_PARAMETER";
    internal const string SignatureMismatch = "PG_SIGNATURE_MISMATCH";
    internal const string UnpinnedSecurityDefiner = "PG_SECURITY_DEFINER_UNPINNED";
    internal const string ProbeFailed = "PG_PROBE_FAILED";

    /// <summary>A SECURITY DEFINER target without a pinned search_path is always rejected; there is no option.</summary>
    internal const bool RejectUnpinnedSecurityDefiner = true;

    internal const int TimeoutSeconds = 5;

    internal const string ProbeSql =
        "SELECT p.prokind::text, p.prosecdef, (p.provariadic <> 0), p.proconfig, p.proargmodes::text[], p.proargnames " +
        "FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace " +
        "WHERE n.nspname = @schema AND p.proname = @name LIMIT 2";

    private readonly ProcedureConnectionProvider _connections;
    private readonly ILogger<PostgreSqlProcedureTargetProbe>? _logger;

    public PostgreSqlProcedureTargetProbe(ProcedureConnectionProvider connections, ILogger<PostgreSqlProcedureTargetProbe>? logger = null)
    {
        _connections = connections ?? throw new ArgumentNullException(nameof(connections));
        _logger = logger;
    }

    public async Task<string?> CheckWriteTargetAsync(ProcedureDefinition definition, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(definition);
        try
        {
            if (!DataSourceProvider.TryResolveDialect(_connections.Resolve(definition).Provider, out var dialect) ||
                dialect != DatabaseDialect.PostgreSql)
            {
                return null;
            }

            string[] segments = definition.ProcedureName.Split('.');
            if (segments.Length != 2 || !SqlIdentifierGuard.IsValidQualifiedIdentifier(definition.ProcedureName, minSegments: 2, maxSegments: 2))
            {
                return ProbeFailed;
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(TimeoutSeconds));
            var (connection, _) = await _connections.OpenAsync(definition, timeout.Token).ConfigureAwait(false);
            await using (connection.ConfigureAwait(false))
            {
                await using var cmd = connection.CreateCommand();
                cmd.CommandType = CommandType.Text;
                cmd.CommandTimeout = TimeoutSeconds;
                cmd.CommandText = ProbeSql;
                // unquoted identifiers fold to lower case in PostgreSQL, exactly as Npgsql sends the name; the guarded names are ASCII.
                AddText(cmd, "@schema", FoldIdentifier(segments[0]));
                AddText(cmd, "@name", FoldIdentifier(segments[1]));

                var rows = new List<PgProcRow>(2);
                await using var reader = await cmd.ExecuteReaderAsync(timeout.Token).ConfigureAwait(false);
                while (await reader.ReadAsync(timeout.Token).ConfigureAwait(false))
                {
                    rows.Add(new PgProcRow(
                        reader.GetString(0) is { Length: > 0 } kind ? kind[0] : '?',
                        reader.GetBoolean(1),
                        reader.GetBoolean(2),
                        ReadArray(reader, 3),
                        ReadArray(reader, 4),
                        ReadArray(reader, 5)));
                }

                return Evaluate(rows, definition, RejectUnpinnedSecurityDefiner);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger?.LogWarning("PostgreSQL procedure target probe failed with {ExceptionType}.", ex.GetType().Name);
            return ProbeFailed;
        }
    }

    /// <summary>Applies the admission rules to the catalog rows of the target; null admits, otherwise a fixed failure code.</summary>
    internal static string? Evaluate(IReadOnlyList<PgProcRow> rows, ProcedureDefinition definition, bool rejectUnpinnedSecurityDefiner)
    {
        if (rows.Count == 0)
        {
            return NotFound;
        }

        if (rows.Count > 1)
        {
            return Ambiguous;
        }

        var row = rows[0];
        if (row.Kind != 'p')
        {
            return NotProcedure;
        }

        if (row.Variadic)
        {
            return VariadicParameter;
        }

        if (row.ArgModes is not null && row.ArgModes.Any(m => m is "o" or "b" or "t"))
        {
            return OutParameter;
        }

        if (row.ArgNames is null || !row.ArgNames.SequenceEqual(definition.ArgumentOrder, StringComparer.Ordinal))
        {
            return SignatureMismatch;
        }

        bool pinned = row.Config is not null && row.Config.Any(c => c.StartsWith("search_path=", StringComparison.OrdinalIgnoreCase));
        return row.SecurityDefiner && !pinned && rejectUnpinnedSecurityDefiner ? UnpinnedSecurityDefiner : null;
    }

    internal static string FoldIdentifier(string identifier) => identifier.ToLowerInvariant();

    private static void AddText(DbCommand cmd, string name, string value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.DbType = DbType.String;
        p.Value = value;
        cmd.Parameters.Add(p);
    }

    private static string[]? ReadArray(DbDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetValue(ordinal) as string[] ?? throw new InvalidOperationException("Unexpected catalog column type.");
}
