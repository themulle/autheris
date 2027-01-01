namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Ast.Emit;

/// <summary>Asks the data source of a catalog table which columns it knows.</summary>
public interface ISourceColumnProbe
{
    /// <summary>
    /// The names of <paramref name="columns"/> the source can read from the table, in the spelling a governed read uses. Never throws for a
    /// source that does not answer: the result says so.
    /// </summary>
    Task<SourceColumnProbeResult> ProbeAsync(TableMetadata table, IReadOnlyCollection<string> columns, CancellationToken ct = default);
}

public enum SourceColumnProbeStatus
{
    /// <summary>The source answered: a name that is not listed as known does not exist there.</summary>
    Answered,

    /// <summary>The table is not read through a SQL connection, so there is nobody to ask.</summary>
    NotSql,

    /// <summary>The source is there, but it refused the question: no such table, no permission or another error of the statement.</summary>
    Refused,

    /// <summary>No configured connection, no connection or no answer in time.</summary>
    Unavailable
}

public sealed record SourceColumnProbeResult(SourceColumnProbeStatus Status, IReadOnlySet<string> Known)
{
    public static SourceColumnProbeResult None(SourceColumnProbeStatus status) => new(status, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
}

/// <summary>
/// The probe over the governed row reader (<see cref="ICrossSourceRowReader"/>). It reads data like every other statement and never source
/// metadata: it selects the columns by a key that is NULL, so no row matches, and the error for an unknown column is the answer.
/// </summary>
public sealed partial class SourceColumnProbe(
    ICrossSourceRowReader rows, IOptions<GatewayOptions> options, ILogger<SourceColumnProbe> logger) : ISourceColumnProbe
{
    private const int MaxColumnsPerStatement = 200;

    public async Task<SourceColumnProbeResult> ProbeAsync(TableMetadata table, IReadOnlyCollection<string> columns, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(columns);
        if (table.Table.DataSourceType != DataSourceType.Sql || !DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect))
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.NotSql);
        }

        var source = string.IsNullOrWhiteSpace(table.Table.SourceName) ? table.Identifier.Domain : table.Table.SourceName;
        if (options.Value.DataSources?.Connections is not { } configured || !configured.ContainsKey(source))
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.Unavailable);
        }

        // The name of the table stands for the whole row in some sources, so a column of that name cannot be told from it.
        var names = columns.Where(c => SqlIdentifierGuard.IsValidIdentifier(c) && !string.Equals(c, table.Identifier.TableName, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (names.Length == 0 || table.Columns.Count == 0)
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.Refused);
        }

        try
        {
            var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var chunk in names.Chunk(MaxColumnsPerStatement))
            {
                await AskAsync(table, dialect, chunk, known, ct).ConfigureAwait(false);
            }

            // Before a name counts as unknown, the key column of the question must be known itself.
            return known.Count == names.Length || await HasAllAsync(table, dialect, [], ct).ConfigureAwait(false)
                ? new SourceColumnProbeResult(SourceColumnProbeStatus.Answered, known)
                : SourceColumnProbeResult.None(SourceColumnProbeStatus.Refused);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // The database message can name objects; only the exception type is logged.
            LogUnavailable(logger, source, ex.GetType().Name);
            return SourceColumnProbeResult.None(
                DataAccessErrorClassifier.Classify(ex) is DataAccessErrorKind.SourceSchemaMismatch or DataAccessErrorKind.SourcePermissionDenied or DataAccessErrorKind.StatementRejected
                    ? SourceColumnProbeStatus.Refused
                    : SourceColumnProbeStatus.Unavailable);
        }
    }

    /// <summary>One statement for all columns; when the source misses one of them, each half is asked on its own.</summary>
    private async Task AskAsync(TableMetadata table, DatabaseDialect dialect, ArraySegment<string> columns, HashSet<string> known, CancellationToken ct)
    {
        if (await HasAllAsync(table, dialect, columns, ct).ConfigureAwait(false))
        {
            known.UnionWith(columns);
        }
        else if (columns.Count > 1)
        {
            var half = columns.Count / 2;
            await AskAsync(table, dialect, columns[..half], known, ct).ConfigureAwait(false);
            await AskAsync(table, dialect, columns[half..], known, ct).ConfigureAwait(false);
        }
    }

    private async Task<bool> HasAllAsync(TableMetadata table, DatabaseDialect dialect, IReadOnlyList<string> columns, CancellationToken ct)
    {
        var key = table.PrimaryKeyColumns.Select(table.GetColumn).FirstOrDefault(static c => c is not null) ?? table.Columns[0];
        var target = table with { Columns = [key, .. columns.Select(c => new TableColumn { ColumnName = c })] };
        try
        {
            await rows.ReadRowsByKeysAsync(new CrossSourceKeyReadRequest(target, [key.ColumnName], columns, [new CompositeKey([null])], UserSid: null), ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException && IsUnknownColumn(dialect, ex))
        {
            return false;
        }
    }

    /// <summary>The classification of the governed execution, which answers an unknown column (and no other provider error) like a denied one.</summary>
    private static bool IsUnknownColumn(DatabaseDialect dialect, Exception error) =>
        SqlDialectMapper.TryToTargetDialect(dialect, out var target) &&
        DmlErrorSanitizer.Map(target, error).Code == GovernedSqlErrorCodes.PolicyDenied;

    [LoggerMessage(EventId = 4660, Level = LogLevel.Warning, Message = "The data source {Source} could not be asked for its columns ({ErrorType}).")]
    private static partial void LogUnavailable(ILogger logger, string source, string errorType);
}
