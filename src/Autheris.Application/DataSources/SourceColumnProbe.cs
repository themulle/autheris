namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Governance.Provisioning;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Ast.Emit;

/// <summary>Asks the data source of a catalog table which columns it knows, before an import adds them to the table.</summary>
public interface ISourceColumnProbe
{
    /// <summary>
    /// The names of <paramref name="columns"/> the source can read from the table, in the spelling a governed read uses. A source that does not
    /// answer never fails the import: the result says so. <paramref name="run"/> is one per import. A table that Autheris has granted in Unity
    /// Catalog is asked only with <paramref name="evenIfGranted"/>, for columns whose protection is to end that grant.
    /// </summary>
    Task<SourceColumnProbeResult> ProbeAsync(
        TableMetadata table, IReadOnlyCollection<string> columns, SourceColumnProbeRun run, bool evenIfGranted = false, CancellationToken ct = default);
}

public enum SourceColumnProbeStatus
{
    /// <summary>The source answered: a name that is neither known nor refused does not exist there.</summary>
    Answered,

    /// <summary>The table is not read through a SQL connection, so there is nobody to ask.</summary>
    NotSql,

    /// <summary>The source is there, but it refused the question: no such table, no permission or another error of the statement.</summary>
    Refused,

    /// <summary>No configured connection or no connection.</summary>
    Unavailable,

    /// <summary>No answer in time. Other tables of the source can still be asked.</summary>
    TimedOut,

    /// <summary>The table or the import has used up its statements (<see cref="SourceColumnProbeRun"/>).</summary>
    LimitReached,

    /// <summary>The source protects its tables itself and the gateway masks nothing there, so a masked column would close the table.</summary>
    Delegated,

    /// <summary>
    /// Autheris has granted the table in Unity Catalog. The grant shows the whole physical table, and any mask withdraws it. That is right for
    /// a column somebody protects, but not for one that nobody has said anything about.
    /// </summary>
    GrantedInUnityCatalog
}

/// <summary>The names in <paramref name="Known"/> are verified whatever the status says.</summary>
public sealed record SourceColumnProbeResult(SourceColumnProbeStatus Status, IReadOnlySet<string> Known)
{
    /// <summary>Columns the source refused on their own (no permission on the column).</summary>
    public IReadOnlySet<string> Refused { get; init; } = new HashSet<string>();

    public static SourceColumnProbeResult None(SourceColumnProbeStatus status) => new(status, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
}

/// <summary>
/// The probe over the governed row reader (<see cref="ICrossSourceRowReader"/>). It selects the columns like every other statement, with a
/// constant false condition, and never reads source metadata: the error for an unknown column is the answer.
/// </summary>
public sealed partial class SourceColumnProbe(
    ICrossSourceRowReader rows, IOptions<GatewayOptions> options, IUcProvisioningStore provisioning, ILogger<SourceColumnProbe> logger) : ISourceColumnProbe
{
    private const int MaxColumnsPerStatement = 200;

    public async Task<SourceColumnProbeResult> ProbeAsync(
        TableMetadata table, IReadOnlyCollection<string> columns, SourceColumnProbeRun run, bool evenIfGranted = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(columns);
        ArgumentNullException.ThrowIfNull(run);
        if (AccessDecisionPoint.WithConnectionEnforcementMode(table, options.Value).IsDelegatedSource)
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.Delegated);
        }

        if (table.Table.DataSourceType != DataSourceType.Sql || !DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect))
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.NotSql);
        }

        var source = string.IsNullOrWhiteSpace(table.Table.SourceName) ? table.Identifier.Domain : table.Table.SourceName;
        if (options.Value.DataSources?.Connections is not { } configured || !configured.ContainsKey(source) || run.IsClosed(source))
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.Unavailable);
        }

        var (name, connection) = configured.FirstOrDefault(c => string.Equals(c.Key, table.Identifier.Domain, StringComparison.OrdinalIgnoreCase));
        if (!evenIfGranted && name is not null && await IsGrantedInUnityCatalogAsync(table, name, connection.Databricks, run, ct).ConfigureAwait(false))
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.GrantedInUnityCatalog);
        }

        // The name of the table stands for the whole row in some sources, so a column of that name cannot be told from it.
        var names = columns.Where(c => SqlIdentifierGuard.IsValidIdentifier(c) && !string.Equals(c, table.Identifier.TableName, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (names.Length == 0 || table.Columns.Count == 0)
        {
            return SourceColumnProbeResult.None(SourceColumnProbeStatus.Refused);
        }

        var question = new Question(table, dialect, run);
        var status = SourceColumnProbeStatus.Answered;
        try
        {
            foreach (var chunk in names.Chunk(MaxColumnsPerStatement))
            {
                status = await AskAsync(question, chunk, ct).ConfigureAwait(false);
                if (status != SourceColumnProbeStatus.Answered)
                {
                    break;
                }
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // The database message can name objects; only the exception type is logged.
            LogUnavailable(logger, source, ex.GetType().Name);
            status = DataAccessErrorClassifier.Classify(ex) switch
            {
                DataAccessErrorKind.SourceSchemaMismatch or DataAccessErrorKind.SourcePermissionDenied or DataAccessErrorKind.StatementRejected => SourceColumnProbeStatus.Refused,
                DataAccessErrorKind.Timeout => SourceColumnProbeStatus.TimedOut,
                _ => SourceColumnProbeStatus.Unavailable
            };
        }

        run.Record(source, status);
        return new SourceColumnProbeResult(status, question.Known) { Refused = question.Refused };
    }

    /// <summary>
    /// One statement for all columns; when the source does not accept it, each half is asked on its own. Before that, the table itself must
    /// be readable, so a table that is not there or not permitted costs two statements and makes no column unknown.
    /// </summary>
    private async Task<SourceColumnProbeStatus> AskAsync(Question question, ArraySegment<string> columns, CancellationToken ct)
    {
        var answer = await SelectAsync(question, columns, ct).ConfigureAwait(false);
        if (answer == Answer.Accepted)
        {
            question.Known.UnionWith(columns);
            question.IsReadable = true;
            return SourceColumnProbeStatus.Answered;
        }

        if (answer != Answer.LimitReached && !question.IsReadable)
        {
            var keyOnly = await SelectAsync(question, [], ct).ConfigureAwait(false);
            if (keyOnly is Answer.UnknownColumn or Answer.NoPermission)
            {
                return SourceColumnProbeStatus.Refused;
            }

            question.IsReadable = keyOnly == Answer.Accepted;
            answer = keyOnly == Answer.LimitReached ? keyOnly : answer;
        }

        if (answer == Answer.LimitReached)
        {
            return SourceColumnProbeStatus.LimitReached;
        }

        if (columns.Count == 1)
        {
            if (answer == Answer.NoPermission)
            {
                question.Refused.Add(columns[0]);
            }

            return SourceColumnProbeStatus.Answered;
        }

        var half = columns.Count / 2;
        var first = await AskAsync(question, columns[..half], ct).ConfigureAwait(false);
        return first == SourceColumnProbeStatus.Answered ? await AskAsync(question, columns[half..], ct).ConfigureAwait(false) : first;
    }

    private async Task<Answer> SelectAsync(Question question, IReadOnlyList<string> columns, CancellationToken ct)
    {
        if (question.Statements++ >= SourceColumnProbeRun.MaxStatementsPerTable || !question.Run.TryTakeStatement())
        {
            return Answer.LimitReached;
        }

        var table = question.Table;
        var key = table.PrimaryKeyColumns.Select(table.GetColumn).FirstOrDefault(static c => c is not null) ?? table.Columns[0];
        var target = table with { Columns = [key, .. columns.Select(c => new TableColumn { ColumnName = c })] };
        try
        {
            await rows.ReadRowsByKeysAsync(
                new CrossSourceKeyReadRequest(target, [key.ColumnName], columns, [], UserSid: null) { ColumnsOnly = true }, ct).ConfigureAwait(false);
            return Answer.Accepted;
        }
        catch (Exception ex) when (ex is not OperationCanceledException && IsUnknownColumn(question.Dialect, ex))
        {
            return Answer.UnknownColumn;
        }
        catch (Exception ex) when (DataAccessErrorClassifier.Classify(ex) == DataAccessErrorKind.SourcePermissionDenied)
        {
            return Answer.NoPermission;
        }
    }

    /// <summary>Whether the ledger of the Unity Catalog provisioning has a grant on the table that is not being withdrawn.</summary>
    private async Task<bool> IsGrantedInUnityCatalogAsync(
        TableMetadata table, string dataSource, DatabricksDataSourceOptions? databricks, SourceColumnProbeRun run, CancellationToken ct)
    {
        if (databricks?.Provisioning is null or { Mode: DatabricksProvisioningMode.Off } ||
            !UcSecurableNames.TryNormalizeSegment(databricks.Catalog, out var catalog) ||
            !UcSecurableNames.TryNormalizeSegment(table.Identifier.Schema, out var schema) ||
            !UcSecurableNames.TryNormalizeSegment(table.Identifier.TableName, out var name))
        {
            return false;
        }

        if (!run.GrantedTables.TryGetValue(dataSource, out var granted))
        {
            var ledger = await provisioning.ListLedgerAsync(dataSource, ct).ConfigureAwait(false);
            run.GrantedTables[dataSource] = granted = ledger
                .Where(static e => e.SecurableType == UcSecurableType.Table && e.State != UcLedgerState.RevokePending)
                .Select(static e => e.FullName)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        return granted.Contains($"{catalog}.{schema}.{name}");
    }

    /// <summary>The classification of the governed execution, which answers an unknown column (and no other provider error) like a denied one.</summary>
    private static bool IsUnknownColumn(DatabaseDialect dialect, Exception error) =>
        SqlDialectMapper.TryToTargetDialect(dialect, out var target) &&
        DmlErrorSanitizer.Map(target, error).Code == GovernedSqlErrorCodes.PolicyDenied;

    private enum Answer
    {
        Accepted,
        UnknownColumn,
        NoPermission,
        LimitReached
    }

    private sealed class Question(TableMetadata table, DatabaseDialect dialect, SourceColumnProbeRun run)
    {
        public TableMetadata Table { get; } = table;

        public DatabaseDialect Dialect { get; } = dialect;

        public SourceColumnProbeRun Run { get; } = run;

        public HashSet<string> Known { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<string> Refused { get; } = new(StringComparer.OrdinalIgnoreCase);

        public int Statements { get; set; }

        /// <summary>Whether a statement over the key column was accepted.</summary>
        public bool IsReadable { get; set; }
    }

    [LoggerMessage(EventId = 4660, Level = LogLevel.Warning, Message = "The data source {Source} could not be asked for its columns ({ErrorType}).")]
    private static partial void LogUnavailable(ILogger logger, string source, string errorType);
}
