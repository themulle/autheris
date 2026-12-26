namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Records dbt run results and answers the health of a table. The states are stored (<see cref="IDbtHealthStore"/>), so they hold on every replica
/// and after a restart; the decision point refuses the reads of a quarantined table. This class keeps a copy for <see cref="CopyLifetime"/> for the
/// channel that explains the refusal and names degraded tables.
/// </summary>
public sealed class DbtHealthCircuitBreaker(IDbtTestTargetMap testTargetMap, IDbtHealthStore store, TimeProvider time, ILogger<DbtHealthCircuitBreaker> logger) : IDbtHealthCircuitBreaker
{
    internal static readonly TimeSpan CopyLifetime = TimeSpan.FromSeconds(5);

    private readonly IDbtTestTargetMap _testTargetMap = testTargetMap ?? throw new ArgumentNullException(nameof(testTargetMap));
    private readonly ILogger<DbtHealthCircuitBreaker> _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    private Copy? _copy;

    private sealed record Copy(IReadOnlyDictionary<string, DbtHealthState> States, long ReadAt);

    public async ValueTask<DbtHealthState> GetTableHealthAsync(TableIdentifier table, CancellationToken ct = default) =>
        // EXT-08: Exact match only; eliminate prefix collisions. Healthy if no adverse test run is recorded.
        (await StatesAsync(ct).ConfigureAwait(false)).TryGetValue(table.ToString(), out var state)
            ? state
            : new DbtHealthState(table, DbtModelHealthStatus.Healthy, [], time.GetUtcNow());

    public async Task<DbtHealthState> SetTableHealthAsync(
        TableIdentifier table,
        DbtModelHealthStatus status,
        IReadOnlyList<DbtTestFailure> failures,
        CancellationToken ct = default)
    {
        var state = new DbtHealthState(table, status, failures, time.GetUtcNow());
        await StoreAsync([state], ct).ConfigureAwait(false);
        return state;
    }

    public async Task<IReadOnlyDictionary<TableIdentifier, DbtHealthState>> GetAllHealthStatesAsync(CancellationToken ct = default) =>
        (await StatesAsync(ct).ConfigureAwait(false)).Values.ToDictionary(static s => s.Table);

    private async ValueTask<IReadOnlyDictionary<string, DbtHealthState>> StatesAsync(CancellationToken ct)
    {
        var copy = Volatile.Read(ref _copy);
        if (copy is not null && time.GetElapsedTime(copy.ReadAt) < CopyLifetime)
        {
            return copy.States;
        }

        var readAt = time.GetTimestamp();
        IReadOnlyDictionary<string, DbtHealthState> states;
        try
        {
            states = (await store.ReadHealthAsync(ct).ConfigureAwait(false)).ToDictionary(static s => s.Table.ToString(), StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Only the explanation is missing: a quarantined table is refused by the decision point, from its metadata.
            _logger.LogWarning("The dbt health states could not be read ({ErrorType}); the last known ones stay in use.", ex.GetType().Name);
            states = copy?.States ?? new Dictionary<string, DbtHealthState>(StringComparer.OrdinalIgnoreCase);
        }

        Volatile.Write(ref _copy, new Copy(states, readAt));
        return states;
    }

    /// <summary>Stores the states and returns the quarantined tables the catalog does not contain: their failure closes nothing.</summary>
    private async Task<IReadOnlyList<string>> StoreAsync(IReadOnlyCollection<DbtHealthState> states, CancellationToken ct)
    {
        await store.WriteHealthAsync(states, ct).ConfigureAwait(false);
        Volatile.Write(ref _copy, null);
        foreach (var state in states)
        {
            _logger.LogInformation(
                "dbt Circuit Breaker updated table {Table} to status {Status} with {Count} failure(s).",
                state.Table, state.Status, state.ActiveFailures.Count);
        }

        var stored = await StatesAsync(ct).ConfigureAwait(false);
        var unknown = states.Where(s => s.Status == DbtModelHealthStatus.Quarantined && !stored.ContainsKey(s.Table.ToString())).Select(static s => s.Table.ToString()).ToList();
        if (unknown.Count > 0)
        {
            _logger.LogWarning("The dbt failures of {Tables} have no effect: the catalog does not contain the tables.", string.Join(", ", unknown));
        }

        return unknown;
    }

    public async Task<DbtRunResultsReport> RecordRunResultsAsync(Stream runResultsStream, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(runResultsStream);

        var jsonOptions = new JsonDocumentOptions
        {
            AllowTrailingCommas = true,
            CommentHandling = JsonCommentHandling.Skip,
            MaxDepth = 64
        };

        using var document = await JsonDocument.ParseAsync(runResultsStream, jsonOptions, ct).ConfigureAwait(false);
        var root = document.RootElement;

        // Parse Metadata
        var dbtVersion = "unknown";
        var generatedAt = DateTimeOffset.UtcNow;
        var totalElapsedTime = TimeSpan.Zero;

        if (root.TryGetProperty("metadata", out var metaElem))
        {
            if (metaElem.TryGetProperty("dbt_version", out var verProp))
            {
                dbtVersion = verProp.GetString() ?? "unknown";
            }
            if (metaElem.TryGetProperty("generated_at", out var genProp) && genProp.TryGetDateTimeOffset(out var dt))
            {
                generatedAt = dt;
            }
        }

        if (root.TryGetProperty("elapsed_time", out var elProp) && elProp.TryGetDouble(out var elSec))
        {
            totalElapsedTime = TimeSpan.FromSeconds(elSec);
        }

        var resultsList = new List<DbtModelExecutionResult>();
        var tableFailures = new Dictionary<TableIdentifier, List<DbtTestFailure>>();
        var tableStatuses = new Dictionary<TableIdentifier, DbtModelHealthStatus>();
        var unattributedFailures = new List<string>();

        await _testTargetMap.RefreshAsync(ct).ConfigureAwait(false);
        var knownModels = _testTargetMap.GetKnownModels();

        if (root.TryGetProperty("results", out var resultsElem) && resultsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in resultsElem.EnumerateArray())
            {
                ct.ThrowIfCancellationRequested();

                var uniqueId = item.TryGetProperty("unique_id", out var uidProp) ? uidProp.GetString() ?? "" : "";
                var status = item.TryGetProperty("status", out var stProp) ? stProp.GetString() ?? "" : "";
                var message = item.TryGetProperty("message", out var msgProp) ? msgProp.GetString() : null;
                var execTime = TimeSpan.Zero;
                if (item.TryGetProperty("execution_time", out var extProp) && extProp.TryGetDouble(out var sec))
                {
                    execTime = TimeSpan.FromSeconds(sec);
                }

                int? failuresCount = null;
                if (item.TryGetProperty("failures", out var fProp) && fProp.TryGetInt32(out var fc))
                {
                    failuresCount = fc;
                }

                resultsList.Add(new DbtModelExecutionResult(uniqueId, status, execTime, failuresCount, message));

                if (uniqueId.StartsWith("model.", StringComparison.OrdinalIgnoreCase) ||
                    uniqueId.StartsWith("seed.", StringComparison.OrdinalIgnoreCase))
                {
                    var modelName = ExtractModelNameFromUniqueId(uniqueId);
                    if (!_testTargetMap.TryResolveModel(uniqueId, out var tableId) &&
                        !_testTargetMap.TryResolveModel(modelName, out tableId) &&
                        !knownModels.TryGetValue(modelName, out tableId))
                    {
                        // A model the last manifest sync did not map has no catalog identity; its failure is reported as unattributed.
                        if (string.Equals(status, "error", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(status, "fail", StringComparison.OrdinalIgnoreCase))
                        {
                            unattributedFailures.Add(uniqueId);
                            _logger.LogWarning("Unattributed model failure for {UniqueId}: no matching catalog table found.", uniqueId);
                        }

                        continue;
                    }

                    if (string.Equals(status, "error", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(status, "fail", StringComparison.OrdinalIgnoreCase))
                    {
                        tableStatuses[tableId] = DbtModelHealthStatus.Quarantined;
                        EnsureFailureList(tableFailures, tableId).Add(new DbtTestFailure(
                            TestName: "model_execution",
                            ModelName: tableId.TableName,
                            ColumnName: null,
                            Severity: "error",
                            Message: message,
                            FailedRowsCount: failuresCount));
                    }
                    else if (string.Equals(status, "warn", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!tableStatuses.TryGetValue(tableId, out var existing) || existing != DbtModelHealthStatus.Quarantined)
                        {
                            tableStatuses[tableId] = DbtModelHealthStatus.Degraded;
                        }
                    }
                    else if (string.Equals(status, "success", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(status, "pass", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!tableStatuses.ContainsKey(tableId))
                        {
                            tableStatuses[tableId] = DbtModelHealthStatus.Healthy;
                        }
                    }
                }
                else if (uniqueId.StartsWith("test.", StringComparison.OrdinalIgnoreCase))
                {
                    var isFail = string.Equals(status, "fail", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(status, "error", StringComparison.OrdinalIgnoreCase);
                    var isWarn = string.Equals(status, "warn", StringComparison.OrdinalIgnoreCase);

                    if (isFail || isWarn)
                    {
                        var parts = uniqueId.Split('.');
                        var testPart = parts.Length >= 3 ? parts[2] : uniqueId;

                        IReadOnlyList<TableIdentifier> targetTables;
                        if (_testTargetMap.TryResolveTest(uniqueId, out var resolved) && resolved.Count > 0)
                        {
                            targetTables = resolved;
                        }
                        else
                        {
                            // Unresolvable test: candidate matching against the known model names
                            var candidates = FindCandidateModels(uniqueId, knownModels);
                            if (candidates.Count > 0)
                            {
                                targetTables = candidates;
                            }
                            else
                            {
                                unattributedFailures.Add(uniqueId);
                                _logger.LogWarning("Unattributed test failure for {UniqueId}: no matching model found.", uniqueId);
                                targetTables = Array.Empty<TableIdentifier>();
                            }
                        }

                        foreach (var targetTable in targetTables)
                        {
                            var (testType, columnName) = ParseTestTypeAndColumn(testPart, targetTable.TableName);

                            if (isFail)
                            {
                                tableStatuses[targetTable] = DbtModelHealthStatus.Quarantined;
                                EnsureFailureList(tableFailures, targetTable).Add(new DbtTestFailure(
                                    TestName: testType,
                                    ModelName: targetTable.TableName,
                                    ColumnName: columnName,
                                    Severity: "error",
                                    Message: message,
                                    FailedRowsCount: failuresCount));
                            }
                            else if (isWarn)
                            {
                                if (!tableStatuses.TryGetValue(targetTable, out var current) || current != DbtModelHealthStatus.Quarantined)
                                {
                                    tableStatuses[targetTable] = DbtModelHealthStatus.Degraded;
                                }
                                EnsureFailureList(tableFailures, targetTable).Add(new DbtTestFailure(
                                    TestName: testType,
                                    ModelName: targetTable.TableName,
                                    ColumnName: columnName,
                                    Severity: "warn",
                                    Message: message,
                                    FailedRowsCount: failuresCount));
                            }
                        }
                    }
                }
            }
        }

        unattributedFailures.AddRange(await StoreAsync(
            [.. tableStatuses.Select(t => new DbtHealthState(t.Key, t.Value, tableFailures.TryGetValue(t.Key, out var list) ? list : [], time.GetUtcNow()))], ct).ConfigureAwait(false));

        return new DbtRunResultsReport(dbtVersion, generatedAt, totalElapsedTime, resultsList, unattributedFailures);
    }

    public async Task ResetTableHealthAsync(TableIdentifier table, CancellationToken ct = default)
    {
        // EXT-08: Exact match only
        await store.ClearHealthAsync(table, ct).ConfigureAwait(false);
        Volatile.Write(ref _copy, null);
        _logger.LogInformation("dbt Circuit Breaker reset table health for {Table}.", table);
    }

    public async Task ResetAllAsync(CancellationToken ct = default)
    {
        await store.ClearHealthAsync(null, ct).ConfigureAwait(false);
        Volatile.Write(ref _copy, null);
        _logger.LogInformation("dbt Circuit Breaker reset all table health states.");
    }

    private static List<DbtTestFailure> EnsureFailureList(Dictionary<TableIdentifier, List<DbtTestFailure>> dict, TableIdentifier table)
    {
        if (!dict.TryGetValue(table, out var list))
        {
            list = new List<DbtTestFailure>();
            dict[table] = list;
        }
        return list;
    }

    private static string ExtractModelNameFromUniqueId(string uniqueId)
    {
        var parts = uniqueId.Split('.');
        return parts.Length > 0 ? parts[^1] : uniqueId;
    }

    private static List<TableIdentifier> FindCandidateModels(string testUniqueId, IReadOnlyDictionary<string, TableIdentifier> knownModels)
    {
        var parts = testUniqueId.Split('.');
        var testPart = parts.Length >= 3 ? parts[2] : testUniqueId;

        var candidates = new List<TableIdentifier>();
        string[] standardPrefixes = ["not_null_", "unique_", "accepted_values_", "relationships_"];

        foreach (var (modelName, tableId) in knownModels)
        {
            if (candidates.Contains(tableId)) continue;

            if (testPart.Equals(modelName, StringComparison.OrdinalIgnoreCase))
            {
                candidates.Add(tableId);
                continue;
            }

            var matched = false;
            foreach (var prefix in standardPrefixes)
            {
                if (testPart.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    var rem = testPart[prefix.Length..];
                    if (rem.Equals(modelName, StringComparison.OrdinalIgnoreCase) ||
                        rem.StartsWith(modelName + "_", StringComparison.OrdinalIgnoreCase))
                    {
                        candidates.Add(tableId);
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched)
            {
                if (testPart.Contains("_" + modelName + "_", StringComparison.OrdinalIgnoreCase) ||
                    testPart.EndsWith("_" + modelName, StringComparison.OrdinalIgnoreCase) ||
                    testPart.StartsWith(modelName + "_", StringComparison.OrdinalIgnoreCase))
                {
                    candidates.Add(tableId);
                }
            }
        }

        return candidates;
    }

    private static (string TestType, string? ColumnName) ParseTestTypeAndColumn(string testPart, string targetModelName)
    {
        string[] standardPrefixes = ["not_null_", "unique_", "accepted_values_", "relationships_"];
        foreach (var prefix in standardPrefixes)
        {
            if (testPart.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                var testType = prefix.TrimEnd('_');
                var rem = testPart[prefix.Length..];
                if (rem.StartsWith(targetModelName + "_", StringComparison.OrdinalIgnoreCase))
                {
                    var col = rem[(targetModelName.Length + 1)..];
                    return (testType, col);
                }
                return (testType, null);
            }
        }

        var split = testPart.Split('_');
        return (split[0], null);
    }
}
