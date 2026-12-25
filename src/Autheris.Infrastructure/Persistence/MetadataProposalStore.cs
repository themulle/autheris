namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using System.Runtime.CompilerServices;
using Autheris.Application.Governance.Metadata;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Governance-database store of metadata imports and proposals (<c>metadata_import_runs</c>, <c>metadata_proposals</c>, governance step 0010).
/// A decision is one conditional update: the status must still be pending, the proposal must not
/// have expired, the decider must not be the submitter (compared without case) and, for an approval, the state hash must match. A refused update
/// is classified by a follow-up read, so the first decision wins and every later one learns why it did not. The row stays locked while the write
/// the decision stands for runs; nothing else is locked, so readers and decisions of other proposals go on.
/// </summary>
public sealed class MetadataProposalStore(IGovernanceSqlDialect dialect) : IMetadataProposalStore
{
    private const string Columns =
        "id, run_id, qualified_name, column_name, change_kind, current_value, proposed_value, state_hash, status, submitted_by, submitted_at, expires_at, decided_by, decided_at, reason, justification";

    internal const string InsertRunSql =
        "INSERT INTO metadata_import_runs (id, kind, commit_id, repository, plan_hash, document_count, submitted_by, applied_at, counts_json) " +
        "VALUES (@id, @kind, @commitId, @repository, @planHash, @documents, @submittedBy, @appliedAt, @counts)";

    internal const string MarkAppliedSql = "UPDATE metadata_import_runs SET applied_at = @appliedAt, counts_json = @counts WHERE id = @id AND applied_at IS NULL";

    internal const string InsertProposalSql =
        "INSERT INTO metadata_proposals (" + Columns + ") VALUES (@id, @runId, @tableKey, @column, @kind, @current, @proposed, @stateHash, @status, @submittedBy, @submittedAt, @expiresAt, @decidedBy, @decidedAt, @reason, @justification)";

    internal const string FindSql = "SELECT " + Columns + " FROM metadata_proposals WHERE id = @id";

    private const string DecideSet =
        "UPDATE metadata_proposals SET status = @status, decided_by = @decidedBy, decided_at = @decidedAt, reason = @reason " +
        "WHERE id = @id AND status = 'PENDING' AND expires_at > @decidedAt AND LOWER(submitted_by) <> LOWER(@decidedBy)";

    internal const string DecideSql = DecideSet;
    internal const string DecideBoundSql = DecideSet + " AND state_hash = @expectedHash";

    internal const string ExpireSql = "UPDATE metadata_proposals SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= @now";

    internal const string TablesOfSourceSql = "SELECT qualified_name FROM data_contracts WHERE source_contract_id = @source ORDER BY qualified_name";

    private const int StreamPageSize = 5000;
    private const int MaxAttempts = 3;

    /// <summary>The longest time a decision keeps its proposal locked for the write it stands for.</summary>
    private static readonly TimeSpan HeldTimeout = TimeSpan.FromSeconds(30);

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task RecordRunAsync(MetadataImportRun run, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(run);
        Require(run.Id, 36, "Id");
        Require(run.Kind, 32, "Kind");
        Require(run.PlanHash, 64, "PlanHash");
        Require(run.SubmittedBy, 256, "SubmittedBy");
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, InsertRunSql);
        cmd.AddBound("@id", run.Id);
        cmd.AddBound("@kind", run.Kind);
        cmd.AddBound("@commitId", run.CommitId, DbType.String);
        cmd.AddBound("@repository", run.Repository, DbType.String);
        cmd.AddBound("@planHash", run.PlanHash);
        cmd.AddBound("@documents", run.DocumentCount, DbType.Int32);
        cmd.AddBound("@submittedBy", run.SubmittedBy);
        cmd.AddBoundTimestamp("@appliedAt", run.AppliedAt);
        cmd.AddBound("@counts", run.CountsJson, DbType.String);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<bool> MarkRunAppliedAsync(string runId, DateTimeOffset appliedAt, string? countsJson, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(runId);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, MarkAppliedSql);
        cmd.AddBound("@id", runId);
        cmd.AddBoundTimestamp("@appliedAt", appliedAt);
        cmd.AddBound("@counts", countsJson, DbType.String);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task AddAsync(MetadataProposal proposal, CancellationToken ct = default)
    {
        Validate(proposal);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await InsertAsync(conn, proposal, ct).ConfigureAwait(false);
    }

    public async Task<int> AddMissingAsync(IReadOnlyList<MetadataProposal> proposals, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        foreach (var proposal in proposals)
        {
            Validate(proposal);
        }

        // The statements compare with the stored rows only, so the last proposal of a field in the call counts.
        var distinct = proposals
            .GroupBy(p => (p.TableKey, Column: p.ColumnName?.ToUpperInvariant(), p.ChangeKind, Relation: p.ChangeKind == MetadataProposalKinds.TableRelation ? p.ProposedValue : null))
            .Select(g => g.Last())
            .OrderBy(p => p.TableKey, StringComparer.Ordinal)
            .ToList();
        var added = 0;
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        foreach (var batch in distinct.Chunk(MetadataProposalLimits.ChunkSize))
        {
            var rows = MetadataProposalSetSql.Json(batch);
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    added += await AddBatchAsync(conn, rows, ct).ConfigureAwait(false);
                    break;
                }
                catch (DbException ex) when (attempt < MaxAttempts && _dialect.IsTransient(ex))
                {
                    // A decision of the same proposals took the locks in another order; nothing of the batch is stored.
                }
            }
        }

        return added;
    }

    private async Task<int> AddBatchAsync(DbConnection conn, string rows, CancellationToken ct)
    {
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            await ExecuteSetAsync(_dialect.SelectSql(MetadataProposalSetSql.ReplacePg, MetadataProposalSetSql.ReplaceSs)).ConfigureAwait(false);
            var added = await ExecuteSetAsync(_dialect.SelectSql(MetadataProposalSetSql.InsertMissingPg, MetadataProposalSetSql.InsertMissingSs)).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return added;
        }
        catch
        {
            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
            throw;
        }

        async Task<int> ExecuteSetAsync(string sql)
        {
            await using var cmd = conn.CreateGovernanceCommand(tx, sql);
            cmd.CommandTimeout = MetadataProposalSetSql.CommandTimeoutSeconds;
            cmd.AddBound("@rows", rows, DbType.String);
            return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static void Validate(MetadataProposal proposal)
    {
        ArgumentNullException.ThrowIfNull(proposal);
        Require(proposal.Id, 36, "Id");
        Require(proposal.TableKey, 512, "TableKey");
        Require(proposal.ChangeKind, MetadataProposal.MaxChangeKindLength, "ChangeKind");
        Require(proposal.StateHash, 64, "StateHash");
        Require(proposal.SubmittedBy, 256, "SubmittedBy");
        if (proposal.Justification is { Length: > MetadataProposal.MaxJustificationLength })
        {
            throw new ArgumentException("The justification is too long.", nameof(proposal));
        }

        if (proposal.Status != MetadataProposalStatus.Pending)
        {
            throw new ArgumentException("A new proposal is pending.", nameof(proposal));
        }
    }

    private static async Task InsertAsync(DbConnection conn, MetadataProposal proposal, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, InsertProposalSql);
        cmd.AddBound("@id", proposal.Id);
        cmd.AddBound("@runId", proposal.RunId, DbType.String);
        cmd.AddBound("@tableKey", proposal.TableKey);
        cmd.AddBound("@column", proposal.ColumnName, DbType.String);
        cmd.AddBound("@kind", proposal.ChangeKind);
        cmd.AddBound("@current", proposal.CurrentValue, DbType.String);
        cmd.AddBound("@proposed", proposal.ProposedValue, DbType.String);
        cmd.AddBound("@stateHash", proposal.StateHash);
        cmd.AddBound("@status", "PENDING");
        cmd.AddBound("@submittedBy", proposal.SubmittedBy);
        cmd.AddBoundTimestamp("@submittedAt", proposal.SubmittedAt);
        cmd.AddBoundTimestamp("@expiresAt", proposal.ExpiresAt);
        cmd.AddBound("@decidedBy", null, DbType.String);
        cmd.AddBoundTimestamp("@decidedAt", null);
        cmd.AddBound("@reason", null, DbType.String);
        cmd.AddBound("@justification", proposal.Justification, DbType.String);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        try
        {
            await SetLockTimeoutAsync(conn, null, ct).ConfigureAwait(false);
            return await FindAsync(conn, id, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsLockTimeout(ex))
        {
            throw new MetadataProposalBusyException(ex);
        }
    }

    public async Task<IReadOnlyList<MetadataProposal>> FindManyAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ids);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(ids.Count, MetadataProposalLimits.ChunkSize);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(MetadataProposalSetSql.FindManyPg, MetadataProposalSetSql.FindManySs));
        cmd.CommandTimeout = MetadataProposalSetSql.CommandTimeoutSeconds;
        cmd.AddBound("@ids", MetadataProposalSetSql.Json(ids), DbType.String);
        return await ReadAllAsync(cmd, MetadataProposalSetSql.Read, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<MetadataProposal>> QueryAsync(MetadataProposalQuery query, MetadataProposalPosition? after, int limit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await PageAsync(conn, await WithSourceTablesAsync(conn, query, ct).ConfigureAwait(false), after, limit, ct).ConfigureAwait(false);
    }

    public async IAsyncEnumerable<MetadataProposal> StreamAsync(MetadataProposalQuery query, [EnumeratorCancellation] CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        var resolved = await WithSourceTablesAsync(conn, query, ct).ConfigureAwait(false);
        MetadataProposalPosition? after = null;
        while (true)
        {
            var page = await PageAsync(conn, resolved, after, StreamPageSize, ct).ConfigureAwait(false);
            foreach (var proposal in page)
            {
                yield return proposal;
            }

            if (page.Count < StreamPageSize)
            {
                yield break;
            }

            after = new MetadataProposalPosition(page[^1].TableKey, page[^1].Id);
        }
    }

    public async Task<IReadOnlyList<string>> ListTablesAsync(MetadataProposalQuery query, int limit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(MetadataProposalSetSql.TablesPg, MetadataProposalSetSql.TablesSs));
        BindQuery(cmd, await WithSourceTablesAsync(conn, query, ct).ConfigureAwait(false), limit);
        return await ReadAllAsync(cmd, static r => r.GetString(0), ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<MetadataImportRun>> FindRunsAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ids);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(MetadataProposalSetSql.FindRunsPg, MetadataProposalSetSql.FindRunsSs));
        cmd.AddBound("@ids", MetadataProposalSetSql.Json(ids), DbType.String);
        return await ReadAllAsync(
            cmd,
            static r => new MetadataImportRun(
                r.GetString(0), r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3), r.GetString(4), r.GetInt32(5), r.GetString(6),
                UtcTimestamp.ReadNullable(r, 7), r.IsDBNull(8) ? null : r.GetString(8)),
            ct).ConfigureAwait(false);
    }

    /// <summary>The query with the source document replaced by the tables whose contract comes from it.</summary>
    private static async Task<MetadataProposalQuery> WithSourceTablesAsync(DbConnection conn, MetadataProposalQuery query, CancellationToken ct)
    {
        if (query.SourceDocument is null)
        {
            return query;
        }

        await using var cmd = conn.CreateGovernanceCommand(null, TablesOfSourceSql);
        cmd.AddBound("@source", query.SourceDocument);
        var tables = await ReadAllAsync(cmd, static r => r.GetString(0), ct).ConfigureAwait(false);
        return query with { SourceDocument = null, Tables = query.Tables is null ? tables : [.. tables.Intersect(query.Tables, StringComparer.Ordinal)] };
    }

    private async Task<List<MetadataProposal>> PageAsync(DbConnection conn, MetadataProposalQuery query, MetadataProposalPosition? after, int limit, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(MetadataProposalSetSql.PagePg, MetadataProposalSetSql.PageSs));
        BindQuery(cmd, query, limit);
        cmd.AddBound("@afterTable", after?.TableKey, DbType.String);
        cmd.AddBound("@afterId", after?.Id, DbType.String);
        return await ReadAllAsync(cmd, MetadataProposalSetSql.Read, ct).ConfigureAwait(false);
    }

    private static void BindQuery(DbCommand cmd, MetadataProposalQuery query, int limit)
    {
        cmd.CommandTimeout = MetadataProposalSetSql.CommandTimeoutSeconds;
        cmd.AddBound("@status", ToDb(query.Status));
        cmd.AddBoundTimestamp("@now", query.Now);
        cmd.AddBound("@run", query.RunId, DbType.String);
        cmd.AddBound("@kind", query.ChangeKind, DbType.String);
        cmd.AddBound("@allTables", query.Tables is null ? 1 : 0, DbType.Int32);
        cmd.AddBound("@tables", MetadataProposalSetSql.Json(query.Tables ?? []), DbType.String);
        cmd.AddBound("@limit", limit, DbType.Int32);
    }

    private static async Task<List<T>> ReadAllAsync<T>(DbCommand cmd, Func<DbDataReader, T> read, CancellationToken ct)
    {
        var rows = new List<T>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(read(reader));
        }

        return rows;
    }

    public async Task<MetadataTransitionOutcome> TryRecordDecisionAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash,
        Func<CancellationToken, Task<bool>>? whileHeld = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(decidedBy);
        if (status is not (MetadataProposalStatus.Approved or MetadataProposalStatus.Rejected))
        {
            throw new ArgumentException("A decision approves or rejects.", nameof(status));
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using (var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false))
        {
            await SetLockTimeoutAsync(conn, tx, ct).ConfigureAwait(false);
            await using var cmd = conn.CreateGovernanceCommand(tx, expectedStateHash is null ? DecideSql : DecideBoundSql);
            MetadataProposalSetSql.BindDecision(cmd, status, decidedBy, decidedAt, reason);
            cmd.AddBound("@id", id);
            if (expectedStateHash is not null)
            {
                cmd.AddBound("@expectedHash", expectedStateHash);
            }

            try
            {
                if (await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1)
                {
                    using var bounded = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    bounded.CancelAfter(HeldTimeout);
                    if (whileHeld is not null && !await whileHeld(bounded.Token).ConfigureAwait(false))
                    {
                        await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                        return MetadataTransitionOutcome.Refused;
                    }

                    await tx.CommitAsync(ct).ConfigureAwait(false);
                    return MetadataTransitionOutcome.Decided;
                }
            }
            catch (Exception ex) when (IsLockTimeout(ex) || (ex is OperationCanceledException && !ct.IsCancellationRequested))
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                return MetadataTransitionOutcome.Busy;
            }
            catch
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                throw;
            }

            await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
        }

        // Classify the refusal. The order is the order of precedence: absent, already decided, expired, own proposal, changed state.
        var stored = await FindAsync(conn, id, ct).ConfigureAwait(false);
        if (stored is null)
        {
            return MetadataTransitionOutcome.NotFound;
        }

        if (stored.Status == MetadataProposalStatus.Expired || (stored.Status == MetadataProposalStatus.Pending && stored.ExpiresAt <= decidedAt))
        {
            await ExpireDueAsync(conn, decidedAt, ct).ConfigureAwait(false);
            return MetadataTransitionOutcome.Expired;
        }

        if (stored.Status != MetadataProposalStatus.Pending)
        {
            return MetadataTransitionOutcome.AlreadyDecided;
        }

        if (string.Equals(stored.SubmittedBy, decidedBy, StringComparison.OrdinalIgnoreCase))
        {
            return MetadataTransitionOutcome.SelfDecision;
        }

        return MetadataTransitionOutcome.StateChanged;
    }

    private async Task SetLockTimeoutAsync(DbConnection conn, DbTransaction? tx, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, _dialect.SelectSql(MetadataProposalSetSql.LockTimeoutPg, MetadataProposalSetSql.LockTimeoutSs));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    internal static bool IsLockTimeout(Exception ex) => ex is DbException { SqlState: "55P03" } || ex is Microsoft.Data.SqlClient.SqlException { Number: 1222 };

    public async Task<int> ExpireDueAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await ExpireDueAsync(conn, now, ct).ConfigureAwait(false);
    }

    private static async Task<int> ExpireDueAsync(DbConnection conn, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, ExpireSql);
        cmd.AddBoundTimestamp("@now", now);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<MetadataProposal?> FindAsync(DbConnection conn, string id, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(null, FindSql);
        cmd.AddBound("@id", id);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? MetadataProposalSetSql.Read(reader) : null;
    }

    private static string ToDb(MetadataProposalStatus status) => PersistedVocabularies.MetadataProposalStatus.ToStored(status);

    private static void Require(string? value, int max, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > max)
        {
            throw new ArgumentException($"{name} is required and at most {max} characters.");
        }
    }

    private async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var conn = _dialect.CreateConnection();
        try
        {
            await conn.OpenGovernanceAsync(ct).ConfigureAwait(false);
            return conn;
        }
        catch
        {
            await conn.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
