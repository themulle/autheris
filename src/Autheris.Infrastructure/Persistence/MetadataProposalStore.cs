namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Governance.Metadata;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Governance-database store of metadata imports and proposals (<c>metadata_import_runs</c>, <c>metadata_proposals</c>, governance step 0010).
/// The statements are the same on both engines. A decision is one conditional update: the status must still be pending, the proposal must not
/// have expired, the decider must not be the submitter (compared without case) and, for an approval, the state hash must match. A refused update
/// is classified by a follow-up read, so the first decision wins and every later one learns why it did not.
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

    private const string InsertMissingHead =
        "INSERT INTO metadata_proposals (" + Columns + ") SELECT @id, @runId, @tableKey, @column, @kind, @current, @proposed, @stateHash, @status, @submittedBy, @submittedAt, @expiresAt, @decidedBy, @decidedAt, @reason, @justification " +
        "WHERE NOT EXISTS (SELECT 1 FROM metadata_proposals WHERE qualified_name = @tableKey AND status = 'PENDING' AND expires_at > @submittedAt AND state_hash = @stateHash AND ";

    // The texts are compared exactly on both engines; the default collation of SQL Server ignores case and trailing spaces.
    private const string SameTextsPg = "proposed_value IS NOT DISTINCT FROM @proposed AND justification IS NOT DISTINCT FROM @justification";
    private const string SameTextsSqlServer =
        "(CAST(proposed_value AS VARBINARY(MAX)) = CAST(@proposed AS VARBINARY(MAX)) OR (proposed_value IS NULL AND @proposed IS NULL)) AND " +
        "(CAST(justification AS VARBINARY(MAX)) = CAST(@justification AS VARBINARY(MAX)) OR (justification IS NULL AND @justification IS NULL))";

    internal const string InsertMissingPgSql = InsertMissingHead + SameTextsPg + ")";
    internal const string InsertMissingSqlServerSql = InsertMissingHead + SameTextsSqlServer + ")";

    private const string ReplaceHead =
        "UPDATE metadata_proposals SET status = 'EXPIRED', expires_at = @submittedAt WHERE qualified_name = @tableKey AND status = 'PENDING' AND expires_at > @submittedAt " +
        "AND submitted_at <= @submittedAt AND change_kind = @kind AND change_kind <> 'table.relation' AND (LOWER(column_name) = LOWER(@column) OR (column_name IS NULL AND @column IS NULL)) " +
        "AND CASE WHEN state_hash = @stateHash AND ";

    internal const string ReplacePendingPgSql = ReplaceHead + SameTextsPg + " THEN 1 ELSE 0 END = 0";
    internal const string ReplacePendingSqlServerSql = ReplaceHead + SameTextsSqlServer + " THEN 1 ELSE 0 END = 0";

    private const int InsertBatchSize = 500;

    internal const string FindSql = "SELECT " + Columns + " FROM metadata_proposals WHERE id = @id";

    private const string DecideSet =
        "UPDATE metadata_proposals SET status = @status, decided_by = @decidedBy, decided_at = @decidedAt, reason = @reason " +
        "WHERE id = @id AND status = 'PENDING' AND expires_at > @decidedAt AND LOWER(submitted_by) <> LOWER(@decidedBy)";

    internal const string DecideSql = DecideSet;
    internal const string DecideBoundSql = DecideSet + " AND state_hash = @expectedHash";

    internal const string RevertSql =
        "UPDATE metadata_proposals SET status = 'PENDING', decided_by = NULL, decided_at = NULL, reason = NULL WHERE id = @id AND status = @from";

    internal const string ExpireSql = "UPDATE metadata_proposals SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= @now";

    private const string PendingWhere = " FROM metadata_proposals WHERE status = 'PENDING' AND expires_at > @now ORDER BY submitted_at DESC, id";
    private const string ListPendingPgSql = "SELECT " + Columns + PendingWhere + " LIMIT @limit";
    private const string ListPendingSqlServerSql = "SELECT TOP (@limit) " + Columns + PendingWhere;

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
        await ExecuteAsync(conn, null, InsertProposalSql, proposal, ct).ConfigureAwait(false);
    }

    public async Task<int> AddMissingAsync(IReadOnlyList<MetadataProposal> proposals, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        foreach (var proposal in proposals)
        {
            Validate(proposal);
        }

        var added = 0;
        var replace = _dialect.SelectSql(ReplacePendingPgSql, ReplacePendingSqlServerSql);
        var insert = _dialect.SelectSql(InsertMissingPgSql, InsertMissingSqlServerSql);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        foreach (var batch in proposals.Chunk(InsertBatchSize))
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var proposal in batch)
            {
                await ExecuteAsync(conn, tx, replace, proposal, ct).ConfigureAwait(false);
                added += await ExecuteAsync(conn, tx, insert, proposal, ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        return added;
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

    private static async Task<int> ExecuteAsync(DbConnection conn, DbTransaction? tx, string sql, MetadataProposal proposal, CancellationToken ct)
    {
        await using var cmd = conn.CreateGovernanceCommand(tx, sql);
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
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        return await FindAsync(conn, id, ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<MetadataProposal>> ListPendingAsync(DateTimeOffset now, int limit, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, _dialect.SelectSql(ListPendingPgSql, ListPendingSqlServerSql));
        cmd.AddBoundTimestamp("@now", now);
        cmd.AddBound("@limit", Math.Min(limit, 1000), DbType.Int32);
        var rows = new List<MetadataProposal>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(Read(reader));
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
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(decidedBy);
        if (status is not (MetadataProposalStatus.Approved or MetadataProposalStatus.Rejected))
        {
            throw new ArgumentException("A decision approves or rejects.", nameof(status));
        }

        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        int changed;
        await using (var cmd = conn.CreateGovernanceCommand(null, expectedStateHash is null ? DecideSql : DecideBoundSql))
        {
            cmd.AddBound("@status", ToDb(status));
            cmd.AddBound("@decidedBy", decidedBy);
            cmd.AddBoundTimestamp("@decidedAt", decidedAt);
            cmd.AddBound("@reason", reason, DbType.String);
            cmd.AddBound("@id", id);
            if (expectedStateHash is not null)
            {
                cmd.AddBound("@expectedHash", expectedStateHash);
            }

            changed = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (changed == 1)
        {
            return MetadataTransitionOutcome.Decided;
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

    public async Task<bool> TryRevertAsync(string id, MetadataProposalStatus from, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateGovernanceCommand(null, RevertSql);
        cmd.AddBound("@id", id);
        cmd.AddBound("@from", ToDb(from));
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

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
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? Read(reader) : null;
    }

    private static MetadataProposal Read(DbDataReader r) => new(
        Id: r.GetString(0),
        RunId: r.IsDBNull(1) ? null : r.GetString(1),
        TableKey: r.GetString(2),
        ColumnName: r.IsDBNull(3) ? null : r.GetString(3),
        ChangeKind: r.GetString(4),
        CurrentValue: r.IsDBNull(5) ? null : r.GetString(5),
        ProposedValue: r.IsDBNull(6) ? null : r.GetString(6),
        StateHash: r.GetString(7),
        Status: FromDb(r.GetString(8)),
        SubmittedBy: r.GetString(9),
        SubmittedAt: UtcTimestamp.Read(r, 10),
        ExpiresAt: UtcTimestamp.Read(r, 11),
        DecidedBy: r.IsDBNull(12) ? null : r.GetString(12),
        DecidedAt: UtcTimestamp.ReadNullable(r, 13),
        Reason: r.IsDBNull(14) ? null : r.GetString(14))
    {
        Justification = r.IsDBNull(15) ? null : r.GetString(15),
    };

    private static string ToDb(MetadataProposalStatus status) => PersistedVocabularies.MetadataProposalStatus.ToStored(status);

    private static MetadataProposalStatus FromDb(string value) => PersistedVocabularies.MetadataProposalStatus.FromStored(value);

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
