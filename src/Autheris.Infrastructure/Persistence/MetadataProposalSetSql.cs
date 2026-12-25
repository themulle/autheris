namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Governance.Metadata;

/// <summary>
/// The set statements of the metadata proposals. A set travels as one JSON parameter, so the number of parameters and the statement text do not grow
/// with it. Every value stays bound.
/// </summary>
internal static class MetadataProposalSetSql
{
    /// <summary>A second decision waits this long for the first one.</summary>
    internal const string LockTimeoutPg = "SET LOCAL lock_timeout = '10s'";
    internal const string LockTimeoutSs = "SET LOCK_TIMEOUT 10000";

    /// <summary>Longest run of one statement, in seconds.</summary>
    internal const int CommandTimeoutSeconds = 60;

    private const string Columns =
        "id, run_id, qualified_name, column_name, change_kind, current_value, proposed_value, state_hash, status, submitted_by, submitted_at, expires_at, decided_by, decided_at, reason, justification";

    private const string InsertHead =
        "INSERT INTO metadata_proposals (id, run_id, qualified_name, column_name, change_kind, current_value, proposed_value, state_hash, status, submitted_by, submitted_at, expires_at, justification) " +
        "SELECT r.id, r.run_id, r.qualified_name, r.column_name, r.change_kind, r.current_value, r.proposed_value, r.state_hash, 'PENDING', r.submitted_by, r.submitted_at, r.expires_at, r.justification ";

    private const string RowsPg =
        "jsonb_to_recordset(CAST(@rows AS jsonb)) AS r(id text, run_id text, qualified_name text, column_name text, change_kind text, current_value text, proposed_value text, state_hash text, submitted_by text, submitted_at timestamptz, expires_at timestamptz, justification text)";
    private const string RowsSs =
        "OPENJSON(@rows) WITH (id NVARCHAR(36), run_id NVARCHAR(36), qualified_name NVARCHAR(512), column_name NVARCHAR(256), change_kind NVARCHAR(64), current_value NVARCHAR(MAX), proposed_value NVARCHAR(MAX), state_hash NVARCHAR(64), submitted_by NVARCHAR(256), submitted_at DATETIMEOFFSET, expires_at DATETIMEOFFSET, justification NVARCHAR(1024)) AS r";

    // The texts are compared exactly on both engines; the default collation of SQL Server ignores case and trailing spaces.
    private const string SamePg = "p.state_hash = r.state_hash AND p.proposed_value IS NOT DISTINCT FROM r.proposed_value AND p.justification IS NOT DISTINCT FROM r.justification";
    private const string SameSs =
        "p.state_hash = r.state_hash AND (CAST(p.proposed_value AS VARBINARY(MAX)) = CAST(r.proposed_value AS VARBINARY(MAX)) OR (p.proposed_value IS NULL AND r.proposed_value IS NULL)) AND " +
        "(CAST(p.justification AS VARBINARY(MAX)) = CAST(r.justification AS VARBINARY(MAX)) OR (p.justification IS NULL AND r.justification IS NULL))";

    private const string NotPending =
        " WHERE NOT EXISTS (SELECT 1 FROM metadata_proposals p WHERE p.qualified_name = r.qualified_name AND p.status = 'PENDING' AND p.expires_at > r.submitted_at AND ";

    internal const string InsertMissingPg = InsertHead + "FROM " + RowsPg + NotPending + SamePg + ")";
    internal const string InsertMissingSs = InsertHead + "FROM " + RowsSs + NotPending + SameSs + ")";

    // A table has any number of relations, so their proposals never replace each other.
    private const string ReplaceSet = " SET status = 'EXPIRED', expires_at = r.submitted_at FROM ";
    private const string ReplaceWhere =
        " WHERE p.qualified_name = r.qualified_name AND p.status = 'PENDING' AND p.expires_at > r.submitted_at AND p.submitted_at <= r.submitted_at AND p.change_kind = r.change_kind AND p.change_kind <> 'table.relation' " +
        "AND (LOWER(p.column_name) = LOWER(r.column_name) OR (p.column_name IS NULL AND r.column_name IS NULL)) AND CASE WHEN ";

    /// <summary>Expires the pending proposals of a field for which the rows bring another value or reason. Runs before the insert, in one transaction with it.</summary>
    internal const string ReplacePg = "UPDATE metadata_proposals p" + ReplaceSet + RowsPg + ReplaceWhere + SamePg + " THEN 1 ELSE 0 END = 0";
    internal const string ReplaceSs = "UPDATE p" + ReplaceSet + "metadata_proposals p CROSS JOIN " + RowsSs + ReplaceWhere + SameSs + " THEN 1 ELSE 0 END = 0";

    private const string FromIdsPg = " FROM metadata_proposals p JOIN jsonb_array_elements_text(CAST(@ids AS jsonb)) AS s(id) ON p.id = s.id";
    private const string FromIdsSs = " FROM metadata_proposals p JOIN OPENJSON(@ids) WITH (id NVARCHAR(36) '$') AS s ON p.id = s.id";
    private const string SelectP =
        "SELECT p.id, p.run_id, p.qualified_name, p.column_name, p.change_kind, p.current_value, p.proposed_value, p.state_hash, p.status, p.submitted_by, p.submitted_at, p.expires_at, p.decided_by, p.decided_at, p.reason, p.justification";

    internal const string FindManyPg = SelectP + FromIdsPg;
    internal const string FindManySs = SelectP + FromIdsSs;

    // The same conditions as the decision of one proposal: pending, not expired, not by its submitter.
    private const string DecideSet = " SET status = @status, decided_by = @decidedBy, decided_at = @decidedAt, reason = @reason";
    private const string DecideWhere = " WHERE p.status = 'PENDING' AND p.expires_at > @decidedAt AND LOWER(p.submitted_by) <> LOWER(@decidedBy)";

    internal const string DecidePg = "UPDATE metadata_proposals p" + DecideSet + " FROM jsonb_array_elements_text(CAST(@ids AS jsonb)) AS s(id)" + DecideWhere + " AND p.id = s.id RETURNING p.id";
    internal const string DecideSs = "UPDATE p" + DecideSet + " OUTPUT inserted.id" + FromIdsSs + DecideWhere;

    // A decision keeps its rows locked while the change it stands for is written. PostgreSQL readers never wait for that; on SQL Server a list skips the
    // rows that are being decided at that moment instead of waiting for them.
    private const string FromPg = " FROM metadata_proposals";
    private const string FromSs = " FROM metadata_proposals WITH (READPAST)";

    private const string Matches =
        " WHERE ((status = @status AND (@status <> 'PENDING' OR expires_at > @now)) OR (@status = 'EXPIRED' AND status = 'PENDING' AND expires_at <= @now))" +
        " AND (@run IS NULL OR run_id = @run) AND (@kind IS NULL OR change_kind = @kind OR (@kind = 'assertion' AND change_kind LIKE 'assertion.%')) AND (@allTables = 1 OR qualified_name IN ";

    private const string MatchesPg = FromPg + Matches + "(SELECT jsonb_array_elements_text(CAST(@tables AS jsonb))))";
    private const string MatchesSs = FromSs + Matches + "(SELECT t.name FROM OPENJSON(@tables) WITH (name NVARCHAR(512) '$') AS t))";
    private const string After = " AND (@afterTable IS NULL OR qualified_name > @afterTable OR (qualified_name = @afterTable AND id > @afterId)) ORDER BY qualified_name, id";

    internal const string PagePg = "SELECT " + Columns + MatchesPg + After + " LIMIT @limit";
    internal const string PageSs = "SELECT TOP (@limit) " + Columns + MatchesSs + After + " OPTION (RECOMPILE)";
    internal const string TablesPg = "SELECT DISTINCT qualified_name" + MatchesPg + " ORDER BY qualified_name LIMIT @limit";
    internal const string TablesSs = "SELECT DISTINCT TOP (@limit) qualified_name" + MatchesSs + " ORDER BY qualified_name OPTION (RECOMPILE)";

    internal const string FindRunsPg =
        "SELECT id, kind, commit_id, repository, plan_hash, document_count, submitted_by, applied_at, counts_json FROM metadata_import_runs WHERE id IN (SELECT jsonb_array_elements_text(CAST(@ids AS jsonb)))";
    internal const string FindRunsSs =
        "SELECT id, kind, commit_id, repository, plan_hash, document_count, submitted_by, applied_at, counts_json FROM metadata_import_runs WHERE id IN (SELECT s.id FROM OPENJSON(@ids) WITH (id NVARCHAR(36) '$') AS s)";

    internal static string Json(IEnumerable<string> values) => JsonSerializer.Serialize(values);

    internal static string Json(IEnumerable<MetadataProposal> proposals) => JsonSerializer.Serialize(proposals.Select(p => new
    {
        id = p.Id,
        run_id = p.RunId,
        qualified_name = p.TableKey,
        column_name = p.ColumnName,
        change_kind = p.ChangeKind,
        current_value = p.CurrentValue,
        proposed_value = p.ProposedValue,
        state_hash = p.StateHash,
        submitted_by = p.SubmittedBy,
        submitted_at = UtcTimestamp.ToText(p.SubmittedAt),
        expires_at = UtcTimestamp.ToText(p.ExpiresAt),
        justification = p.Justification,
    }));

    internal static void BindDecision(DbCommand cmd, MetadataProposalStatus status, string decidedBy, DateTimeOffset decidedAt, string? reason)
    {
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBound("@status", PersistedVocabularies.MetadataProposalStatus.ToStored(status));
        cmd.AddBound("@decidedBy", decidedBy);
        cmd.AddBoundTimestamp("@decidedAt", decidedAt);
        cmd.AddBound("@reason", reason, DbType.String);
    }

    internal static MetadataProposal Read(DbDataReader r) => new(
        Id: r.GetString(0),
        RunId: r.IsDBNull(1) ? null : r.GetString(1),
        TableKey: r.GetString(2),
        ColumnName: r.IsDBNull(3) ? null : r.GetString(3),
        ChangeKind: r.GetString(4),
        CurrentValue: r.IsDBNull(5) ? null : r.GetString(5),
        ProposedValue: r.IsDBNull(6) ? null : r.GetString(6),
        StateHash: r.GetString(7),
        Status: PersistedVocabularies.MetadataProposalStatus.FromStored(r.GetString(8)),
        SubmittedBy: r.GetString(9),
        SubmittedAt: UtcTimestamp.Read(r, 10),
        ExpiresAt: UtcTimestamp.Read(r, 11),
        DecidedBy: r.IsDBNull(12) ? null : r.GetString(12),
        DecidedAt: UtcTimestamp.ReadNullable(r, 13),
        Reason: r.IsDBNull(14) ? null : r.GetString(14))
    {
        Justification = r.IsDBNull(15) ? null : r.GetString(15),
    };
}
