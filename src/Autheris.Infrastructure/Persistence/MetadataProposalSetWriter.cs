namespace Autheris.Infrastructure.Persistence;

using System.Data;
using System.Data.Common;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Decides sets of metadata proposals in one governance transaction. Approved texts go through the catalog upsert (its locks, merge, version, epochs and
/// invalidation); the decision runs inside that transaction, after the tables are locked.
/// </summary>
public sealed class MetadataProposalSetWriter(IGovernanceDbSession session, ITableMetadataRepository tables) : IMetadataProposalSetWriter
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));

    public int MaxTablesPerSet { get; } = CatalogBatchUpsertHelper.TablesPerChunk(session.Dialect);

    public async Task<IReadOnlyList<MetadataProposalConflict>> ApproveTextsAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default)
    {
        Validate(proposals, decision);
        var conflicts = new List<MetadataProposalConflict>();
        var byTable = new Dictionary<TableIdentifier, List<MetadataProposal>>();
        foreach (var proposal in proposals)
        {
            if (MetadataProposalKinds.TextOf(proposal.ChangeKind) is null || proposal.ProposedValue is null)
            {
                throw new ArgumentException("Only text proposals are approved as a set.", nameof(proposals));
            }

            if (DatasetId.TryParse(proposal.TableKey, out var table))
            {
                (byTable.TryGetValue(table, out var list) ? list : byTable[table] = []).Add(proposal);
            }
            else
            {
                conflicts.Add(new MetadataProposalConflict(proposal.Id, MetadataDecisionStatus.TargetNotAvailable));
            }
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThan(byTable.Count, MaxTablesPerSet, nameof(proposals));
        var stored = await _tables.GetTablesAsync(byTable.Keys, ct).ConfigureAwait(false);
        var found = stored.Select(t => t.Identifier).ToHashSet();
        conflicts.AddRange(byTable.Where(t => !found.Contains(t.Key)).SelectMany(t => t.Value).Select(p => new MetadataProposalConflict(p.Id, MetadataDecisionStatus.TargetNotAvailable)));
        if (found.Count == 0)
        {
            return conflicts;
        }

        // The write names the table only; the state it is merged with is read under the lock.
        var chunk = stored
            .OrderBy(t => t.Identifier.ToString(), StringComparer.OrdinalIgnoreCase)
            .Select(t => new TableMetadata
            {
                Identifier = t.Identifier,
                Table = new Table { Id = t.Table.Id, SourceType = t.Table.SourceType, SourceName = t.Table.SourceName, SchemaName = t.Table.SchemaName, TableName = t.Table.TableName, DisplayName = string.Empty, IsActive = true },
                Columns = [],
            })
            .ToArray();
        var review = new Review(this, chunk.Select(t => byTable[t.Identifier]).ToArray(), decision);
        await CatalogBatchUpsertHelper.ExecuteChunkWithRetryAsync(
            _session, chunk, _session.TryGetActiveCatalogWriteScope(), ex => CatalogBatchUpsertHelper.IsTransientConflict(_session.Dialect, ex), ct, review).ConfigureAwait(false);
        conflicts.AddRange(review.Conflicts);
        return conflicts;
    }

    public async Task<IReadOnlyList<MetadataProposalConflict>> RejectAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default)
    {
        Validate(proposals, decision);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        try
        {
            var decided = await DecideAsync(conn, tx, proposals, MetadataProposalStatus.Rejected, decision, ct).ConfigureAwait(false);
            foreach (var entry in MetadataProposalAudit.PerTable(proposals.Where(p => decided.Contains(p.Id)), MetadataProposalStatus.Rejected, decision))
            {
                await _session.EnlistAuditEventAsync(entry, tx, ct).ConfigureAwait(false);
            }

            await _session.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
            return Undecided(proposals, decided);
        }
        catch
        {
            await _session.RollbackTransactionAsync(tx, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<HashSet<string>> DecideAsync(
        DbConnection conn, DbTransaction tx, IReadOnlyList<MetadataProposal> proposals, MetadataProposalStatus status, MetadataDecision decision, CancellationToken ct)
    {
        var decided = new HashSet<string>(StringComparer.Ordinal);
        if (proposals.Count == 0)
        {
            return decided;
        }

        await using (var timeout = conn.CreateGovernanceCommand(tx, _session.Dialect.SelectSql(MetadataProposalSetSql.LockTimeoutPg, MetadataProposalSetSql.LockTimeoutSs)))
        {
            await timeout.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using var cmd = conn.CreateGovernanceCommand(tx, _session.Dialect.SelectSql(MetadataProposalSetSql.DecidePg, MetadataProposalSetSql.DecideSs));
        MetadataProposalSetSql.BindDecision(cmd, status, decision.DecidedBy.Value, decision.DecidedAt, decision.Reason);
        cmd.AddBound("@ids", MetadataProposalSetSql.Json(proposals.Select(p => p.Id)), DbType.String);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            decided.Add(reader.GetString(0));
        }

        return decided;
    }

    private static List<MetadataProposalConflict> Undecided(IEnumerable<MetadataProposal> proposals, HashSet<string> decided) =>
        [.. proposals.Where(p => !decided.Contains(p.Id)).Select(p => new MetadataProposalConflict(p.Id, MetadataDecisionStatus.AlreadyDecided))];

    private static void Validate(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(proposals.Count, MetadataProposalLimits.ChunkSize);
    }

    /// <summary>The decision inside the catalog transaction. <paramref name="proposals"/> are the proposals of each table, in the order of the chunk.</summary>
    private sealed class Review(MetadataProposalSetWriter writer, IReadOnlyList<List<MetadataProposal>> proposals, MetadataDecision decision) : IReviewedTextDecision
    {
        public List<MetadataProposalConflict> Conflicts { get; } = [];

        public IReadOnlyList<AuditLogEntry> Audit { get; private set; } = [];

        public async Task<TableMetadata[]> DecideAsync(DbConnection conn, DbTransaction tx, IReadOnlyList<TableMetadata> stored, CancellationToken ct)
        {
            Conflicts.Clear();
            var candidates = new List<MetadataProposal>();
            for (var i = 0; i < stored.Count; i++)
            {
                foreach (var proposal in proposals[i])
                {
                    var status = ReviewedCatalogTexts.Compare(stored[i], Edit(proposal)) switch
                    {
                        ReviewedTextState.AsExpected or ReviewedTextState.InPlace => MetadataDecisionStatus.Decided,
                        ReviewedTextState.ColumnMissing => MetadataDecisionStatus.TargetNotAvailable,
                        _ => MetadataDecisionStatus.StateChanged,
                    };
                    if (status == MetadataDecisionStatus.Decided)
                    {
                        candidates.Add(proposal);
                    }
                    else
                    {
                        Conflicts.Add(new MetadataProposalConflict(proposal.Id, status));
                    }
                }
            }

            // Two proposals for the same text cannot both hold; the one submitted last is decided, the other one no longer fits and stays pending.
            var latest = candidates.GroupBy(p => (p.TableKey, p.ColumnName?.ToUpperInvariant(), p.ChangeKind)).Select(g => g.OrderByDescending(p => p.SubmittedAt).ThenBy(p => p.Id, StringComparer.Ordinal).First()).ToList();
            Conflicts.AddRange(candidates.Except(latest).Select(p => new MetadataProposalConflict(p.Id, MetadataDecisionStatus.StateChanged)));
            var decided = await writer.DecideAsync(conn, tx, latest, MetadataProposalStatus.Approved, decision, ct).ConfigureAwait(false);
            Conflicts.AddRange(Undecided(latest, decided));
            Audit = [.. MetadataProposalAudit.PerTable(latest.Where(p => decided.Contains(p.Id)), MetadataProposalStatus.Approved, decision)];
            return [.. stored.Select((table, i) => ReviewedCatalogTexts.Apply(table, [.. proposals[i].Where(p => decided.Contains(p.Id)).Select(Edit)]))];
        }

        private static ReviewedTextEdit Edit(MetadataProposal p) =>
            new(p.ColumnName, MetadataProposalKinds.TextOf(p.ChangeKind)!.Value, p.CurrentValue, p.ProposedValue!, p.Id);
    }
}
