namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public enum MetadataProposalStatus
{
    Pending = 0,
    Approved = 1,
    Rejected = 2,
    Expired = 3
}

/// <summary>One metadata import: the plan it applied (by hash), its size and its submitter. <paramref name="AppliedAt"/> is null until the apply succeeded.</summary>
public sealed record MetadataImportRun(
    string Id,
    string Kind,
    string? CommitId,
    string? Repository,
    string PlanHash,
    int DocumentCount,
    string SubmittedBy,
    DateTimeOffset? AppliedAt = null,
    string? CountsJson = null);

/// <summary>
/// A change that needs a second person (a relaxation of a protection). It is bound to the hash of the state it was computed against, expires,
/// and leaves <see cref="MetadataProposalStatus.Pending"/> exactly once.
/// </summary>
/// <param name="StateHash">The hash of the governed state the proposal was computed against (see <see cref="MetadataStateHash"/>).</param>
/// <param name="ChangeKind">A code of the kind of change, for example the control that would be relaxed.</param>
public sealed record MetadataProposal(
    string Id,
    string? RunId,
    string TableKey,
    string? ColumnName,
    string ChangeKind,
    string? CurrentValue,
    string? ProposedValue,
    string StateHash,
    MetadataProposalStatus Status,
    string SubmittedBy,
    DateTimeOffset SubmittedAt,
    DateTimeOffset ExpiresAt,
    string? DecidedBy = null,
    DateTimeOffset? DecidedAt = null,
    string? Reason = null)
{
    /// <summary>Longest <see cref="ChangeKind"/> the store accepts.</summary>
    public const int MaxChangeKindLength = 64;

    /// <summary>Longest <see cref="Justification"/> the store accepts.</summary>
    public const int MaxJustificationLength = 1024;

    /// <summary>Why the submitter asks for the change, where the kind of change requires a reason. <see cref="Reason"/> is the one of the decider.</summary>
    public string? Justification { get; init; }
}

/// <summary>What the store reports for an attempt to decide a proposal.</summary>
public enum MetadataTransitionOutcome
{
    Decided,
    NotFound,
    AlreadyDecided,
    Expired,
    SelfDecision,
    StateChanged,

    /// <summary>The work inside the decision refused, so nothing was decided.</summary>
    Refused,

    /// <summary>Another decision holds the proposal and did not finish in time.</summary>
    Busy
}

/// <summary>A proposal could not be read in time, because a decision holds it.</summary>
public sealed class MetadataProposalBusyException(Exception inner) : Exception("Another decision holds the proposal.", inner);

/// <summary>Bounds of the proposal store and the review.</summary>
public static class MetadataProposalLimits
{
    /// <summary>
    /// Proposals written or decided by one statement and one transaction. It keeps the row locks of a statement below the number at which SQL Server
    /// takes a table lock.
    /// </summary>
    public const int ChunkSize = 1000;

    /// <summary>Most proposals one bulk decision selects.</summary>
    public const int MaxSelection = 250_000;
}

/// <summary>
/// Which proposals a list or a bulk decision means.
/// <paramref name="SourceDocument"/> is the id of the data contract the table belongs to. A pending proposal that has expired at
/// <paramref name="Now"/> counts as expired.
/// </summary>
public sealed record MetadataProposalQuery(
    DateTimeOffset Now,
    MetadataProposalStatus Status = MetadataProposalStatus.Pending,
    string? SourceDocument = null,
    string? RunId = null,
    string? ChangeKind = null)
{
    /// <summary>The tables the query is limited to: null means every table, an empty list none.</summary>
    public IReadOnlyCollection<string>? Tables { get; init; }
}

/// <summary>The last row of a page.</summary>
public sealed record MetadataProposalPosition(string TableKey, string Id);

/// <summary>
/// Persistence of metadata imports and proposals. The decision is one conditional update, so the store is the authority for the rules: a proposal
/// is decided once (the first decision wins), never after it expired, never by its submitter and, when a state hash is given, only against it.
/// A host-only port: modules cannot register or replace it.
/// </summary>
public interface IMetadataProposalStore
{
    Task RecordRunAsync(MetadataImportRun run, CancellationToken ct = default);

    /// <summary>Marks a run as applied. Returns false when the run does not exist or was already applied.</summary>
    Task<bool> MarkRunAppliedAsync(string runId, DateTimeOffset appliedAt, string? countsJson, CancellationToken ct = default);

    /// <summary>Stores a new pending proposal.</summary>
    Task AddAsync(MetadataProposal proposal, CancellationToken ct = default);

    /// <summary>
    /// Stores the new pending proposals. The last import counts: a proposal replaces the pending ones of the same table, column and kind that were not submitted
    /// later (they are expired from then on, so a decision that was made on one of them does not go through). One that is already pending with the same state
    /// hash, value and justification is not stored again, so a repeated import does not fill the review list. A table has any number of proposals of the kind
    /// <c>table.relation</c>; they never replace each other. Returns how many were stored.
    /// </summary>
    Task<int> AddMissingAsync(IReadOnlyList<MetadataProposal> proposals, CancellationToken ct = default);

    /// <summary>Throws <see cref="MetadataProposalBusyException"/> when a running decision holds the proposal for too long.</summary>
    Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default);

    /// <summary>The proposals with the ids (an unknown id is absent), in no particular order. At most <see cref="MetadataProposalLimits.ChunkSize"/> ids.</summary>
    Task<IReadOnlyList<MetadataProposal>> FindManyAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default);

    /// <summary>One page of the proposals that match, ordered by table and id. A proposal that is being decided at that moment can be missing.</summary>
    Task<IReadOnlyList<MetadataProposal>> QueryAsync(MetadataProposalQuery query, MetadataProposalPosition? after, int limit, CancellationToken ct = default);

    /// <summary>The table keys of the proposals that match, each once, at most <paramref name="limit"/>.</summary>
    Task<IReadOnlyList<string>> ListTablesAsync(MetadataProposalQuery query, int limit, CancellationToken ct = default);

    /// <summary>Streams the proposals that match, ordered by table and id, without holding their texts.</summary>
    IAsyncEnumerable<MetadataProposal> StreamAsync(MetadataProposalQuery query, CancellationToken ct = default);

    /// <summary>The runs with the ids (an unknown id is absent).</summary>
    Task<IReadOnlyList<MetadataImportRun>> FindRunsAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default);

    /// <summary>
    /// Moves a pending proposal to <paramref name="status"/> (approved or rejected). <paramref name="expectedStateHash"/> null skips the hash
    /// check (a rejection); an approval always passes it. <paramref name="whileHeld"/> runs after the update and before its commit, while the row is
    /// locked: false, or an exception, takes the update back, so an approval is never stored without the write it stands for. It must not read or
    /// write proposals. A second decision of the same proposal waits for the first one for a short time and then learns the outcome.
    /// </summary>
    Task<MetadataTransitionOutcome> TryRecordDecisionAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash,
        Func<CancellationToken, Task<bool>>? whileHeld = null,
        CancellationToken ct = default);

    /// <summary>Marks pending proposals that expired at <paramref name="now"/> as expired. Returns how many.</summary>
    Task<int> ExpireDueAsync(DateTimeOffset now, CancellationToken ct = default);
}

/// <summary>The hash that binds a proposal to the state it was computed against.</summary>
public static class MetadataStateHash
{
    /// <summary>
    /// SHA-256 over the parts, each with its length, so that no two different part lists share an input ("ab","c" and "a","bc" differ).
    /// A null part is distinct from an empty one.
    /// </summary>
    public static string Compute(params string?[] parts)
    {
        ArgumentNullException.ThrowIfNull(parts);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> length = stackalloc byte[4];
        foreach (var part in parts)
        {
            if (part is null)
            {
                hash.AppendData("N"u8);
                continue;
            }

            var bytes = Encoding.UTF8.GetBytes(part);
            hash.AppendData("S"u8);
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
            hash.AppendData(length);
            hash.AppendData(bytes);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }
}
