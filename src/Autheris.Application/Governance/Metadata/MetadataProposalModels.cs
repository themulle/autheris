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
    StateChanged
}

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

    Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default);

    /// <summary>Pending proposals that have not expired at <paramref name="now"/>, newest first, at most <paramref name="limit"/>.</summary>
    Task<IReadOnlyList<MetadataProposal>> ListPendingAsync(DateTimeOffset now, int limit, CancellationToken ct = default);

    /// <summary>
    /// Moves a pending proposal to <paramref name="status"/> (approved or rejected). <paramref name="expectedStateHash"/> null skips the hash
    /// check (a rejection); an approval always passes it.
    /// </summary>
    Task<MetadataTransitionOutcome> TryRecordDecisionAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash,
        CancellationToken ct = default);

    /// <summary>Compensation for a decision whose audit entry could not be written: returns a decided proposal to pending. False when it was not in <paramref name="from"/>.</summary>
    Task<bool> TryRevertAsync(string id, MetadataProposalStatus from, CancellationToken ct = default);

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
