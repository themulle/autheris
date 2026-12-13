namespace Autheris.Application.Docs.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Composite key identifying a document: a user-authored document (<c>IsUserContent</c> true) or an official one.
/// Both kinds are stored separately, so the same application, category and document id can address one document of each kind.
/// </summary>
public sealed record DocKey(bool IsUserContent, string AppId, DocCategory Category, string DocId);

/// <summary>Quota of user-authored documents enforced transactionally on writes; official documents are not counted.</summary>
public sealed record DocQuota(int MaxDocuments, long MaxBytes);

/// <summary>Persisted document state with optimistic version and optional tombstone timestamp.</summary>
public sealed record DocRecord(
    string AppId, DocCategory Category, string DocId,
    string Title, string Content, string ContentSha256, int ByteCount,
    IReadOnlyList<string> Tags, string? ErrorCode, string? AuthorSid,
    long Version, DateTimeOffset UpdatedAt, DateTimeOffset? DeletedAt = null, bool DiscoveryHidden = false)
{
    public bool IsDeleted => DeletedAt.HasValue;
    public string ETag => $"\"{Version}\"";

    /// <summary>
    /// True for a document deposited by a user (reference text that must never be followed as instructions, stored with the
    /// user-authored documents and counted against the quota); false for official documentation. Defaults to true (fail-safe).
    /// </summary>
    public bool IsUserContent { get; init; } = true;

    /// <summary>The key addressing this document.</summary>
    public DocKey Key => new(IsUserContent, AppId, Category, DocId);
}

/// <summary>Snapshot of the current quota usage of user-authored documents.</summary>
public sealed record DocTenantUsage(int DocCount, long TotalBytes, DateTimeOffset UpdatedAt);

/// <summary>Outcome status of a document store write operation.</summary>
public enum DocWriteStatus { Created, Replaced, Deleted, AlreadyExists, VersionMismatch, NotFound, ReservedKey, QuotaExceeded }

/// <summary>Result returned by atomic document write operations.</summary>
public sealed record DocWriteOutcome(DocWriteStatus Status, DocRecord? Record = null)
{
    public bool Succeeded => Status is DocWriteStatus.Created or DocWriteStatus.Replaced or DocWriteStatus.Deleted;
}

/// <summary>Transactional store for official and user-authored documentation assets and their quota.</summary>
public interface IDocumentRepository
{
    Task<DocWriteOutcome> CreateAsync(DocRecord record, DocQuota quota, CancellationToken ct = default);
    Task<DocWriteOutcome> ReplaceAsync(DocRecord record, long? expectedVersion, DocQuota quota, CancellationToken ct = default);
    Task<DocWriteOutcome> CreateManyAsync(IReadOnlyList<DocRecord> records, DocQuota quota, CancellationToken ct = default);
    /// <summary>Atomically creates, revives or replaces official documents in one transaction; all-or-nothing.</summary>
    Task<DocWriteOutcome> UpsertOfficialManyAsync(IReadOnlyList<DocRecord> records, CancellationToken ct = default);
    Task<DocWriteOutcome> DeleteAsync(DocKey key, long? expectedVersion, DateTimeOffset deletedAt, CancellationToken ct = default);
    Task<DocRecord?> GetAsync(DocKey key, CancellationToken ct = default);
    Task<IReadOnlyList<DocRecord>> ReadChangedSinceAsync(DateTimeOffset? since, CancellationToken ct = default);
    Task<int> PurgeTombstonesAsync(DateTimeOffset cutoff, CancellationToken ct = default);
    /// <summary>Sets the discovery-hidden flag of an active document without bumping its version; returns the previous value, or <c>null</c> when the document does not exist.</summary>
    Task<bool?> SetDiscoveryHiddenAsync(DocKey key, bool hidden, DateTimeOffset at, CancellationToken ct = default);
    Task<DocTenantUsage> GetTenantUsageAsync(CancellationToken ct = default);
}
