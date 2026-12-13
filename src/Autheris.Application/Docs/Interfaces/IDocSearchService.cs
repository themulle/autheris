namespace Autheris.Application.Docs.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Which documents a caller may see. Official documentation (shipped with the gateway, synced from the document store or
/// deposited by a gateway administrator; <see cref="DocChunk.IsUserContent"/> is false) is visible to everyone. A document
/// deposited by a user is visible only to callers with a session (<see cref="UserContentVisible"/>).
/// The default value sees official documentation only.
/// </summary>
public readonly record struct DocAccessScope
{
    private DocAccessScope(bool userContentVisible, bool hiddenOfficialVisible, bool hiddenTenantVisible)
    {
        UserContentVisible = userContentVisible;
        HiddenOfficialVisible = hiddenOfficialVisible;
        HiddenUserContentVisible = hiddenTenantVisible;
    }

    /// <summary>True when the caller sees user-authored documents besides the official documentation.</summary>
    public bool UserContentVisible { get; }

    /// <summary>True for the official-document writer, who still sees official documents hidden from discovery.</summary>
    public bool HiddenOfficialVisible { get; }

    /// <summary>True for the user-document writer, who still sees user-authored documents hidden from discovery.</summary>
    public bool HiddenUserContentVisible { get; }

    /// <summary>Official documentation only (callers without a session).</summary>
    public static DocAccessScope OfficialOnly => default;

    /// <summary>Official documentation plus the user-authored documents; hidden documents are excluded.</summary>
    public static DocAccessScope ForUser() => ForUser(hiddenOfficialVisible: false, hiddenTenantVisible: false);

    /// <summary>
    /// Like <see cref="ForUser()"/>, but a document writer also sees the documents it may write that are hidden from discovery.
    /// </summary>
    public static DocAccessScope ForUser(bool hiddenOfficialVisible, bool hiddenTenantVisible) =>
        new(userContentVisible: true, hiddenOfficialVisible, hiddenTenantVisible);

    public bool CanSee(DocChunk chunk)
    {
        ArgumentNullException.ThrowIfNull(chunk);
        return CanSee(chunk.IsUserContent, chunk.DiscoveryHidden);
    }

    /// <summary>Whether a document of the given kind and discovery visibility is visible to this scope.</summary>
    public bool CanSee(bool isUserContent, bool discoveryHidden) =>
        isUserContent
            ? UserContentVisible && (!discoveryHidden || HiddenUserContentVisible)
            : !discoveryHidden || HiddenOfficialVisible;
}

public interface IDocSearchService
{
    Task IndexChunkAsync(DocChunk chunk, CancellationToken cancellationToken = default);
    Task IndexChunksAsync(IEnumerable<DocChunk> chunks, CancellationToken cancellationToken = default);
    Task RemoveDocumentAsync(DocKey key, CancellationToken cancellationToken = default);
    /// <summary>Updates the discovery-hidden flag of every indexed chunk of <paramref name="key"/> without re-reading the document.</summary>
    Task SetDocumentHiddenAsync(DocKey key, bool hidden, CancellationToken cancellationToken = default);
    Task ReplaceAllAsync(IEnumerable<DocChunk> chunks, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DocChunk>> SnapshotVisibleChunksAsync(DocAccessScope scope, CancellationToken cancellationToken = default);

    // The unscoped overloads see official documentation only (DocAccessScope.OfficialOnly).
    Task<IReadOnlyList<DocSearchResult>> SearchAsync(string query, DocCategory? category = null, int limit = 10, CancellationToken cancellationToken = default);
    Task<DocChunk?> GetChunkAsync(DocChunkIdentifier id, CancellationToken cancellationToken = default);
    Task<ErrorCodeDefinition?> LookupErrorCodeAsync(string errorCode, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> ListTopicsAsync(string? appId = null, CancellationToken cancellationToken = default);

    // Scoped overloads: official documentation plus the user-authored documents the scope may see.
    Task<IReadOnlyList<DocSearchResult>> SearchAsync(string query, DocAccessScope scope, DocCategory? category = null, int limit = 10, CancellationToken cancellationToken = default);
    Task<DocChunk?> GetChunkAsync(DocChunkIdentifier id, DocAccessScope scope, CancellationToken cancellationToken = default);

    /// <summary>
    /// Resolves an error code deterministically: an exact match on the chunks' error-code metadata wins over a title match,
    /// official documentation wins over user-authored documents within the same match kind, and remaining ties are broken by the
    /// chunk identifier (ordinal), so a user-authored document can never shadow the official definition of a code.
    /// </summary>
    Task<ErrorCodeDefinition?> LookupErrorCodeAsync(string errorCode, DocAccessScope scope, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> ListTopicsAsync(DocAccessScope scope, string? appId = null, CancellationToken cancellationToken = default);
}

public interface IDocIngestor
{
    Task<IReadOnlyList<DocChunk>> IngestMarkdownFileAsync(string filePath, string appId, DocCategory category, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DocChunk>> IngestMarkdownContentAsync(string markdownContent, string docId, string appId, DocCategory category, string sourceFile, CancellationToken cancellationToken = default);
}
