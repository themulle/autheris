namespace Autheris.Application.Catalog.External;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>The recorded state of one catalog object; its id is compared without regard to case.</summary>
public sealed record CatalogObjectVersionRow(
    string ObjectId,
    string ContentHash,
    long Seq,
    bool Removed)
{
    /// <summary>
    /// True when the store holds more than one row whose ids differ only in case. This row is the one with the highest sequence; the next
    /// <see cref="ICatalogChangeStore.ApplyVersionChangesAsync"/> merges the others into it.
    /// </summary>
    public bool HasDuplicates { get; init; }
}

public sealed record CatalogVersionUpsert(
    string ObjectId,
    string ContentHash,
    bool Removed);

public sealed record CatalogChangeRecord(
    string ObjectId,
    string Kind,
    long Seq,
    DateTimeOffset ChangedAt);

/// <summary>
/// One window of the catalog change feed. <paramref name="CursorExpired"/> is set when changes after a non-zero cursor were removed by the
/// retention purge: the first retained change of the window is more than one past the cursor (the sequence is dense, so that gap can only be
/// a purge). It is decided from the window's own rows (one read, no race with the purge); the window still carries those rows, and the
/// caller decides what it may disclose.
/// </summary>
public sealed record CatalogChangesFeedResult(
    IReadOnlyList<CatalogChangeRecord> Changes,
    long NextSince,
    bool CursorExpired = false);

/// <summary>
/// Persistence contract for catalog object version hashes and monotonic change feed rows.
/// </summary>
public interface ICatalogChangeStore
{
    /// <summary>One row per catalog object, ids compared without regard to case.</summary>
    Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(
        CancellationToken ct = default);

    /// <summary>
    /// Records <paramref name="upserts"/>: one feed entry and one version row per object. An entry whose state is already recorded (another
    /// replica was faster) changes nothing. Version rows whose ids differ only in case are merged into the one with the highest sequence,
    /// without a feed entry, also when <paramref name="upserts"/> is empty. Returns the highest sequence of the feed.
    /// </summary>
    Task<long> ApplyVersionChangesAsync(
        IReadOnlyList<CatalogVersionUpsert> upserts,
        DateTimeOffset changedAt,
        CancellationToken ct = default);

    Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(
        long sinceSeq,
        int limit,
        CancellationToken ct = default);
}

/// <summary>
/// Coalescing in-process signal waking <see cref="CatalogChangeIndexerHostedService"/> when catalog metadata changes.
/// </summary>
public interface ICatalogChangedSignal
{
    void Signal();
    ValueTask WaitAsync(CancellationToken ct = default);
}

public sealed class CatalogChangedSignal : ICatalogChangedSignal
{
    private readonly Channel<bool> _channel = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropOldest });

    public void Signal() => _channel.Writer.TryWrite(true);

    public async ValueTask WaitAsync(CancellationToken ct = default)
    {
        await _channel.Reader.ReadAsync(ct).ConfigureAwait(false);
        while (_channel.Reader.TryRead(out _))
        {
        }
    }
}

public sealed record ExternalCatalogListQuery(
    string? Kind = null,
    string? Domain = null,
    string? Schema = null,
    string? Owner = null,
    string? Tag = null,
    string? ProtectionClass = null,
    bool? Pii = null,
    long? SinceSeq = null,
    string? Cursor = null,
    int PageSize = 50,
    string? AccessStatus = null,
    string? Q = null,
    string? Mode = null,
    string? Sort = null,
    string? Language = null);

public sealed record ExternalCatalogOwnerDto(
    string DisplayName,
    string? Email,
    string? Id = null,
    string? Kind = null);

public sealed record ExternalCatalogCallerStateDto(
    string Access,
    string? RowScope,
    DiscoveryWriteState? Write,
    string? RowScopeDescription = null);

public sealed record ExternalCatalogColumnDto(
    string Name,
    string? DisplayName,
    string DataType,
    string? Description,
    IReadOnlyList<string> Tags,
    string ProtectionClass,
    bool Pii,
    string DefaultMaskingState,
    bool ColumnSecurity,
    bool Hidden,
    bool WriteProtected,
    string? AccessState = null,
    bool ClearInSomeRows = false,
    DiscoveryColumnStatistics? Statistics = null,
    IReadOnlyList<DiscoveryColumnClassification>? Classifications = null,
    IReadOnlyList<string>? ClearRequestable = null,
    string? Role = null);

public sealed record ExternalCatalogContainerDto(
    string Kind,
    Guid Id);

public sealed record ExternalCatalogProcedureParameterDto(
    string Name,
    string Type,
    bool Required,
    string? Description = null);

public sealed record ExternalCatalogOperationArgumentDto(
    string Name,
    string Location,
    string Type,
    string? Format,
    bool Required,
    string? Description = null);

public sealed record ExternalCatalogOriginDto(
    string Domain,
    string Schema,
    string Name);

public sealed record ExternalCatalogProcedureOutputDto(
    string Name,
    string Type,
    string? Description = null,
    string? Source = null);

public sealed record ExternalCatalogObjectDto(
    string ObjectId,
    string Kind,
    string Domain,
    string Schema,
    string Name,
    string? DisplayName,
    string? Description,
    IReadOnlyList<string> Tags,
    string ProtectionClass,
    IReadOnlyList<ExternalCatalogOwnerDto> Owners,
    IReadOnlyList<string> LinkedDocuments,
    DiscoveryWriteState Write,
    bool StatisticsAvailable,
    DiscoveryTableStatistics? Statistics,
    bool SamplesAvailable,
    bool Hidden,
    ExternalCatalogCallerStateDto? CallerState,
    IReadOnlyList<ExternalCatalogColumnDto> Columns,
    long? ChangeSeq,
    ExternalCatalogContainerDto? Container = null,
    IReadOnlyList<ExternalCatalogProcedureParameterDto>? Parameters = null,
    IReadOnlyList<ExternalCatalogProcedureOutputDto>? Outputs = null,
    ExternalCatalogOriginDto? Origin = null,
    IReadOnlyList<ExternalCatalogOriginDto>? Origins = null,
    IReadOnlyList<string>? ReferencedTables = null,
    DiscoverySemanticInfo? Semantic = null,
    IReadOnlyList<ExternalCatalogOperationArgumentDto>? OperationArguments = null,
    ExternalCatalogRelationsDto? Relations = null,
    string? CallName = null);

public sealed record ExternalCatalogPageDto(
    IReadOnlyList<ExternalCatalogObjectDto> Items,
    string? NextCursor,
    int TotalCount);

public sealed record ExternalCatalogSchemaFacetDto(
    string Schema,
    int Count);

public sealed record ExternalCatalogDomainFacetDto(
    string Domain,
    int Count,
    IReadOnlyList<ExternalCatalogSchemaFacetDto> Schemas);

public sealed record ExternalCatalogFacetsDto(
    int TotalCount,
    IReadOnlyList<ExternalCatalogDomainFacetDto> Domains);

public sealed record ExternalCatalogChangeDto(
    string ObjectId,
    string Kind,
    long Seq,
    DateTimeOffset ChangedAt);

public sealed record ExternalCatalogChangesResponseDto(
    IReadOnlyList<ExternalCatalogChangeDto> Items,
    long NextSinceSeq,
    string? NextCursor = null);

public sealed record ExternalCatalogError(
    int StatusCode,
    string Code,
    string Detail,
    int? RetryAfterSeconds = null);

public sealed record ExternalCatalogResult<T>(
    T? Value,
    ExternalCatalogError? Error)
{
    public bool IsSuccess => Error is null && Value is not null;
}

public static class ExternalCatalogResult
{
    public static ExternalCatalogResult<T> Ok<T>(T value) => new(value, null);

    public static ExternalCatalogResult<T> Fail<T>(int statusCode, string code, string detail, int? retryAfterSeconds = null) =>
        new(default, new ExternalCatalogError(statusCode, code, detail, retryAfterSeconds));
}
