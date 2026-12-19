using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Audit;
using Autheris.Application.Security.Signing;
using Autheris.Infrastructure.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// SEC H-17: Default anchor store. Keeps the signed audit chain end anchor in a JSON file outside of the
/// governance database. For real tamper resistance the file should live on a different volume / identity
/// than the database (or be kept in an append-only directory, see WormDirectoryAuditChainAnchorStore).
/// </summary>
public sealed class FileAuditChainAnchorStore : IAuditChainAnchorStore, IDisposable
{
    private readonly string _path;
    private readonly object _ioLock = new();
    private readonly SemaphoreSlim _saveLock = new(1, 1);

    public FileAuditChainAnchorStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
    }

    public string FilePath => _path;

    public void Dispose() => _saveLock.Dispose();
    private string PurgeFilePath => _path + ".purge.json";
    private string PurgeLockPath => _path + ".purge.lock";

    public AuditChainAnchor? Load()
    {
        lock (_ioLock)
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            var json = File.ReadAllText(_path);
            if (string.IsNullOrWhiteSpace(json))
            {
                // An empty anchor file is never a valid state; surface it as an invalid anchor.
                return new AuditChainAnchor(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
            }

            try
            {
                return JsonSerializer.Deserialize<AuditChainAnchor>(json)
                       ?? new AuditChainAnchor(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
            }
            catch (JsonException)
            {
                return new AuditChainAnchor(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
            }
        }
    }

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint()
    {
        lock (_ioLock)
        {
            var purgePath = PurgeFilePath;
            if (!File.Exists(purgePath))
            {
                return null;
            }

            var json = File.ReadAllText(purgePath);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new AuditPurgeCheckpoint(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
            }

            try
            {
                return JsonSerializer.Deserialize<AuditPurgeCheckpoint>(json)
                       ?? new AuditPurgeCheckpoint(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
            }
            catch (JsonException)
            {
                return new AuditPurgeCheckpoint(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
            }
        }
    }

    /// <summary>
    /// SR-L-07: the anchor never moves backwards. A lower sequence than the one already on disk is ignored. Read-compare-write
    /// is serialised in-process by <c>_ioLock</c> and across replicas sharing the path by an exclusive sibling <c>.lock</c> file.
    /// </summary>
    public void Save(AuditChainAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        _saveLock.Wait();
        try
        {
            lock (_ioLock)
            {
                var directory = Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory);
                }

                using var processLock = AcquireProcessLock(_path + ".lock");

                var current = ReadCurrentSequence();
                if (current.HasValue && current.Value > anchor.Sequence)
                {
                    return;
                }

                // Unique temp file: replicas sharing one anchor path must not write the same temp file.
                var tempPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    File.WriteAllText(tempPath, JsonSerializer.Serialize(anchor));
                    File.Move(tempPath, _path, overwrite: true);
                }
                catch
                {
                    try { File.Delete(tempPath); } catch (IOException) { }
                    throw;
                }
            }
        }
        finally
        {
            _saveLock.Release();
        }
    }

    public async Task SaveAsync(AuditChainAnchor anchor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        await _saveLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            await using var processLock = await AcquireProcessLockAsync(_path + ".lock", ct).ConfigureAwait(false);

            var current = await ReadCurrentSequenceAsync(ct).ConfigureAwait(false);
            if (current.HasValue && current.Value > anchor.Sequence)
            {
                return;
            }

            // Unique temp file: replicas sharing one anchor path must not write the same temp file.
            var tempPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                await File.WriteAllTextAsync(tempPath, JsonSerializer.Serialize(anchor), ct).ConfigureAwait(false);
                File.Move(tempPath, _path, overwrite: true);
            }
            catch
            {
                try { File.Delete(tempPath); } catch (IOException) { }
                throw;
            }
        }
        finally
        {
            _saveLock.Release();
        }
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        lock (_ioLock)
        {
            var purgePath = PurgeFilePath;
            var directory = Path.GetDirectoryName(purgePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            using var processLock = AcquireProcessLock(PurgeLockPath);

            var current = ReadCurrentPurgeCheckpoint(purgePath);
            if (current != null)
            {
                if (checkpoint.FirstSurvivingSequence <= current.FirstSurvivingSequence || checkpoint.PurgedCount <= current.PurgedCount)
                {
                    throw new InvalidOperationException(
                        $"Purge checkpoint must be strictly monotonic. Current seq: {current.FirstSurvivingSequence}, new: {checkpoint.FirstSurvivingSequence}.");
                }
            }

            var tempPath = purgePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tempPath, JsonSerializer.Serialize(checkpoint));
                File.Move(tempPath, purgePath, overwrite: true);
            }
            catch
            {
                try { File.Delete(tempPath); } catch (IOException) { }
                throw;
            }
        }
    }

    private long? ReadCurrentSequence()
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(_path);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            // An unparsable or invalid (negative sequence) file does not block a valid anchor from replacing it.
            var existing = JsonSerializer.Deserialize<AuditChainAnchor>(json);
            return existing is { Sequence: >= 0 } ? existing.Sequence : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static AuditPurgeCheckpoint? ReadCurrentPurgeCheckpoint(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            var existing = JsonSerializer.Deserialize<AuditPurgeCheckpoint>(json);
            return existing is { FirstSurvivingSequence: >= 0 } ? existing : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private async Task<long?> ReadCurrentSequenceAsync(CancellationToken ct)
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        try
        {
            var json = await File.ReadAllTextAsync(_path, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return null;
            }

            var existing = JsonSerializer.Deserialize<AuditChainAnchor>(json);
            return existing is { Sequence: >= 0 } ? existing.Sequence : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static FileStream AcquireProcessLock(string lockPath)
    {
        var deadline = Environment.TickCount64 + 10_000;
        while (true)
        {
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(10);
            }
        }
    }

    private static async Task<FileStream> AcquireProcessLockAsync(string lockPath, CancellationToken ct)
    {
        var deadline = Environment.TickCount64 + 10_000;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                await Task.Delay(10, ct).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>
/// Anchor store for in-memory governance databases (tests / development only). The anchor lives as long as
/// the repository instance; it offers no protection across restarts and is never used for file databases.
/// </summary>
public sealed class InMemoryAuditChainAnchorStore : IAuditChainAnchorStore
{
    private AuditChainAnchor? _anchor;
    private AuditPurgeCheckpoint? _purgeCheckpoint;

    public AuditChainAnchor? Load() => Volatile.Read(ref _anchor);

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint() => Volatile.Read(ref _purgeCheckpoint);

    public void Save(AuditChainAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);

        // SR-L-07: monotonic, lock-free compare-and-swap; a lower sequence never replaces a higher one.
        while (true)
        {
            var current = Volatile.Read(ref _anchor);
            if (current != null && current.Sequence > anchor.Sequence)
            {
                return;
            }

            if (ReferenceEquals(Interlocked.CompareExchange(ref _anchor, anchor, current), current))
            {
                return;
            }
        }
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);

        // monotonic purge checkpoint
        while (true)
        {
            var current = Volatile.Read(ref _purgeCheckpoint);
            if (current != null)
            {
                if (checkpoint.FirstSurvivingSequence <= current.FirstSurvivingSequence || checkpoint.PurgedCount <= current.PurgedCount)
                {
                    throw new InvalidOperationException(
                        $"Purge checkpoint must be strictly monotonic. Current seq: {current.FirstSurvivingSequence}, new: {checkpoint.FirstSurvivingSequence}.");
                }
            }

            if (ReferenceEquals(Interlocked.CompareExchange(ref _purgeCheckpoint, checkpoint, current), current))
            {
                return;
            }
        }
    }
}

/// <summary>
/// SEC E-11: Append-only anchor store for separate / WORM storage. Every anchor becomes a new file that is created
/// exclusively (never overwritten) and marked read-only; <see cref="Load"/> returns the newest one. Point the
/// directory at a mount that enforces immutability (object lock, WORM NAS) to also stop an attacker with write
/// access to the host from deleting history.
/// </summary>
public sealed class WormDirectoryAuditChainAnchorStore : IAuditChainAnchorStore
{
    private static readonly AuditChainAnchor Invalid = new(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
    private static readonly AuditPurgeCheckpoint InvalidPurge = new(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
    private readonly string _directory;
    private readonly Func<AuditChainAnchor, bool>? _isValidlySigned;
    private readonly ILogger? _logger;
    private readonly Func<AuditPurgeCheckpoint, bool>? _isValidlySignedPurge;

    /// <param name="directory">Append-only anchor directory.</param>
    /// <param name="isValidlySigned">
    /// Optional signature check (e.g. the asymmetric KMS signature). Files that fail it are skipped like unparsable files,
    /// so a planted newest file cannot permanently disable anchor verification.
    /// </param>
    /// <param name="logger">Receives a critical alert for every skipped (poisoned) file.</param>
    /// <param name="isValidlySignedPurge">Optional external signature check for purge checkpoints.</param>
    public WormDirectoryAuditChainAnchorStore(
        string directory,
        Func<AuditChainAnchor, bool>? isValidlySigned = null,
        ILogger? logger = null,
        Func<AuditPurgeCheckpoint, bool>? isValidlySignedPurge = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        _directory = Path.GetFullPath(directory);
        _isValidlySigned = isValidlySigned;
        _logger = logger;
        _isValidlySignedPurge = isValidlySignedPurge;
    }

    public string DirectoryPath => _directory;

    public AuditChainAnchor? Load()
    {
        if (!Directory.Exists(_directory))
        {
            return null;
        }

        // File names start with the zero padded sequence, so the ordinal order is the chain order.
        var files = Directory.GetFiles(_directory, "anchor-*.json");
        if (files.Length == 0)
        {
            return null;
        }

        Array.Sort(files, StringComparer.Ordinal);
        AuditChainAnchor? best = null;
        AuditChainAnchor? previous = null;
        var skipped = 0;
        foreach (var file in files.Reverse().Take(8))
        {
            // Review G5: an invalid newest file (planted or corrupted) is skipped with a critical alert; the newest
            // valid anchor is used instead of failing permanently.
            AuditChainAnchor? anchor;
            try
            {
                anchor = JsonSerializer.Deserialize<AuditChainAnchor>(File.ReadAllText(file));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                anchor = null;
            }

            if (anchor == null || anchor.Sequence < 0 || string.IsNullOrEmpty(anchor.EntryHash) ||
                (_isValidlySigned != null && !_isValidlySigned(anchor)))
            {
                skipped++;
                _logger?.LogCritical(
                    "CRITICAL: WORM audit anchor file '{File}' is invalid or not validly signed and was skipped; falling back to the newest valid anchor. Investigate possible tampering of the anchor directory.",
                    Path.GetFileName(file));
                continue;
            }

            if (best == null)
            {
                best = anchor;
                previous = anchor;
            }
            else if (anchor.Sequence == previous!.Sequence && !string.Equals(anchor.EntryHash, previous.EntryHash, StringComparison.Ordinal))
            {
                // Two different valid anchors for one sequence: history was rewritten or the chain forked.
                return Invalid;
            }
            else if (previous!.Sequence - anchor.Sequence > 1)
            {
                // GHSA-4qx8-fv2p-q8r2: anchor sequence validation
                _logger?.LogCritical("CRITICAL: WORM audit anchor sequence gap detected between {Newer} and {Older}. Possible deleted span.", previous.Sequence, anchor.Sequence);
                return Invalid;
            }
            else
            {
                previous = anchor;
            }
        }

        if (best == null && skipped > 0)
        {
            return Invalid;
        }

        return best;
    }

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint()
    {
        if (!Directory.Exists(_directory))
        {
            return null;
        }

        var files = Directory.GetFiles(_directory, "purge-*.json");
        if (files.Length == 0)
        {
            return null;
        }

        Array.Sort(files, StringComparer.Ordinal);
        AuditPurgeCheckpoint? best = null;
        var skipped = 0;
        foreach (var file in files.Reverse().Take(8))
        {
            AuditPurgeCheckpoint? cp;
            try
            {
                cp = JsonSerializer.Deserialize<AuditPurgeCheckpoint>(File.ReadAllText(file));
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
            {
                cp = null;
            }

            if (cp == null || cp.FirstSurvivingSequence < 0 || string.IsNullOrEmpty(cp.SurvivingPrevHash) ||
                (_isValidlySignedPurge != null && !_isValidlySignedPurge(cp)))
            {
                skipped++;
                _logger?.LogCritical(
                    "CRITICAL: WORM audit purge checkpoint file '{File}' is invalid or not validly signed and was skipped; falling back to the newest valid anchor. Investigate possible tampering of the anchor directory.",
                    Path.GetFileName(file));
                continue;
            }

            if (best == null)
            {
                best = cp;
            }
            else if (cp.FirstSurvivingSequence == best.FirstSurvivingSequence && !string.Equals(cp.SurvivingPrevHash, best.SurvivingPrevHash, StringComparison.Ordinal))
            {
                return InvalidPurge;
            }
        }

        if (best == null && skipped > 0)
        {
            return InvalidPurge;
        }

        return best;
    }

    public void Save(AuditChainAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        Directory.CreateDirectory(_directory);
        var name = string.Create(CultureInfo.InvariantCulture, $"anchor-{anchor.Sequence:D20}-{anchor.UpdatedAt.UtcTicks:D20}.json");
        var path = Path.Combine(_directory, name);
        try
        {
            using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(JsonSerializer.SerializeToUtf8Bytes(anchor));
                stream.Flush(true);
            }

            try { File.SetAttributes(path, FileAttributes.ReadOnly); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException) { }
        }
        catch (IOException) when (File.Exists(path))
        {
            // Same sequence and timestamp already archived (replica race): immutable history is not touched.
        }
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        Directory.CreateDirectory(_directory);
        var name = string.Create(CultureInfo.InvariantCulture, $"purge-{checkpoint.FirstSurvivingSequence:D20}-{checkpoint.CreatedAtUtc.UtcTicks:D20}.json");
        var path = Path.Combine(_directory, name);
        try
        {
            using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(JsonSerializer.SerializeToUtf8Bytes(checkpoint));
                stream.Flush(true);
            }

            try { File.SetAttributes(path, FileAttributes.ReadOnly); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException) { }
        }
        catch (IOException) when (File.Exists(path))
        {
        }
    }
}

/// <summary>
/// SEC E-11: Fans the anchor out to several stores (e.g. local file + WORM directory + mirror on another volume).
/// <see cref="Load"/> returns the newest anchor of all stores, so deleting or rolling back one copy is detected as
/// soon as another copy is ahead of the database; conflicting anchors for one sequence count as invalid.
/// </summary>
public sealed class CompositeAuditChainAnchorStore : IAuditChainAnchorStore
{
    private static readonly AuditChainAnchor Invalid = new(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
    private static readonly AuditPurgeCheckpoint InvalidPurge = new(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
    private readonly IReadOnlyList<IAuditChainAnchorStore> _stores;

    public CompositeAuditChainAnchorStore(params IAuditChainAnchorStore[] stores)
        : this((IEnumerable<IAuditChainAnchorStore>)stores)
    {
    }

    public CompositeAuditChainAnchorStore(IEnumerable<IAuditChainAnchorStore> stores)
    {
        _stores = stores.ToArray();
        if (_stores.Count == 0)
        {
            throw new ArgumentException("At least one anchor store is required.", nameof(stores));
        }
    }

    public IReadOnlyList<IAuditChainAnchorStore> Stores => _stores;

    public AuditChainAnchor? Load()
    {
        AuditChainAnchor? best = null;
        foreach (var store in _stores)
        {
            var anchor = store.Load();
            if (anchor == null)
            {
                continue;
            }

            if (anchor.Sequence < 0)
            {
                return Invalid;
            }

            if (best == null || anchor.Sequence > best.Sequence)
            {
                best = anchor;
            }
            else if (anchor.Sequence == best.Sequence && !string.Equals(anchor.EntryHash, best.EntryHash, StringComparison.Ordinal))
            {
                return Invalid;
            }
        }

        return best;
    }

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint()
    {
        AuditPurgeCheckpoint? best = null;
        foreach (var store in _stores)
        {
            var cp = store.LoadPurgeCheckpoint();
            if (cp == null)
            {
                continue;
            }

            if (cp.FirstSurvivingSequence < 0)
            {
                return InvalidPurge;
            }

            if (best == null || cp.FirstSurvivingSequence > best.FirstSurvivingSequence)
            {
                best = cp;
            }
            else if (cp.FirstSurvivingSequence == best.FirstSurvivingSequence && !string.Equals(cp.SurvivingPrevHash, best.SurvivingPrevHash, StringComparison.Ordinal))
            {
                return InvalidPurge;
            }
        }

        return best;
    }

    public void Save(AuditChainAnchor anchor)
    {
        List<Exception>? errors = null;
        foreach (var store in _stores)
        {
            try
            {
                store.Save(anchor);
            }
            catch (Exception ex)
            {
                (errors ??= []).Add(ex);
            }
        }

        if (errors != null)
        {
            throw new AggregateException("Failed to persist the audit chain anchor to at least one store.", errors);
        }
    }

    public async Task SaveAsync(AuditChainAnchor anchor, CancellationToken ct = default)
    {
        List<Exception>? errors = null;
        foreach (var store in _stores)
        {
            try
            {
                await store.SaveAsync(anchor, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                (errors ??= []).Add(ex);
            }
        }

        if (errors != null)
        {
            throw new AggregateException("Failed to persist the audit chain anchor to at least one store.", errors);
        }
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        List<Exception>? errors = null;
        foreach (var store in _stores)
        {
            try
            {
                store.SavePurgeCheckpoint(checkpoint);
            }
            catch (Exception ex)
            {
                (errors ??= []).Add(ex);
            }
        }

        if (errors != null)
        {
            throw new AggregateException("Failed to persist the audit purge checkpoint to at least one store.", errors);
        }
    }
}

/// <summary>
/// SEC E-11: Decorator that adds an asymmetric (KMS/HSM) signature to every saved anchor and requires a valid one on
/// load. A forged, unsigned or HMAC-only anchor is returned as invalid (fail-closed).
/// </summary>
public sealed class SigningAuditChainAnchorStore : IAuditChainAnchorStore
{
    private static readonly AuditChainAnchor Invalid = new(-1, string.Empty, DateTimeOffset.MinValue, string.Empty);
    private static readonly AuditPurgeCheckpoint InvalidPurge = new(-1, string.Empty, -1, DateTimeOffset.MinValue, DateTimeOffset.MinValue, string.Empty);
    private readonly IAuditChainAnchorStore _inner;
    private readonly IAuditAnchorSigner _signer;

    public SigningAuditChainAnchorStore(IAuditChainAnchorStore inner, IAuditAnchorSigner signer)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
    }

    public IAuditChainAnchorStore Inner => _inner;

    internal static byte[] Payload(AuditChainAnchor a) =>
        Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"anchor-ext-v1|{a.Sequence}|{a.EntryHash}|{UtcTimestamp.ToText(a.UpdatedAt)}|{a.Signature}"));

    internal static byte[] PurgePayload(AuditPurgeCheckpoint c) =>
        Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"purge-ext-v1|{c.FirstSurvivingSequence}|{c.SurvivingPrevHash}|{c.PurgedCount}|{UtcTimestamp.ToText(c.PurgedThroughUtc)}|{UtcTimestamp.ToText(c.CreatedAtUtc)}|{c.Signature}"));

    public AuditChainAnchor? Load()
    {
        var anchor = _inner.Load();
        if (anchor == null || anchor.Sequence < 0)
        {
            return anchor;
        }

        if (string.IsNullOrEmpty(anchor.ExternalSignature) || !_signer.Verify(Payload(anchor), anchor.ExternalSignature))
        {
            return Invalid;
        }

        return anchor;
    }

    public AuditPurgeCheckpoint? LoadPurgeCheckpoint()
    {
        var cp = _inner.LoadPurgeCheckpoint();
        if (cp == null || cp.FirstSurvivingSequence < 0)
        {
            return cp;
        }

        if (string.IsNullOrEmpty(cp.ExternalSignature) || !_signer.Verify(PurgePayload(cp), cp.ExternalSignature))
        {
            return InvalidPurge;
        }

        return cp;
    }

    public void Save(AuditChainAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        _inner.Save(anchor with { ExternalSignature = _signer.Sign(Payload(anchor)) });
    }

    public Task SaveAsync(AuditChainAnchor anchor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        return _inner.SaveAsync(anchor with { ExternalSignature = _signer.Sign(Payload(anchor)) }, ct);
    }

    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        _inner.SavePurgeCheckpoint(checkpoint with { ExternalSignature = _signer.Sign(PurgePayload(checkpoint)) });
    }
}

/// <summary>
/// SEC E-11: Anchor signer over an <see cref="IAsymmetricSigner"/>: an in-process ECDSA or RSA key whose PEM comes from the secret
/// provider (never from the governance database), or an Azure Key Vault / Managed HSM key whose private part never enters the process.
/// Signatures are hex encoded.
/// </summary>
public sealed class AsymmetricAuditAnchorSigner : IAuditAnchorSigner
{
    private readonly IAsymmetricSigner _signer;

    public AsymmetricAuditAnchorSigner(byte[]? privateKeyPem, byte[]? publicKeyPem = null)
    {
        if ((privateKeyPem == null || privateKeyPem.Length == 0) && (publicKeyPem == null || publicKeyPem.Length == 0))
        {
            throw new ArgumentException("A private or a public anchor key is required.");
        }

        _signer = PemAsymmetricSigner.FromPem(
            privateKeyPem is { Length: > 0 } ? Encoding.UTF8.GetString(privateKeyPem) : null,
            publicKeyPem is { Length: > 0 } ? Encoding.UTF8.GetString(publicKeyPem) : null);
    }

    public AsymmetricAuditAnchorSigner(IAsymmetricSigner signer) => _signer = signer ?? throw new ArgumentNullException(nameof(signer));

    /// <summary>The signer behind this anchor signer.</summary>
    public IAsymmetricSigner Signer => _signer;

    public string Sign(ReadOnlySpan<byte> data)
    {
        if (!_signer.CanSign)
        {
            throw new InvalidOperationException("This anchor signer has no private key (verify-only).");
        }

        return Convert.ToHexString(_signer.SignData(data));
    }

    public bool Verify(ReadOnlySpan<byte> data, string signature)
    {
        if (string.IsNullOrEmpty(signature))
        {
            return false;
        }

        try
        {
            return _signer.VerifyData(data, Convert.FromHexString(signature));
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>SEC E-11: Builds the effective anchor store chain from <see cref="AuditOptions"/>.</summary>
/// <summary>
/// Dialect-neutral governance anchor store using the dialect.
/// </summary>
public sealed class GovernanceAuditChainAnchorStore : IAuditChainAnchorStore
{
    private readonly IAuditChainAnchorStore _inner;
    private readonly Dialects.IGovernanceSqlDialect? _dialect;

    internal GovernanceAuditChainAnchorStore(Dialects.IGovernanceSqlDialect dialect, IAuditChainAnchorStore inner)
    {
        _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public GovernanceAuditChainAnchorStore(IAuditChainAnchorStore inner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    internal Dialects.IGovernanceSqlDialect? Dialect => _dialect;
    public IAuditChainAnchorStore Inner => _inner;

    public AuditChainAnchor? Load() => _inner.Load();
    public void Save(AuditChainAnchor anchor) => _inner.Save(anchor);
    public Task SaveAsync(AuditChainAnchor anchor, CancellationToken ct = default) => _inner.SaveAsync(anchor, ct);
    public AuditPurgeCheckpoint? LoadPurgeCheckpoint() => _inner.LoadPurgeCheckpoint();
    public void SavePurgeCheckpoint(AuditPurgeCheckpoint checkpoint) => _inner.SavePurgeCheckpoint(checkpoint);
}

public static class AuditChainAnchorStoreFactory
{
    /// <param name="primary">Local anchor store (file or in-memory) as before.</param>
    public static IAuditChainAnchorStore Create(
        AuditOptions? options,
        IAuditChainAnchorStore primary,
        IKeyVaultSecretProvider? secrets,
        IAuditAnchorSigner? signer = null,
        ILogger? logger = null)
    {
        signer ??= CreateSigner(options, secrets);
        Func<AuditChainAnchor, bool>? verify = signer == null
            ? null
            : a => !string.IsNullOrEmpty(a.ExternalSignature) && signer.Verify(SigningAuditChainAnchorStore.Payload(a), a.ExternalSignature);
        Func<AuditPurgeCheckpoint, bool>? verifyPurge = signer == null
            ? null
            : cp => !string.IsNullOrEmpty(cp.ExternalSignature) && signer.Verify(SigningAuditChainAnchorStore.PurgePayload(cp), cp.ExternalSignature);
        var stores = new List<IAuditChainAnchorStore> { primary };
        if (options != null)
        {
            foreach (var mirror in options.ChainAnchorMirrorPaths.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                stores.Add(new FileAuditChainAnchorStore(mirror));
            }

            if (!string.IsNullOrWhiteSpace(options.ChainAnchorWormDirectory))
            {
                if (signer == null)
                {
                    throw new System.ComponentModel.DataAnnotations.ValidationException(
                        "Security violation: ChainAnchorWormDirectory is configured, but no external audit anchor signer is registered. " +
                        "WORM directory anchors require external cryptographic signatures to prevent unsigned file injection.");
                }
                stores.Add(new WormDirectoryAuditChainAnchorStore(options.ChainAnchorWormDirectory, verify, logger, verifyPurge));
            }
        }

        IAuditChainAnchorStore result = stores.Count == 1 ? primary : new CompositeAuditChainAnchorStore(stores);

        return signer == null ? result : new SigningAuditChainAnchorStore(result, signer);
    }

    internal static IAuditChainAnchorStore CreateForGovernance(
        Dialects.IGovernanceSqlDialect dialect,
        GatewayOptions options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secrets,
        IAuditAnchorSigner? signer,
        ILogger? logger,
        IGatewayStatePaths? statePaths = null)
    {
        ArgumentNullException.ThrowIfNull(dialect);
        var inner = CreateForGovernance(options, environment, secrets, signer, logger, statePaths);
        return new GovernanceAuditChainAnchorStore(dialect, inner);
    }

    /// <summary>
    /// The startup error raised outside Development/Test when no persistent anchor store is configured. A signer only signs the
    /// anchors of a store and never replaces one.
    /// </summary>
    public const string MissingPersistentStoreMessage =
        "CRITICAL AUDIT MISCONFIGURATION (AU-01/AU-03): In production environments, " +
        "a persistent audit anchor store (Audit:ChainAnchorPath on durable storage or Audit:ChainAnchorWormDirectory) " +
        "is mandatory. An anchor signer (Audit:ChainAnchorSignerKeyVaultRef or a registered IAuditAnchorSigner) only signs anchors " +
        "and is not a store. In-memory anchor stores are strictly prohibited outside Development/Test.";

    /// <summary>
    /// True when <paramref name="audit"/> names a store that survives a restart: the anchor file (<c>Audit:ChainAnchorPath</c>) or the
    /// WORM directory (<c>Audit:ChainAnchorWormDirectory</c>). Mirrors only copy the anchor file and a signer is never a store.
    /// </summary>
    public static bool HasPersistentStore(AuditOptions? audit) =>
        audit is not null &&
        (!string.IsNullOrWhiteSpace(audit.ChainAnchorPath) || !string.IsNullOrWhiteSpace(audit.ChainAnchorWormDirectory));

    /// <summary>
    /// True when every copy of the anchor that <paramref name="store"/> keeps lives only in process memory (looking through the
    /// governance, signing and composite wrappers), so the anchor is lost on restart.
    /// </summary>
    public static bool IsProcessLocalOnly(IAuditChainAnchorStore? store) => store switch
    {
        InMemoryAuditChainAnchorStore => true,
        GovernanceAuditChainAnchorStore g => IsProcessLocalOnly(g.Inner),
        SigningAuditChainAnchorStore s => IsProcessLocalOnly(s.Inner),
        CompositeAuditChainAnchorStore c => c.Stores.All(IsProcessLocalOnly),
        _ => false,
    };

    /// <summary>
    /// Builds the anchor store of the governance repository for the configured provider (AU-01/AU-03, ARC-I-13). Outside
    /// Development/Test a persistent anchor store (file or WORM directory) is mandatory whether or not a signer is configured.
    /// Only PostgreSQL and SQL Server have an anchor store; every other provider throws.
    /// </summary>
    public static IAuditChainAnchorStore CreateForGovernance(
        GatewayOptions options,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        IKeyVaultSecretProvider secrets,
        IAuditAnchorSigner? signer,
        ILogger? logger,
        IGatewayStatePaths? statePaths = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(secrets);

        var audit = options.Audit;
        var isDevOrTest = string.Equals(environment.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(environment.EnvironmentName, "Test", StringComparison.OrdinalIgnoreCase);

        // AU-01 & AU-03: fail closed outside Dev/Test without a persistent anchor store; a signer alone keeps the anchor in memory.
        if (!isDevOrTest && !HasPersistentStore(audit))
        {
            throw new InvalidOperationException(MissingPersistentStoreMessage);
        }

        // only PostgreSQL and SQL Server have an anchor store; no provider (null/empty/whitespace included) and no
        // other provider gets a default, file or in-memory fallback.
        var provider = options.GovernanceDb?.Provider;
        if (string.IsNullOrWhiteSpace(provider) ||
            !(DataSourceProvider.Is(provider, DatabaseDialect.PostgreSql) || DataSourceProvider.Is(provider, DatabaseDialect.SqlServer)))
        {
            throw new InvalidOperationException(
                "No audit chain anchor store exists for the configured governance provider. Supported providers are PostgreSql and SqlServer.");
        }

        IAuditChainAnchorStore primary = !string.IsNullOrWhiteSpace(audit?.ChainAnchorPath)
            ? new FileAuditChainAnchorStore(audit.ChainAnchorPath)
            : new InMemoryAuditChainAnchorStore();

        var store = Create(audit, primary, secrets, signer, logger);
        if (!isDevOrTest && IsProcessLocalOnly(store))
        {
            throw new InvalidOperationException(MissingPersistentStoreMessage);
        }

        return store;
    }

    internal static IAuditAnchorSigner? CreateSigner(AuditOptions? options, IKeyVaultSecretProvider? secrets, Func<string, IAsymmetricSigner>? keyVaultSignerFactory = null)
    {
        if (options == null || string.IsNullOrWhiteSpace(options.ChainAnchorSignerKeyVaultRef))
        {
            return null;
        }

        // A Key Vault key reference signs remotely (the private key never enters the process); the public key comes from the vault.
        if (AzureKeyVaultAsymmetricSigner.IsKeyReference(options.ChainAnchorSignerKeyVaultRef))
        {
            AzureKeyVaultAsymmetricSigner.ParseKeyReference(options.ChainAnchorSignerKeyVaultRef);
            var factory = keyVaultSignerFactory ?? (r => AzureKeyVaultAsymmetricSigner.Create(r));
            return new AsymmetricAuditAnchorSigner(factory(options.ChainAnchorSignerKeyVaultRef));
        }

        if (secrets == null)
        {
            throw new InvalidOperationException("Audit:ChainAnchorSignerKeyVaultRef is configured but no IKeyVaultSecretProvider is available.");
        }

        var priv = secrets.GetSecretBytes(options.ChainAnchorSignerKeyVaultRef);
        var pub = string.IsNullOrWhiteSpace(options.ChainAnchorVerifyKeyVaultRef)
            ? null
            : secrets.GetSecretBytes(options.ChainAnchorVerifyKeyVaultRef);
        return new AsymmetricAuditAnchorSigner(priv, pub);
    }
}
