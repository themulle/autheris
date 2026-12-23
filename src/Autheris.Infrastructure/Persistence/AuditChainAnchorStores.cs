using System.Diagnostics;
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

            if (!AuditPurgeCheckpointRules.ShouldStore(ReadCurrentPurgeCheckpoint(purgePath), checkpoint))
            {
                return;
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
            if (!AuditPurgeCheckpointRules.ShouldStore(current, checkpoint))
            {
                return;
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
    private const int LoadWindow = 8;
    private readonly object _listLock = new();
    private string[]? _cachedNewest;
    private DateTime _seenStamp;
    private long _stampFirstSeen;
    private long _cachedListedAt;
    private int _directoryListings;

    /// <summary>How long after first seeing a directory time a listing must have been made before it may be reused.</summary>
    internal TimeSpan StampSettleTime { get; init; } = TimeSpan.FromSeconds(3);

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

        var newest = NewestAnchorFiles();
        if (newest.Length == 0)
        {
            return null;
        }

        var window = new List<AuditChainAnchor>(8);
        var skipped = 0;
        foreach (var file in newest)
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

            if (window.Count > 0 && anchor.Sequence == window[^1].Sequence && !string.Equals(anchor.EntryHash, window[^1].EntryHash, StringComparison.Ordinal))
            {
                // Two different valid anchors for one sequence: history was rewritten or the chain forked.
                return Invalid;
            }

            window.Add(anchor);
        }

        if (window.Count == 0)
        {
            return skipped > 0 ? Invalid : null;
        }

        return HasMissingLink(window) ? Invalid : window[0];
    }

    /// <summary>Number of times the whole directory was listed; a load that finds the directory unchanged does not list it again.</summary>
    internal int DirectoryListings => Volatile.Read(ref _directoryListings);

    /// <summary>
    /// The newest <see cref="LoadWindow"/> anchor files, newest first. File names start with the zero padded sequence, so the ordinal
    /// order is the chain order. The directory only grows, so listing all of it on every commit would slow every audited write: a listing
    /// is reused while the directory's last-write time is unchanged and the listing was itself made more than <see cref="StampSettleTime"/>
    /// after that time value was first seen, so a later change that shares the timestamp (coarse granularity, a file server with another
    /// clock) cannot be missed. Only the local monotonic clock is used for that comparison, never the file server's clock.
    /// Any file created, planted or removed changes the time; a cached file that is gone forces a new listing.
    /// </summary>
    private string[] NewestAnchorFiles()
    {
        var stamp = Directory.GetLastWriteTimeUtc(_directory);
        var now = Stopwatch.GetTimestamp();
        lock (_listLock)
        {
            if (stamp != _seenStamp)
            {
                _seenStamp = stamp;
                _stampFirstSeen = now;
                _cachedNewest = null;
            }

            if (_cachedNewest is not null
                && Stopwatch.GetElapsedTime(_stampFirstSeen, _cachedListedAt) > StampSettleTime
                && _cachedNewest.All(File.Exists))
            {
                return _cachedNewest;
            }

            var newest = new List<string>(LoadWindow + 1);
            foreach (var file in Directory.EnumerateFiles(_directory, "anchor-*.json"))
            {
                var at = newest.Count;
                while (at > 0 && string.CompareOrdinal(file, newest[at - 1]) > 0)
                {
                    at--;
                }

                if (at < LoadWindow)
                {
                    newest.Insert(at, file);
                    if (newest.Count > LoadWindow)
                    {
                        newest.RemoveAt(LoadWindow);
                    }
                }
            }

            Interlocked.Increment(ref _directoryListings);
            _cachedNewest = [.. newest];
            _cachedListedAt = now;
            return _cachedNewest;
        }
    }

    private void DropListingCache()
    {
        lock (_listLock)
        {
            _cachedNewest = null;
            _seenStamp = default;
        }
    }

    /// <summary>
    /// #2011: every anchor names the sequence of the anchor it followed (<see cref="AuditChainAnchor.PreviousSequence"/>,
    /// covered by the HMAC). A linked anchor whose predecessor lies inside the loaded window but has no file reveals a removed span;
    /// anchors of one group-commit batch legitimately jump by more than one sequence. Anchors written before the link existed carry none
    /// and are not checked.
    /// </summary>
    private bool HasMissingLink(List<AuditChainAnchor> window)
    {
        var oldest = window[^1].Sequence;
        foreach (var anchor in window)
        {
            if (anchor.PreviousSequence is not { } previous || previous < oldest)
            {
                continue;
            }

            if (previous >= anchor.Sequence || !window.Exists(a => a.Sequence == previous))
            {
                _logger?.LogCritical("CRITICAL: WORM audit anchor {Sequence} follows anchor {Previous}, which is missing. Possible deleted span.", anchor.Sequence, previous);
                return true;
            }
        }

        return false;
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
        // The externally signed copy of an anchor (coalesced signature, same sequence and time) gets its own file that sorts after the
        // HMAC copy, so it is never lost to the create-new rule and the newest-first load prefers it.
        var suffix = string.IsNullOrEmpty(anchor.ExternalSignature) ? ".json" : ".signed.json";
        var name = string.Create(CultureInfo.InvariantCulture, $"anchor-{anchor.Sequence:D20}-{anchor.UpdatedAt.UtcTicks:D20}{suffix}");
        var path = Path.Combine(_directory, name);
        DropListingCache();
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
        if (!AuditPurgeCheckpointRules.ShouldStore(LoadPurgeCheckpoint(), checkpoint))
        {
            return;
        }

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
