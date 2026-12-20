using System.Collections.Concurrent;
using System.Security.Cryptography;
using Autheris.Application.Security;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Security;

/// <summary>#1936: result of one maintenance pass over the stored datasource secrets (counts only, never references or values).</summary>
/// <param name="Reencrypted">Rows moved to the primary key.</param>
/// <param name="Unreadable">Rows under a key that is neither the primary, the secondary nor the previous one (left untouched, fail closed).</param>
/// <param name="Purged">Expired previous versions dropped.</param>
/// <param name="Complete">True when every row is under <paramref name="TargetKekId"/>: nothing is left under another key.</param>
/// <param name="Deferred">#2011 M-5: rows left under the staged secondary key, which are never moved.</param>
/// <param name="TargetKekId">#2011 M-5: id of the primary key the pass moved rows to; null when the pass was skipped.</param>
public sealed record DatasourceSecretMaintenanceResult(int Reencrypted, int Unreadable, int Purged, bool Complete, int Deferred = 0, string? TargetKekId = null)
{
    public static DatasourceSecretMaintenanceResult Skipped { get; } = new(0, 0, 0, true);
}

/// <summary>#1936: the online re-encryption after a key rotation and the purge of expired previous versions.</summary>
public interface IDatasourceSecretMaintenance
{
    DatasourceSecretMaintenanceResult RunMaintenance(int batchSize, CancellationToken ct);
}

/// <summary>
/// #1936: in-place replacement and rollback of every stored datasource secret, cache invalidation hooks and key rotation maintenance.
/// Replacement is a compare-and-replace on the ciphertext; the replaced value is retained (encrypted) for
/// <see cref="IManagedSecretStore.PreviousVersionRetention"/>. The generic <see cref="SetSecret"/> stays create-only.
/// </summary>
public sealed partial class DefaultEnvironmentSecretProvider : IManagedSecretStore, ISecretChangeListener, IDatasourceSecretMaintenance
{
    private const int MaxMaintenanceBatches = 100;

    private readonly ConcurrentDictionary<string, (byte[] Value, string ETag, DateTimeOffset ExpiresAt)> _inMemoryPrevious = new(StringComparer.Ordinal);

    public ManagedSecretMetadata Describe(string secretRef)
    {
        var canonical = RequireManagedRef(secretRef);
        if (!HasStore || UseDevelopmentFallback())
        {
            lock (_inMemoryETags)
            {
                if (!_inMemorySecrets.ContainsKey(canonical))
                {
                    return new ManagedSecretMetadata(canonical, null, false, null, null, null);
                }

                var retained = _inMemoryPrevious.TryGetValue(canonical, out var previous) && previous.ExpiresAt > _timeProvider.GetUtcNow()
                    ? previous.ExpiresAt
                    : (DateTimeOffset?)null;
                return new ManagedSecretMetadata(canonical, ExtractDomain(canonical), true, InMemoryETag(canonical), null, retained);
            }
        }

        var record = FindRecord(canonical);
        if (record is null)
        {
            return new ManagedSecretMetadata(canonical, null, false, null, null, null);
        }

        var now = _timeProvider.GetUtcNow();
        return new ManagedSecretMetadata(canonical, record.Domain, true, ETagOf(record.Ciphertext), record.CreatedAt, record.HasPreviousAt(now) ? record.PreviousExpiresAt : null);
    }

    public ManagedSecretWriteResult Replace(string secretRef, byte[] value, string expectedETag)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedETag);
        var canonical = RequireManagedRef(secretRef);
        if (value.Length == 0 || value.Length > MaxPlaintextBytes)
        {
            throw new ArgumentException("The secret value must be between 1 byte and 16 KiB.", nameof(value));
        }

        if (!HasStore || UseDevelopmentFallback())
        {
            return ReplaceInMemory(canonical, value, expectedETag);
        }

        return Guarded(() =>
        {
            var current = FindRecord(canonical);
            if (current is null || !string.Equals(ETagOf(current.Ciphertext), expectedETag, StringComparison.Ordinal))
            {
                return Precondition();
            }

            var cipher = Cipher;
            var kekId = cipher.KekId ?? throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
            var blob = cipher.Encrypt(canonical, value);
            var now = _timeProvider.GetUtcNow();
            var record = new DatasourceSecretRecord(
                canonical, current.Domain, kekId, blob, now, current.Ciphertext, current.KekId, now + IManagedSecretStore.PreviousVersionRetention);
            return ResolveStore().TryReplace(record, current.Ciphertext) ? Replaced(canonical, blob) : Precondition();
        });
    }

    public ManagedSecretWriteResult Rollback(string secretRef, string expectedETag)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedETag);
        var canonical = RequireManagedRef(secretRef);
        if (!HasStore || UseDevelopmentFallback())
        {
            return RollbackInMemory(canonical, expectedETag);
        }

        return Guarded(() =>
        {
            var current = FindRecord(canonical);
            if (current is null || !string.Equals(ETagOf(current.Ciphertext), expectedETag, StringComparison.Ordinal))
            {
                return Precondition();
            }

            var now = _timeProvider.GetUtcNow();
            if (!current.HasPreviousAt(now))
            {
                return new ManagedSecretWriteResult(ManagedSecretWriteStatus.NoPreviousVersion, null);
            }

            // the restored value must be readable under a configured key before it becomes current (fail closed).
            CryptographicOperations.ZeroMemory(Cipher.Decrypt(canonical, current.PreviousKekId!, current.PreviousCiphertext!));
            var record = new DatasourceSecretRecord(
                canonical, current.Domain, current.PreviousKekId!, current.PreviousCiphertext!, now,
                current.Ciphertext, current.KekId, now + IManagedSecretStore.PreviousVersionRetention);
            return ResolveStore().TryReplace(record, current.Ciphertext) ? Replaced(canonical, record.Ciphertext) : Precondition();
        });
    }

    public void OnSecretChanged(string secretRef)
    {
        if (DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out var canonical))
        {
            _datasourceCache.TryRemove(canonical, out _);
        }
    }

    public void OnAllSecretsChanged() => _datasourceCache.Clear();

    public DatasourceSecretMaintenanceResult RunMaintenance(int batchSize, CancellationToken ct)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        if (!HasStore || UseDevelopmentFallback() || Cipher.KekId is not { } primary)
        {
            return DatasourceSecretMaintenanceResult.Skipped;
        }

        var store = ResolveStore();
        int purged;
        try
        {
            purged = store.PurgeExpiredPrevious(_timeProvider.GetUtcNow());
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        int reencrypted = 0, unreadable = 0, deferred = 0;
        var after = string.Empty;
        var exhausted = false;
        for (var batch = 0; batch < MaxMaintenanceBatches && !exhausted; batch++)
        {
            ct.ThrowIfCancellationRequested();
            IReadOnlyList<DatasourceSecretRecord> rows;
            try
            {
                rows = store.ListNotUnderKey(primary, after, batchSize);
            }
            catch (Exception ex)
            {
                LogStoreFailure(ex);
                throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
            }

            foreach (var row in rows)
            {
                after = row.SecretRef;
                if (IsUnderSecondary(row))
                {
                    // #2011 M-5: the secondary key stages the next key. A replica that still runs with it as secondary lags behind a
                    // swap, so its rows are never moved back under this replica's primary key.
                    deferred++;
                }
                else if (TryReencrypt(store, row, primary))
                {
                    reencrypted++;
                }
                else
                {
                    unreadable++;
                }
            }

            exhausted = rows.Count < batchSize;
        }

        return new DatasourceSecretMaintenanceResult(
            reencrypted, unreadable, purged, exhausted && unreadable == 0 && deferred == 0, deferred, primary);
    }

    private bool IsUnderSecondary(DatasourceSecretRecord row) =>
        Cipher.IsSecondary(row.KekId) || (row.PreviousKekId is not null && Cipher.IsSecondary(row.PreviousKekId));

    /// <summary>Moves one row (and its retained previous version) to the primary key; false when a value cannot be decrypted.</summary>
    private bool TryReencrypt(IDatasourceSecretStore store, DatasourceSecretRecord row, string primary)
    {
        var cipher = Cipher;
        byte[]? plaintext = null;
        byte[]? previous = null;
        try
        {
            var canonical = row.SecretRef;
            var ciphertext = row.Ciphertext;
            if (!string.Equals(row.KekId, primary, StringComparison.Ordinal))
            {
                plaintext = cipher.Decrypt(canonical, row.KekId, row.Ciphertext);
                ciphertext = cipher.Encrypt(canonical, plaintext);
            }

            var previousCiphertext = row.PreviousCiphertext;
            var previousKekId = row.PreviousKekId;
            if (previousCiphertext is not null && previousKekId is not null && !string.Equals(previousKekId, primary, StringComparison.Ordinal))
            {
                previous = cipher.Decrypt(canonical, previousKekId, previousCiphertext);
                previousCiphertext = cipher.Encrypt(canonical, previous);
                previousKekId = primary;
            }

            // a concurrent write wins; the row is picked up again by the next pass when it is still under another key.
            store.TryReplace(row with { KekId = primary, Ciphertext = ciphertext, PreviousCiphertext = previousCiphertext, PreviousKekId = previousKekId }, row.Ciphertext);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            if (previous is not null)
            {
                CryptographicOperations.ZeroMemory(previous);
            }
        }
    }

    private ManagedSecretWriteResult Guarded(Func<ManagedSecretWriteResult> write)
    {
        try
        {
            return write();
        }
        catch (Exception ex) when (ex is not ArgumentException and not InvalidOperationException)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }
    }

    private ManagedSecretWriteResult Replaced(string canonical, byte[] blob)
    {
        _datasourceCache.TryRemove(canonical, out _);
        return new ManagedSecretWriteResult(ManagedSecretWriteStatus.Written, ETagOf(blob));
    }

    private static ManagedSecretWriteResult Precondition() => new(ManagedSecretWriteStatus.PreconditionFailed, null);

    private ManagedSecretWriteResult ReplaceInMemory(string canonical, byte[] value, string expectedETag)
    {
        lock (_inMemoryETags)
        {
            if (!_inMemorySecrets.TryGetValue(canonical, out var current) || !string.Equals(InMemoryETag(canonical), expectedETag, StringComparison.Ordinal))
            {
                return Precondition();
            }

            _inMemoryPrevious[canonical] = (current, expectedETag, _timeProvider.GetUtcNow() + IManagedSecretStore.PreviousVersionRetention);
            var tag = NewInMemoryETag();
            _inMemorySecrets[canonical] = (byte[])value.Clone();
            _inMemoryETags[canonical] = tag;
            return new ManagedSecretWriteResult(ManagedSecretWriteStatus.Written, tag);
        }
    }

    private ManagedSecretWriteResult RollbackInMemory(string canonical, string expectedETag)
    {
        lock (_inMemoryETags)
        {
            if (!_inMemorySecrets.TryGetValue(canonical, out var current) || !string.Equals(InMemoryETag(canonical), expectedETag, StringComparison.Ordinal))
            {
                return Precondition();
            }

            var now = _timeProvider.GetUtcNow();
            if (!_inMemoryPrevious.TryGetValue(canonical, out var previous) || previous.ExpiresAt <= now)
            {
                return new ManagedSecretWriteResult(ManagedSecretWriteStatus.NoPreviousVersion, null);
            }

            _inMemoryPrevious[canonical] = (current, expectedETag, now + IManagedSecretStore.PreviousVersionRetention);
            _inMemorySecrets[canonical] = previous.Value;
            _inMemoryETags[canonical] = previous.ETag;
            return new ManagedSecretWriteResult(ManagedSecretWriteStatus.Written, previous.ETag);
        }
    }

    /// <summary>The in-memory version of a Development secret; created on first use for values written by <see cref="SetSecret"/>.</summary>
    private string InMemoryETag(string canonical) => _inMemoryETags.GetOrAdd(canonical, static _ => NewInMemoryETag());

    private static string NewInMemoryETag() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    private static string RequireManagedRef(string secretRef)
    {
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out var canonical) || !DatasourceSecretRefPolicy.IsStoredRef(canonical))
        {
            throw new ArgumentException("The reference is not a stored datasource secret reference.", nameof(secretRef));
        }

        return canonical;
    }
}
