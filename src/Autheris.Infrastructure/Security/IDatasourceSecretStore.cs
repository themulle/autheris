namespace Autheris.Infrastructure.Security;

/// <summary>
/// One persisted, encrypted datasource secret. The ciphertext layout is <c>nonce[12] | tag[16] | ciphertext</c>. #1936: a replaced value
/// keeps its predecessor (<paramref name="PreviousCiphertext"/> under <paramref name="PreviousKekId"/>) until
/// <paramref name="PreviousExpiresAt"/>, so it can be rolled back; the reference itself never changes.
/// </summary>
public sealed record DatasourceSecretRecord(
    string SecretRef,
    string Domain,
    string KekId,
    byte[] Ciphertext,
    DateTimeOffset CreatedAt,
    byte[]? PreviousCiphertext = null,
    string? PreviousKekId = null,
    DateTimeOffset? PreviousExpiresAt = null)
{
    /// <summary>True when a previous version is retained and not yet expired at <paramref name="now"/>.</summary>
    public bool HasPreviousAt(DateTimeOffset now) =>
        PreviousCiphertext is { Length: > 0 } && PreviousKekId is not null && PreviousExpiresAt is { } expires && expires > now;
}

/// <summary>
/// Persistence port for server-managed datasource secrets. Rows hold ciphertext only. The store is synchronous on purpose:
/// the secret provider contract is synchronous and the implementation performs real blocking ADO.NET I/O with a short command timeout.
/// </summary>
public interface IDatasourceSecretStore
{
    /// <summary>Returns the row for the normalized reference, or null when the store definitely holds no such row. Any failure throws.</summary>
    DatasourceSecretRecord? Find(string normalizedRef);

    /// <summary>Atomic insert-if-absent. Returns false when a row for the reference already exists (the row is never replaced).</summary>
    bool TryInsert(DatasourceSecretRecord record);

    /// <summary>
    /// Atomic compare-and-replace (#1935, #1936). Replaces the row of <c>record.SecretRef</c> (value, key id and the previous-version
    /// columns) only while its ciphertext still equals <paramref name="expectedCiphertext"/>: every write uses a fresh nonce, so the
    /// ciphertext changes with every write. Returns false when the row is missing or was changed meanwhile.
    /// </summary>
    bool TryReplace(DatasourceSecretRecord record, byte[] expectedCiphertext);

    /// <summary>
    /// #1936: at most <paramref name="limit"/> rows whose value or retained previous version is not encrypted under
    /// <paramref name="primaryKekId"/> (input of the online re-encryption after a key rotation), in reference order after
    /// <paramref name="afterRef"/> (keyset paging; the empty string starts at the beginning).
    /// </summary>
    IReadOnlyList<DatasourceSecretRecord> ListNotUnderKey(string primaryKekId, string afterRef, int limit);

    /// <summary>#1936: drops every retained previous version that expired at <paramref name="now"/>; returns the number of rows changed.</summary>
    int PurgeExpiredPrevious(DateTimeOffset now);
}
