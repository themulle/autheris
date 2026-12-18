namespace Autheris.Infrastructure.Security;

/// <summary>One persisted, encrypted datasource secret. The ciphertext layout is <c>nonce[12] | tag[16] | ciphertext</c>.</summary>
public sealed record DatasourceSecretRecord(string SecretRef, string Domain, string KekId, byte[] Ciphertext, DateTimeOffset CreatedAt);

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
    /// #1935: atomic compare-and-replace. Replaces the row of <c>record.SecretRef</c> only while its ciphertext still equals
    /// <paramref name="expectedCiphertext"/> (optimistic concurrency: every write uses a fresh nonce, so the ciphertext changes with every
    /// write). Returns false when the row is missing or was changed meanwhile. Only the plugin secret writer calls it; other datasource
    /// secrets stay write-once. #1936 may generalize it (for example with a version column).
    /// </summary>
    bool TryReplace(DatasourceSecretRecord record, byte[] expectedCiphertext);
}
