namespace Autheris.Application.Audit;

/// <summary>
/// Provides access to the cryptographic HMAC key used for audit chain and purge checkpoint signing.
/// </summary>
public interface IAuditPurgeKeyProvider
{
    /// <summary>The active audit HMAC key: it hashes new entries and signs new purge checkpoints.</summary>
    byte[]? GetAuditHmacKey();

    /// <summary>The key of entries written without a key id (before key ids were configured); the active key when no legacy key is set.</summary>
    byte[]? GetLegacyAuditHmacKey() => GetAuditHmacKey();
}
