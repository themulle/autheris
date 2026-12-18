namespace Autheris.Application.Security;

using System;

/// <summary>#1936: metadata of a stored (server-managed) datasource secret; never the value.</summary>
/// <param name="SecretRef">The canonical reference.</param>
/// <param name="Domain">The domain recorded with the stored row (null when the secret does not exist).</param>
/// <param name="Exists">Whether a value is stored.</param>
/// <param name="ETag">Opaque version of the stored value (changes with every write and every re-encryption); null when absent.</param>
/// <param name="UpdatedAt">When the current value was written.</param>
/// <param name="PreviousRetainedUntil">Until when the previous value can be restored; null when none is retained.</param>
public sealed record ManagedSecretMetadata(
    string SecretRef,
    string? Domain,
    bool Exists,
    string? ETag,
    DateTimeOffset? UpdatedAt,
    DateTimeOffset? PreviousRetainedUntil);

/// <summary>#1936: outcome of a replace or rollback.</summary>
public enum ManagedSecretWriteStatus
{
    /// <summary>The value was replaced (or the previous value restored).</summary>
    Written,

    /// <summary>The secret is missing or its version differs from the expected one.</summary>
    PreconditionFailed,

    /// <summary>Rollback requested, but no previous value is retained (never replaced, or the retention expired).</summary>
    NoPreviousVersion
}

/// <summary>#1936: result of a replace or rollback; carries the new version only.</summary>
public sealed record ManagedSecretWriteResult(ManagedSecretWriteStatus Status, string? ETag);

/// <summary>
/// #1936: in-place replacement of stored datasource secrets (registration, OpenAPI ingestion, access planning and stored plugin secrets).
/// Every change is a compare-and-replace against the expected version; the replaced value is retained for
/// <see cref="PreviousVersionRetention"/> so it can be restored, and the reference never changes. Values are write-only: nothing here
/// returns a value. Operator-mounted references (<c>_gitsync</c>, <c>_plugin</c>) are not stored and are refused.
/// </summary>
public interface IManagedSecretStore
{
    /// <summary>How long a replaced value stays restorable.</summary>
    public static readonly TimeSpan PreviousVersionRetention = TimeSpan.FromHours(24);

    /// <summary>Whether the store can be written and read in this process.</summary>
    bool IsAvailable { get; }

    /// <summary>The metadata of <paramref name="secretRef"/>, a canonical stored datasource reference.</summary>
    ManagedSecretMetadata Describe(string secretRef);

    /// <summary>Replaces the value while its version equals <paramref name="expectedETag"/>; the replaced value becomes the previous one.</summary>
    ManagedSecretWriteResult Replace(string secretRef, byte[] value, string expectedETag);

    /// <summary>Restores the retained previous value while the current version equals <paramref name="expectedETag"/> (the two swap).</summary>
    ManagedSecretWriteResult Rollback(string secretRef, string expectedETag);
}

/// <summary>#1936: the managed secret store of a host whose secret provider stores no datasource secrets: unavailable, fails closed.</summary>
public sealed class UnavailableManagedSecretStore : IManagedSecretStore
{
    public static UnavailableManagedSecretStore Instance { get; } = new();

    public bool IsAvailable => false;

    public ManagedSecretMetadata Describe(string secretRef) => throw Unavailable();

    public ManagedSecretWriteResult Replace(string secretRef, byte[] value, string expectedETag) => throw Unavailable();

    public ManagedSecretWriteResult Rollback(string secretRef, string expectedETag) => throw Unavailable();

    private static InvalidOperationException Unavailable() => new("Datasource secret storage is unavailable.");
}
