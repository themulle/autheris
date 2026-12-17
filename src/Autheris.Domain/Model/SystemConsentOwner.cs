namespace Autheris.Domain.Model;

/// <summary>
/// The owner of consents that a system actor lists and revokes without a data-owner check: the origin request of an external workflow
/// grant (<see cref="OriginRequest"/>), or a sync grant source whose consents carry no request id (<see cref="OpenMetadataSync"/>).
/// Only these two forms exist; the default value owns nothing and is refused by the repository (fail closed).
/// </summary>
public readonly record struct SystemConsentOwner
{
    private SystemConsentOwner(Guid? consentRequestId, ConsentGrantSource? syncSource)
    {
        ConsentRequestId = consentRequestId;
        SyncSource = syncSource;
    }

    /// <summary>Legacy: the consents created by the removed OpenMetadata sync (grant source <see cref="ConsentGrantSource.OpenMetadataSync"/>). Read-only; nothing creates them any more.</summary>
    public static SystemConsentOwner OpenMetadataSync { get; } = new(null, ConsentGrantSource.OpenMetadataSync);

    /// <summary>The origin request the owned consents carry, or null for a sync owner.</summary>
    public Guid? ConsentRequestId { get; }

    /// <summary>The sync grant source of the owned consents, or null for an origin request owner.</summary>
    public ConsentGrantSource? SyncSource { get; }

    /// <summary>False for the default value, which owns no consent.</summary>
    public bool IsDefined => ConsentRequestId.HasValue != SyncSource.HasValue;

    /// <summary>Throws for the default value, which owns no consent: a system read or revocation with it is refused before any SQL runs.</summary>
    public void EnsureDefined()
    {
        if (!IsDefined)
        {
            throw new ArgumentException("A system consent owner is required.", "owner");
        }
    }

    /// <summary>The consents activated from <paramref name="consentRequestId"/>.</summary>
    public static SystemConsentOwner OriginRequest(Guid consentRequestId) =>
        consentRequestId == Guid.Empty
            ? throw new ArgumentException("An origin request owner needs a request id.", nameof(consentRequestId))
            : new SystemConsentOwner(consentRequestId, null);

    /// <summary>True when <paramref name="consent"/> belongs to this owner (the same rule the repository applies in SQL).</summary>
    public bool Owns(Consent consent)
    {
        ArgumentNullException.ThrowIfNull(consent);
        return SyncSource is { } source
            ? consent.GrantSource == source && !consent.ConsentRequestId.HasValue
            : ConsentRequestId.HasValue && consent.ConsentRequestId == ConsentRequestId;
    }
}
