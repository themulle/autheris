namespace Autheris.Domain.Model;

using System;

/// <summary>
/// Read-time clamp of individual grants. The effective expiry of an individual grant is <c>min(ValidTo, ValidFrom + max)</c>
/// for every operator-configured limit; nothing is rewritten in storage. Service principals follow the same limits as users.
/// Group and role grants are standing and never clamped. The limits are host-owned (injected <see cref="IIndividualGrantLimits"/>), never process-global.
/// </summary>
public static class IndividualGrantLimits
{
    /// <summary>No operator limits: nothing is clamped. Immutable; the active limits of a host are its <see cref="IIndividualGrantLimits"/> service.</summary>
    public static IIndividualGrantLimits Unbounded { get; } = new ConfiguredLimits(null, null);

    /// <summary>Immutable limits (<c>null</c> = none); a non-positive value fails closed to one day.</summary>
    public static IIndividualGrantLimits Create(TimeSpan? regular, TimeSpan? unmasked) => new ConfiguredLimits(regular, unmasked);

    /// <summary>Normalizes a configured limit: <c>null</c> stays unlimited, a non-positive value fails closed to one day.</summary>
    public static TimeSpan? Normalize(TimeSpan? configured) =>
        configured is { } v && v <= TimeSpan.Zero ? TimeSpan.FromDays(1) : configured;

    /// <summary>Shared clamp arithmetic of every provider.</summary>
    public static DateTimeOffset ClampConsent(TimeSpan? regular, GranteeType granteeType, DateTimeOffset validFrom, DateTimeOffset validTo, ConsentEffect effect)
    {
        if (effect == ConsentEffect.Deny || validFrom == default)
        {
            return validTo;
        }

        var max = granteeType is GranteeType.User or GranteeType.ServicePrincipal ? regular : null;
        if (max is null)
        {
            return validTo;
        }

        var cap = GrantTimeMath.AddSaturating(validFrom, max.Value);
        return validTo < cap ? validTo : cap;
    }

    /// <summary>Shared clamp arithmetic of every provider for access profiles.</summary>
    public static DateTimeOffset? ClampProfile(TimeSpan? unmasked, MaskingPolicyMode mode, DateTimeOffset createdAt, DateTimeOffset? validTo)
    {
        if (mode != MaskingPolicyMode.Unmasked || createdAt == default || unmasked is null)
        {
            return validTo;
        }

        var cap = GrantTimeMath.AddSaturating(createdAt, unmasked.Value);
        return validTo is { } v && v < cap ? v : cap;
    }

    private sealed class ConfiguredLimits(TimeSpan? regular, TimeSpan? unmasked) : IIndividualGrantLimits
    {
        public TimeSpan? RegularMax { get; } = Normalize(regular);
        public TimeSpan? UnmaskedMax { get; } = Normalize(unmasked);

        public DateTimeOffset EffectiveConsentValidTo(GranteeType granteeType, DateTimeOffset validFrom, DateTimeOffset validTo, ConsentEffect effect = ConsentEffect.Allow) =>
            ClampConsent(RegularMax, granteeType, validFrom, validTo, effect);

        public DateTimeOffset? EffectiveProfileValidTo(MaskingPolicyMode mode, DateTimeOffset createdAt, DateTimeOffset? validTo) =>
            ClampProfile(UnmaskedMax, mode, createdAt, validTo);
    }
}
