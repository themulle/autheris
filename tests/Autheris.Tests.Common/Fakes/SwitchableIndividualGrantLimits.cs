using Autheris.Domain.Model;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// Test-owned <see cref="IIndividualGrantLimits"/> whose limits a single test can switch (no limits by default). It is an instance
/// handed to the component under test, never process-global state, so tests stay independent (#1703).
/// </summary>
public sealed class SwitchableIndividualGrantLimits : IIndividualGrantLimits
{
    public IIndividualGrantLimits Inner { get; set; } = IndividualGrantLimits.Unbounded;

    public TimeSpan? RegularMax => Inner.RegularMax;

    public TimeSpan? UnmaskedMax => Inner.UnmaskedMax;

    public DateTimeOffset EffectiveConsentValidTo(GranteeType granteeType, DateTimeOffset validFrom, DateTimeOffset validTo, ConsentEffect effect = ConsentEffect.Allow) =>
        Inner.EffectiveConsentValidTo(granteeType, validFrom, validTo, effect);

    public DateTimeOffset? EffectiveProfileValidTo(MaskingPolicyMode mode, DateTimeOffset createdAt, DateTimeOffset? validTo) =>
        Inner.EffectiveProfileValidTo(mode, createdAt, validTo);
}
