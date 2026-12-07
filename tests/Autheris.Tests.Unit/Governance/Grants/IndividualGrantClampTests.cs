using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Grants;

/// <summary>
/// WP-SC-16 rule 5 / SEC-SC-20: legacy permanent or over-limit individual grants are clamped at read time, never rewritten.
/// The limits are passed explicitly (host-owned <see cref="IIndividualGrantLimits"/>, #1703), so these tests share no global state.
/// </summary>
public sealed class IndividualGrantClampTests
{
    private static readonly DateTimeOffset From = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IIndividualGrantLimits None = IndividualGrantLimits.Unbounded;

    private static Consent C(GranteeType type, DateTimeOffset validTo) => new()
    {
        TenantId = Autheris.Tests.Common.TestTenants.Default,
        GranteeType = type,
        GranteeSid = type is GranteeType.User or GranteeType.ServicePrincipal ? new Sid("S-1-5-21-X") : (Sid?)null,
        ValidFrom = From,
        ValidTo = validTo
    };

    [Fact]
    public void SEC_SC_20_IndividualConsent_FarFuture_IsInactiveAfterTheClamp()
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(180), null);
        var c = C(GranteeType.User, DateTimeOffset.MaxValue);

        c.EffectiveValidTo(limits).ShouldBe(From.AddDays(180));
        c.IsActive(From.AddDays(179), limits).ShouldBeTrue();
        c.IsActive(From.AddDays(180), limits).ShouldBeFalse();
        c.IsActive(From.AddDays(400), limits).ShouldBeFalse();
        c.ValidTo.ShouldBe(DateTimeOffset.MaxValue, "nothing is rewritten");
    }

    [Theory]
    [InlineData(GranteeType.User)]
    [InlineData(GranteeType.ServicePrincipal)]
    public void SEC_SC_20_DenyConsent_IsNeverClamped_SoALegacyPermanentDenyStaysActive(GranteeType type)
    {
        var deny = new Consent
        {
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            Effect = ConsentEffect.Deny, GranteeType = type, GranteeSid = new Sid("S-1-5-21-X"),
            ValidFrom = From, ValidTo = DateTimeOffset.MaxValue
        };

        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(30), null);
        deny.EffectiveValidTo(limits).ShouldBe(DateTimeOffset.MaxValue);
        deny.IsActive(From.AddDays(400), limits).ShouldBeTrue("an expired deny would fail open");
    }

    [Fact]
    public void SEC_SC_20_LegacyPermanentDeny_StillDenies_EvenWithARoleAllow()
    {
        var table = new TableIdentifier("d", "s", "t");
        var now = DateTimeOffset.UtcNow;
        var deny = new Consent
        {
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            TableIdentifier = table, Effect = ConsentEffect.Deny, GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-X"),
            ValidFrom = now.AddDays(-400), ValidTo = now.AddYears(50)
        };
        var roleAllow = new Consent { TenantId = Autheris.Tests.Common.TestTenants.Default, TableIdentifier = table, GranteeType = GranteeType.Group, GranteeSid = new Sid("analyst"), ValidFrom = now.AddDays(-400), ValidTo = now.AddYears(1) };

        var decision = new Autheris.Application.Services.ConsentResolutionService().ResolveAccess(
            new Sid("S-1-5-21-X"), new HashSet<Sid>(), new HashSet<string> { "analyst" }, table, [deny, roleAllow]);

        decision.IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public void SEC_SC_20_GrantPolicy_DenyConsent_NeedsNoExpiryAndNoMaximum()
    {
        var policy = new Autheris.Application.Governance.Grants.GrantPolicy();
        var r = new Autheris.Application.Governance.Grants.GrantRequest(
            GranteeType.User, "S-1-5-21-X", Autheris.Application.Governance.Grants.GrantKind.ManifestPolicy, null, From, Effect: ConsentEffect.Deny);

        var d = policy.Evaluate(r);

        d.Allowed.ShouldBeTrue();
        d.MaxValidTo.ShouldBeNull();
        policy.Evaluate(r with { Effect = ConsentEffect.Allow }).Allowed.ShouldBeFalse();
    }

    [Fact]
    public void SEC_SC_20_DecisionCacheTtl_IsBoundedByTheClampedExpiry_NotByTheRawValidTo()
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(180), null);
        var now = DateTimeOffset.UtcNow;
        var clamped = new Consent
        {
            TenantId = Autheris.Tests.Common.TestTenants.Default,
            GranteeType = GranteeType.User, GranteeSid = new Sid("S-1-5-21-X"), ValidFrom = now.AddDays(-180).AddMinutes(2), ValidTo = now.AddYears(5)
        };

        var ttl = Autheris.Application.Services.ConsentResolutionService.ComputeDecisionCacheTtl(false, [clamped], now, limits);

        ttl.ShouldBeLessThanOrEqualTo(TimeSpan.FromMinutes(2));
    }

    [Fact]
    public void SEC_SC_20_IndividualConsent_WithinLimit_KeepsItsOwnExpiry()
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(180), null);
        var c = C(GranteeType.User, From.AddDays(10));
        c.EffectiveValidTo(limits).ShouldBe(From.AddDays(10));
        c.IsActive(From.AddDays(11), limits).ShouldBeFalse();
    }

    [Fact]
    public void SEC_SC_20_ServicePrincipal_ClampFollowsTheUserLimit()
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(365), null);
        var c = C(GranteeType.ServicePrincipal, DateTimeOffset.MaxValue);
        c.EffectiveValidTo(limits).ShouldBe(From.AddDays(365));
    }

    [Theory]
    [InlineData(GranteeType.Group)]
    public void SEC_SC_20_StandingGrants_AreNeverClamped(GranteeType type)
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.FromDays(30), TimeSpan.FromDays(7));
        var to = From.AddDays(1000);
        C(type, to).EffectiveValidTo(limits).ShouldBe(to);
        C(type, to).IsActive(From.AddDays(999), limits).ShouldBeTrue();
    }

    [Fact]
    public void SEC_SC_20_NoConfiguredLimit_MeansNoClamp_NoCompiledInCeiling()
    {
        None.RegularMax.ShouldBeNull();
        None.UnmaskedMax.ShouldBeNull();
        var unconfigured = new Autheris.Application.Governance.Grants.IndividualGrantLimitsService(new Autheris.Domain.Options.IndividualGrantOptions());
        unconfigured.RegularMax.ShouldBeNull();
        unconfigured.UnmaskedMax.ShouldBeNull();

        var to = From.AddYears(3);
        C(GranteeType.User, to).EffectiveValidTo(unconfigured).ShouldBe(to);
        C(GranteeType.ServicePrincipal, to).EffectiveValidTo(unconfigured).ShouldBe(to);
        C(GranteeType.User, to).IsActive(From.AddYears(2), unconfigured).ShouldBeTrue();
    }

    [Fact]
    public void SEC_SC_20_ClampMaximum_FollowsTheConfiguredLimits_AndFailsClosedOnNonPositive()
    {
        C(GranteeType.User, DateTimeOffset.MaxValue).EffectiveValidTo(IndividualGrantLimits.Create(TimeSpan.FromDays(30), TimeSpan.FromDays(7))).ShouldBe(From.AddDays(30));
        C(GranteeType.User, DateTimeOffset.MaxValue).EffectiveValidTo(IndividualGrantLimits.Create(TimeSpan.FromDays(9999), null)).ShouldBe(From.AddDays(9999));
        C(GranteeType.User, DateTimeOffset.MaxValue).EffectiveValidTo(IndividualGrantLimits.Create(TimeSpan.Zero, null)).ShouldBe(From.AddDays(1));
    }

    [Fact]
    public void SEC_SC_20_HugeConfiguredLimit_SaturatesInsteadOfOverflowing()
    {
        var limits = IndividualGrantLimits.Create(TimeSpan.MaxValue, null);

        C(GranteeType.User, DateTimeOffset.MaxValue).EffectiveValidTo(limits).ShouldBe(DateTimeOffset.MaxValue);
    }

    [Fact]
    public void SEC_SC_20_PermanentUnmaskedProfile_IsClampedToTheConfiguredLimitFromCreation()
    {
        var limits = IndividualGrantLimits.Create(null, TimeSpan.FromDays(30));
        var p = new AccessProfile { ProfileId = "p", Name = "n", TenantId = Autheris.Tests.Common.TestTenants.Default, MaskingMode = MaskingPolicyMode.Unmasked, CreatedAt = From, ValidTo = null };

        p.EffectiveValidTo(limits).ShouldBe(From.AddDays(30));
        p.IsActive(From.AddDays(29), limits).ShouldBeTrue();
        p.IsActive(From.AddDays(30), limits).ShouldBeFalse();
    }

    [Fact]
    public void SEC_SC_20_UnmaskedProfile_WithShorterExpiry_KeepsIt_AndRestrictiveProfilesAreUnaffected()
    {
        var unmasked = new AccessProfile { ProfileId = "p", Name = "n", TenantId = Autheris.Tests.Common.TestTenants.Default, MaskingMode = MaskingPolicyMode.Unmasked, CreatedAt = From, ValidTo = From.AddDays(3) };
        var limits = IndividualGrantLimits.Create(null, TimeSpan.FromDays(30));
        unmasked.EffectiveValidTo(limits).ShouldBe(From.AddDays(3));

        foreach (var mode in new[] { MaskingPolicyMode.Default, MaskingPolicyMode.Strict })
        {
            var p = new AccessProfile { ProfileId = "p", Name = "n", TenantId = Autheris.Tests.Common.TestTenants.Default, MaskingMode = mode, CreatedAt = From, ValidTo = null };
            p.EffectiveValidTo(limits).ShouldBeNull();
            p.IsActive(From.AddDays(5000), limits).ShouldBeTrue();
        }
    }

    [Fact]
    public void SEC_SC_20_IndividualGrantLimitsService_IsolatedInstance_EvaluatesWithoutGlobalState()
    {
        var customOptions = new Autheris.Domain.Options.IndividualGrantOptions
        {
            RegularMaxDays = 45,
            UnmaskedMaxDays = 15
        };

        var service = new Autheris.Application.Governance.Grants.IndividualGrantLimitsService(customOptions);

        service.RegularMax.ShouldBe(TimeSpan.FromDays(45));
        service.UnmaskedMax.ShouldBe(TimeSpan.FromDays(15));

        var consentValidTo = service.EffectiveConsentValidTo(GranteeType.User, From, DateTimeOffset.MaxValue);
        consentValidTo.ShouldBe(From.AddDays(45));

        var spValidTo = service.EffectiveConsentValidTo(GranteeType.ServicePrincipal, From, DateTimeOffset.MaxValue);
        spValidTo.ShouldBe(From.AddDays(45));

        var profileValidTo = service.EffectiveProfileValidTo(MaskingPolicyMode.Unmasked, From, null);
        profileValidTo.ShouldBe(From.AddDays(15));
    }
}
