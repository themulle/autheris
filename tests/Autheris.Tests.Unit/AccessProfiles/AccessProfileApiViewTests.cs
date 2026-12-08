namespace Autheris.Tests.Unit.AccessProfiles;

using System;
using Autheris.Api.Endpoints;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>Issue #1703: the profile API reports the clamped expiry of a profile under the host's individual grant limits.</summary>
public sealed class AccessProfileApiViewTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void GetProfiles_ReportEffectiveValidTo_ClampedByTheHostLimits()
    {
        // Issue #1703: EffectiveValidTo became a method taking the host limits; the profile API keeps reporting it (clamped).
        var limits = IndividualGrantLimits.Create(regular: null, unmasked: TimeSpan.FromDays(5));
        var profile = new AccessProfile
        {
            ProfileId = "prof-clamped",
            Name = "Clamped",
            TenantId = new TenantId("liebherr"),
            MaskingMode = MaskingPolicyMode.Unmasked,
            TargetTables = ["tem.*"],
            CreatedAt = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30)
        };
        var expected = profile.EffectiveValidTo(limits);
        expected.ShouldNotBe(profile.ValidTo, "the unmasked limit clamps the legacy profile");

        var view = GovernanceEndpoints.ProfileView(profile, limits, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));

        view["profileId"]!.GetValue<string>().ShouldBe("prof-clamped");
        view["effectiveValidTo"]!.GetValue<DateTimeOffset>().ShouldBe(expected!.Value);
    }
}
