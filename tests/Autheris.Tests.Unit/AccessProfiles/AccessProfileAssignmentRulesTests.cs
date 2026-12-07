using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.AccessProfiles;

/// <summary>WP-SC-03 / SEC-SC-04 / SEC-SC-20: the matrix of the assignment rules (write validation, read-time effectiveness, precedence).</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileAssignmentRulesTests
{
    // The host-owned limits under test; every test starts unlimited and sets its own (no process-global state, #1703).
    private IIndividualGrantLimits _limits = IndividualGrantLimits.Unbounded;

    private static readonly DateTimeOffset Now = new(2026, 10, 16, 12, 0, 0, TimeSpan.Zero);
    private static readonly TenantId Tenant = new("tenant-a");

    private static AccessProfile Profile(MaskingPolicyMode mode, string id = "p1") => new()
    {
        ProfileId = id, Name = id, TenantId = Tenant, MaskingMode = mode, TargetTables = ["*.*"], CreatedAt = Now.AddDays(-400)
    };

    private static AccessProfileAssignment User(string subject = "alice", int? days = 10, string? created = "req", string? approved = "app", string? why = "need") => new()
    {
        Subject = subject, SubjectType = AccessProfileSubjectType.User, AssignedAt = Now,
        ExpiresAt = days is { } d ? Now.AddDays(d) : null, CreatedBy = created, ApprovedBy = approved, Justification = why
    };

    private static void Rejected(Action act, string code) =>
        Should.Throw<AccessProfileAssignmentRejectedException>(act).Code.ShouldBe(code);

    [Fact]
    public void IndividualGrant_WithoutExpiry_IsRejected_ForEveryMode()
    {
        foreach (var mode in Enum.GetValues<MaskingPolicyMode>())
        {
            Rejected(() => AccessProfileAssignmentRules.ValidateForAssignment(Profile(mode), User(days: null), Now, _limits), AccessProfileAssignmentRules.RequiresExpiry);
        }
    }

    [Fact]
    public void Assignment_WithExpiryInThePast_IsRejected() =>
        Rejected(() => AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Default), User(days: -1), Now, _limits), AccessProfileAssignmentRules.ExpiryInThePast);

    [Fact]
    public void IndividualGrant_WithoutConfiguredLimit_IsNotCappedByACompiledInCeiling()
    {
        foreach (var mode in Enum.GetValues<MaskingPolicyMode>())
        {
            AccessProfileAssignmentRules.ValidateForAssignment(Profile(mode), User(days: 3 * 365), Now, _limits);
        }
    }

    [Fact]
    public void RegularIndividualGrant_IsLimitedToTheConfiguredLimit()
    {
        _limits = IndividualGrantLimits.Create(TimeSpan.FromDays(180), null);
        AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Strict), User(days: 180), Now, _limits);
        Rejected(() => AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Strict), User(days: 181), Now, _limits), AccessProfileAssignmentRules.TooLong);
    }

    [Theory]
    [InlineData(null, "app", "need")]
    [InlineData("req", null, "need")]
    [InlineData("req", "req", "need")]
    [InlineData("REQ", "req", "need")]
    [InlineData("req", "alice", "need")]
    [InlineData("alice", "app", "need")]
    [InlineData("req", "app", null)]
    [InlineData("req", "app", " ")]
    public void IndividualUnmasked_WithoutFourEyes_IsRejected(string? created, string? approved, string? why) =>
        Rejected(() => AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Unmasked), User(created: created, approved: approved, why: why), Now, _limits),
            AccessProfileAssignmentRules.ApprovalRequired);

    [Fact]
    public void IndividualUnmasked_IsLimitedToTheConfiguredLimit()
    {
        _limits = IndividualGrantLimits.Create(null, TimeSpan.FromDays(30));
        AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Unmasked), User(days: 30), Now, _limits);
        Rejected(() => AccessProfileAssignmentRules.ValidateForAssignment(Profile(MaskingPolicyMode.Unmasked), User(days: 31), Now, _limits), AccessProfileAssignmentRules.TooLong);
    }

    [Fact]
    public void UnmaskedGroupMapping_CanBeStoredPending_ButIsNotEffectiveUntilApprovedByASecondAdmin()
    {
        var profile = Profile(MaskingPolicyMode.Unmasked);
        var pending = new AccessProfileAssignment { Subject = "AUT-Unmask", SubjectType = AccessProfileSubjectType.Group, AssignedAt = Now, CreatedBy = "adm1" };
        AccessProfileAssignmentRules.ValidateForAssignment(profile, pending, Now, _limits);

        AccessProfileAssignmentRules.IsEffective(profile, pending, Now, _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, pending with { ApprovedBy = "adm1" }, Now, _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, pending with { ApprovedBy = null, CreatedBy = null }, Now, _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, pending with { ApprovedBy = "adm2", ApprovedAt = Now }, Now, _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(profile, pending with { SubjectType = AccessProfileSubjectType.Role, ApprovedBy = "adm2", ApprovedAt = Now }, Now, _limits).ShouldBeTrue();
    }

    [Fact]
    public void DefaultAndStrictGroupMappings_AreEffective_WithoutApproval()
    {
        var mapping = new AccessProfileAssignment { Subject = "G", SubjectType = AccessProfileSubjectType.Group, AssignedAt = Now };

        AccessProfileAssignmentRules.IsEffective(Profile(MaskingPolicyMode.Strict), mapping, Now, _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(Profile(MaskingPolicyMode.Default), mapping, Now, _limits).ShouldBeTrue();
    }

    [Fact]
    public void IndividualUnmasked_IsEffectiveOnlyWithFourEyesAndExplicitExpiry()
    {
        var profile = Profile(MaskingPolicyMode.Unmasked);

        AccessProfileAssignmentRules.IsEffective(profile, User(), Now.AddDays(1), _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(profile, User(), Now.AddDays(10), _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, User(approved: null), Now.AddDays(1), _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, User(days: null), Now.AddDays(1), _limits).ShouldBeFalse();
    }

    [Fact]
    public void LegacyIndividualAssignmentWithoutExpiry_IsClampedAndInactiveAfterTheClamp()
    {
        _limits = IndividualGrantLimits.Create(TimeSpan.FromDays(180), null);
        var regular = Profile(MaskingPolicyMode.Default);
        var legacy = User(days: null, created: null, approved: null, why: null);

        AccessProfileAssignmentRules.EffectiveExpiry(regular, legacy, _limits).ShouldBe(Now.AddDays(180));
        AccessProfileAssignmentRules.IsEffective(regular, legacy, Now.AddDays(179), _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(regular, legacy, Now.AddDays(181), _limits).ShouldBeFalse();
    }

    [Fact]
    public void LegacyIndividualAssignmentOverTheLimit_IsClampedToTheMaximum()
    {
        _limits = IndividualGrantLimits.Create(null, TimeSpan.FromDays(30));
        var unmasked = Profile(MaskingPolicyMode.Unmasked);
        var longGrant = User(days: 300);

        AccessProfileAssignmentRules.EffectiveExpiry(unmasked, longGrant, _limits).ShouldBe(Now.AddDays(30));
        AccessProfileAssignmentRules.IsEffective(unmasked, longGrant, Now.AddDays(31), _limits).ShouldBeFalse();
    }

    [Fact]
    public void ProfileValidTo_StillEndsEveryAssignment()
    {
        var profile = new AccessProfile { ProfileId = "p", Name = "p", TenantId = Tenant, ValidTo = Now.AddDays(1), MaskingMode = MaskingPolicyMode.Default };

        AccessProfileAssignmentRules.IsEffective(profile, User(), Now.AddDays(2), _limits).ShouldBeFalse();
    }

    [Fact]
    public void Approver_CannotBeTheGrantee_NorTheRequesterOnFourEyesCases()
    {
        var unmasked = Profile(MaskingPolicyMode.Unmasked);
        var assignment = User(created: "req");

        Rejected(() => AccessProfileAssignmentRules.ValidateApprover(unmasked, assignment, "ALICE"), AccessProfileAssignmentRules.SelfRenewal);
        Rejected(() => AccessProfileAssignmentRules.ValidateApprover(unmasked, assignment, "Req"), AccessProfileAssignmentRules.SameApprover);
        AccessProfileAssignmentRules.ValidateApprover(unmasked, assignment, "owner");
        AccessProfileAssignmentRules.ValidateApprover(Profile(MaskingPolicyMode.Default), assignment, "req");
    }

    [Fact]
    public void Precedence_IsStrictThenDefaultThenUnmasked_WithOrdinalTieBreak()
    {
        var ordered = AccessProfileAssignmentRules.Order([
            Profile(MaskingPolicyMode.Unmasked, "a"), Profile(MaskingPolicyMode.Default, "z"), Profile(MaskingPolicyMode.Strict, "m"),
            Profile(MaskingPolicyMode.Default, "b"), Profile(MaskingPolicyMode.Strict, "B")]);

        ordered.Select(p => p.ProfileId).ShouldBe(["B", "m", "b", "z", "a"]);
    }

    [Fact]
    public void Precedence_IsIndependentOfInputOrder()
    {
        var profiles = new[] { Profile(MaskingPolicyMode.Unmasked, "u"), Profile(MaskingPolicyMode.Strict, "s"), Profile(MaskingPolicyMode.Default, "d") };

        var forward = AccessProfileAssignmentRules.Order(profiles).Select(p => p.ProfileId).ToArray();
        var backward = AccessProfileAssignmentRules.Order(profiles.Reverse()).Select(p => p.ProfileId).ToArray();

        forward.ShouldBe(backward);
        forward.ShouldBe(["s", "d", "u"]);
    }

    [Fact]
    public void ProfileClamp_AppliesToLegacyProfilesOnly_AssignmentBackedProfilesAreBoundedPerAssignment()
    {
        _limits = IndividualGrantLimits.Create(null, TimeSpan.FromDays(30));
        var legacy = Profile(MaskingPolicyMode.Unmasked);
        legacy.IsActive(Now, _limits).ShouldBeFalse(); // created 400 days ago, no assignments: clamped to 30 days

        var backed = Profile(MaskingPolicyMode.Unmasked);
        backed.Assignments.Add(new AccessProfileAssignment
        {
            Subject = "analysts", SubjectType = AccessProfileSubjectType.Group, AssignedAt = Now.AddDays(-1), CreatedBy = "req", ApprovedBy = "app", ApprovedAt = Now.AddDays(-1)
        });
        backed.IsActive(Now, _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(backed, backed.Assignments[0], Now, _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(backed, backed.Assignments[0] with { ApprovedBy = null }, Now, _limits).ShouldBeFalse();
    }

    [Fact]
    public void SEC_SC_04_UnmaskedMapping_LapsesAfter90DaysWithoutRecertification_AndNeedsAnApprovalTime()
    {
        var profile = Profile(MaskingPolicyMode.Unmasked);
        var mapping = new AccessProfileAssignment
        {
            Subject = "AUT-Unmask", SubjectType = AccessProfileSubjectType.Group, AssignedAt = Now.AddDays(-100), CreatedBy = "adm1", ApprovedBy = "adm2", ApprovedAt = Now.AddDays(-89)
        };

        AccessProfileAssignmentRules.IsEffective(profile, mapping, Now, _limits).ShouldBeTrue();
        AccessProfileAssignmentRules.IsEffective(profile, mapping with { ApprovedAt = Now.AddDays(-91) }, Now, _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, mapping with { ApprovedAt = null }, Now, _limits).ShouldBeFalse();
        AccessProfileAssignmentRules.EffectiveUntil(profile, mapping, _limits).ShouldBe(Now.AddDays(1));
    }

    [Fact]
    public void SEC_SC_04_CachedProfile_StaysActiveWhileAnyAssignmentIsEffective()
    {
        var profile = Profile(MaskingPolicyMode.Strict);
        profile.Assignments.Add(new AccessProfileAssignment { Subject = "u1", AssignedAt = Now, ExpiresAt = Now.AddDays(1) });
        profile.Assignments.Add(new AccessProfileAssignment { Subject = "u2", AssignedAt = Now, ExpiresAt = Now.AddDays(10) });

        profile.IsActive(Now.AddDays(5), _limits).ShouldBeTrue();
        profile.IsActive(Now.AddDays(11), _limits).ShouldBeFalse();
    }
}
