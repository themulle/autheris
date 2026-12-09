using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.AccessProfiles;

/// <summary>The decision state of an assignment: a rejected assignment never grants anything and a status never replaces the approver checks.</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileAssignmentStatusTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static AccessProfile Profile(MaskingPolicyMode mode) => new()
    {
        ProfileId = "p1",
        Name = "p1",
        TenantId = new TenantId("tenant-a"),
        MaskingMode = mode,
        TargetTables = ["sales.orders"]
    };

    private static AccessProfileAssignment Assignment(
        AccessProfileAssignmentStatus status, AccessProfileSubjectType type = AccessProfileSubjectType.Group, string? approvedBy = "adm2") => new()
    {
        Subject = "grp",
        SubjectType = type,
        Status = status,
        CreatedBy = "adm1",
        ApprovedBy = approvedBy,
        ApprovedAt = approvedBy is null ? null : Now.AddMinutes(-5),
        AssignedAt = Now.AddMinutes(-10),
        ExpiresAt = Now.AddDays(5),
        Justification = "needed"
    };

    [Theory]
    [InlineData(MaskingPolicyMode.Strict)]
    [InlineData(MaskingPolicyMode.Default)]
    [InlineData(MaskingPolicyMode.Unmasked)]
    public void IsEffective_Rejected_IsNeverEffective(MaskingPolicyMode mode)
    {
        var profile = Profile(mode);

        AccessProfileAssignmentRules.IsEffective(profile, Assignment(AccessProfileAssignmentStatus.Rejected, approvedBy: null), Now, IndividualGrantLimits.Unbounded).ShouldBeFalse();
        // even a leftover approver does not revive a rejected row
        AccessProfileAssignmentRules.IsEffective(profile, Assignment(AccessProfileAssignmentStatus.Rejected, approvedBy: "adm2"), Now, IndividualGrantLimits.Unbounded).ShouldBeFalse();
    }

    [Fact]
    public void IsEffective_ApprovedStatusWithoutApprover_Unmasked_NotEffective()
    {
        var profile = Profile(MaskingPolicyMode.Unmasked);

        AccessProfileAssignmentRules.IsEffective(profile, Assignment(AccessProfileAssignmentStatus.Approved, approvedBy: null), Now, IndividualGrantLimits.Unbounded).ShouldBeFalse();
        AccessProfileAssignmentRules.IsEffective(profile, Assignment(AccessProfileAssignmentStatus.Approved, AccessProfileSubjectType.User, approvedBy: null), Now, IndividualGrantLimits.Unbounded).ShouldBeFalse();
    }

    [Fact]
    public void IsEffective_PendingUnmasked_NotEffective()
    {
        var profile = Profile(MaskingPolicyMode.Unmasked);

        AccessProfileAssignmentRules.IsEffective(profile, Assignment(AccessProfileAssignmentStatus.Pending, approvedBy: null), Now, IndividualGrantLimits.Unbounded).ShouldBeFalse();
    }

    [Fact]
    public void IsEffective_ApprovedUnmaskedMapping_WithSeparateApprover_IsEffective() =>
        AccessProfileAssignmentRules.IsEffective(Profile(MaskingPolicyMode.Unmasked), Assignment(AccessProfileAssignmentStatus.Approved), Now, IndividualGrantLimits.Unbounded).ShouldBeTrue();

    [Theory]
    [InlineData(MaskingPolicyMode.Strict, false)]
    [InlineData(MaskingPolicyMode.Default, false)]
    [InlineData(MaskingPolicyMode.Unmasked, true)]
    public void NeedsApproval_OnlyUnmasked(MaskingPolicyMode mode, bool expected) =>
        AccessProfileAssignmentRules.NeedsApproval(Profile(mode)).ShouldBe(expected);
}
