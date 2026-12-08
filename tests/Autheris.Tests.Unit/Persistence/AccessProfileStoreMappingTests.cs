using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>The masking mode of a profile is stored as its PII classification level; every read that cannot be mapped exactly resolves to the most restrictive mode.</summary>
[Trait("Category", "Security")]
public sealed class AccessProfileStoreMappingTests
{
    [Theory]
    [InlineData(MaskingPolicyMode.Strict, 0)]
    [InlineData(MaskingPolicyMode.Default, 1)]
    [InlineData(MaskingPolicyMode.Unmasked, 2)]
    public void Mapping_RoundTrips_AllDefinedModes(MaskingPolicyMode mode, short level)
    {
        AccessProfileStore.ToAccessLevel(mode).ShouldBe(level);
        AccessProfileStore.ToMaskingMode([("PII", level)]).ShouldBe(mode);
    }

    [Fact]
    public void MissingPiiRow_ResolvesStrict() => AccessProfileStore.ToMaskingMode([]).ShouldBe(MaskingPolicyMode.Strict);

    [Theory]
    [InlineData("pii")]
    [InlineData("OTHER")]
    [InlineData("")]
    public void NonPiiRow_ResolvesStrict(string code) => AccessProfileStore.ToMaskingMode([(code, 2)]).ShouldBe(MaskingPolicyMode.Strict);

    [Fact]
    public void ExtraRowBesideAPiiRow_ResolvesStrict() =>
        AccessProfileStore.ToMaskingMode([("PII", 2), ("OTHER", 2)]).ShouldBe(MaskingPolicyMode.Strict);

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    [InlineData(7)]
    public void OutOfRangeLevel_ResolvesStrict(short level) => AccessProfileStore.ToMaskingMode([("PII", level)]).ShouldBe(MaskingPolicyMode.Strict);

    [Fact]
    public void DuplicatePiiRowsWithMixedLevels_ResolvesStrict() =>
        AccessProfileStore.ToMaskingMode([("PII", 2), ("PII", 1)]).ShouldBe(MaskingPolicyMode.Strict);

    [Fact]
    public void ToAccessLevel_UndefinedMode_Throws() =>
        Should.Throw<ArgumentOutOfRangeException>(() => AccessProfileStore.ToAccessLevel((MaskingPolicyMode)7));

    [Fact]
    public void DistinctItems_KeepsFirstOccurrenceVerbatim_AndRefusesBlankOrOverlongEntries()
    {
        AccessProfileStore.DistinctItems(["b.t", "A.*", "b.t", "a.*", "A.* "]).ShouldBe(["b.t", "A.*", "a.*"]);
        Should.Throw<ArgumentException>(() => AccessProfileStore.DistinctItems(["a.b", " "]));
        var over = new string('x', 513);
        var ex = Should.Throw<ArgumentException>(() => AccessProfileStore.DistinctItems([over]));
        ex.Message.ShouldNotContain("xxxx");
        AccessProfileStore.DistinctItems([new string('x', 512)]).Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("PENDING", AccessProfileAssignmentStatus.Pending)]
    [InlineData("APPROVED", AccessProfileAssignmentStatus.Approved)]
    [InlineData("REJECTED", AccessProfileAssignmentStatus.Rejected)]
    public void Status_RoundTrips(string wire, AccessProfileAssignmentStatus status)
    {
        AccessProfileStore.ParseStatus(wire).ShouldBe(status);
        AccessProfileStore.StatusToWire(status).ShouldBe(wire);
    }

    [Theory]
    [InlineData("")]
    [InlineData("approved")]
    [InlineData("2")]
    [InlineData("DELETED")]
    public void ReadAssignment_UnknownStatus_Throws(string wire) =>
        Should.Throw<InvalidDataException>(() => AccessProfileStore.ParseStatus(wire));

    [Theory]
    [InlineData(MaskingPolicyMode.Strict)]
    [InlineData(MaskingPolicyMode.Default)]
    public void ToProfile_PendingOnNonUnmasked_ReadsApproved_NeverSetsApprover(MaskingPolicyMode mode)
    {
        var profile = new AccessProfile { ProfileId = "p", Name = "p", TenantId = new Autheris.Domain.Common.TenantId("t"), MaskingMode = mode };
        var pending = new AccessProfileAssignment { Subject = "g", SubjectType = AccessProfileSubjectType.Group, Status = AccessProfileAssignmentStatus.Pending };

        var read = AccessProfileStore.NormalizeStatus(profile, pending);

        read.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        read.ApprovedBy.ShouldBeNull();
        read.ApprovedAt.ShouldBeNull();
    }

    [Fact]
    public void NormalizeStatus_UnmaskedPending_StaysPending_AndRejectedStaysRejected()
    {
        var unmasked = new AccessProfile { ProfileId = "p", Name = "p", TenantId = new Autheris.Domain.Common.TenantId("t"), MaskingMode = MaskingPolicyMode.Unmasked };
        var masked = new AccessProfile { ProfileId = "p", Name = "p", TenantId = new Autheris.Domain.Common.TenantId("t"), MaskingMode = MaskingPolicyMode.Default };

        AccessProfileStore.NormalizeStatus(unmasked, new AccessProfileAssignment { Subject = "g", Status = AccessProfileAssignmentStatus.Pending })
            .Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        AccessProfileStore.NormalizeStatus(masked, new AccessProfileAssignment { Subject = "g", Status = AccessProfileAssignmentStatus.Rejected })
            .Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
    }
}
