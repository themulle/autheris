using Autheris.Api.Endpoints.Approvals;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Api;

public sealed class ApprovalActionTests
{
    [Theory]
    [InlineData("APPROVE", true)]
    [InlineData("REJECT", false)]
    public void TryRead_AcceptsExactWireValues(string raw, bool isApprove)
    {
        ApprovalActions.TryRead(raw, out var action).ShouldBeTrue();
        (action == ApprovalAction.Approve).ShouldBe(isApprove);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("approve")]
    [InlineData("Approve")]
    [InlineData("reject")]
    [InlineData("Reject")]
    [InlineData(" APPROVE")]
    [InlineData("APPROVE ")]
    [InlineData("APPROVED")]
    [InlineData("DENY")]
    public void TryRead_RejectsNumericLowercaseWhitespaceNullEmpty_NoDefault(string? raw)
    {
        // SEC-1621-3
        ApprovalActions.TryRead(raw, out var action).ShouldBeFalse();
        action.ShouldBe(default);
    }
}
