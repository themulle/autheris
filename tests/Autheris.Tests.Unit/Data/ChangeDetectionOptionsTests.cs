namespace Autheris.Tests.Unit.Data;

using Autheris.Application.DataSources.Changes;
using Shouldly;
using Xunit;

public sealed class ChangeDetectionOptionsTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void SigningSecret_HasNoBuiltInValue()
    {
        new ChangeDetectionOptions().SigningSecret.ShouldBeEmpty();
    }
}
