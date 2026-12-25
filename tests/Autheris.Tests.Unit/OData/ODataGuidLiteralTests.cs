namespace Autheris.Tests.Unit.OData;

using System;
using System.Linq;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Shouldly;
using Xunit;

/// <summary>A GUID in a <c>$filter</c> is accepted in the OData v4 bare form that <c>$metadata</c> advertises and in the v3 form.</summary>
public sealed class ODataGuidLiteralTests
{
    private const string Id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";

    [Theory]
    [InlineData("Id eq " + Id)]
    [InlineData("Id eq guid'" + Id + "'")]
    [InlineData("Id eq " + Id + " and Name eq 'x'")]
    public void GuidLiteral_IsBoundAsAGuidParameter(string filter)
    {
        var clause = ODataFilterParser.Parse(filter, DatabaseDialect.PostgreSql);

        clause.Parameters.Values.ShouldContain(Guid.Parse(Id));
    }

    [Fact]
    public void ANumberOrIdentifierThatStartsLikeAGuid_IsNotTakenForOne()
    {
        var clause = ODataFilterParser.Parse("Amount eq 12", DatabaseDialect.PostgreSql);

        clause.Parameters.Values.Any(v => v is Guid).ShouldBeFalse();
    }
}
