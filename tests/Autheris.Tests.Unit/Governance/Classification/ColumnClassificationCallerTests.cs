namespace Autheris.Tests.Unit.Governance.Classification;

using System.Reflection;
using Autheris.Application.Governance.Classification;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ColumnClassificationCallerTests
{
    [Fact]
    public void Ingestion_Factory_IsNotPublic()
    {
        var factory = typeof(ColumnClassificationCaller).GetMethod("Ingestion", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);

        factory.ShouldNotBeNull();
        factory.IsPublic.ShouldBeFalse("a public factory would let the request surfaces skip authorization");
        typeof(ColumnClassificationCaller).GetConstructors(BindingFlags.Instance | BindingFlags.Public).ShouldBeEmpty();
    }
}
