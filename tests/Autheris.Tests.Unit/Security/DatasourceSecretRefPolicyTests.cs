namespace Autheris.Tests.Unit.Security;

using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DatasourceSecretRefPolicyTests
{
    private static readonly string Prefix = DatasourceSecretRefPolicy.DomainPrefix("acme");

    [Theory]
    [InlineData("datasource:acme:_gitsync:weather:key")]
    [InlineData("datasource:acme:_GITSYNC:weather:key")]
    [InlineData("DATASOURCE:ACME:_GitSync:w:k")]
    public void ValidateApiClientRef_GitSyncSegment_RejectedAnyCase(string secretRef)
    {
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef(secretRef, Prefix));
    }

    [Fact]
    public void ValidateApiClientRef_OwnDomainRef_Accepted()
    {
        DatasourceSecretRefPolicy.ValidateApiClientRef("datasource:acme:tenant:crane:auth_secret", Prefix);
        DatasourceSecretRefPolicy.ValidateApiClientRef(null, Prefix);
        DatasourceSecretRefPolicy.ValidateApiClientRef(" ", Prefix);
    }

    [Fact]
    public void ValidateApiClientRef_OtherDomainRef_Rejected()
    {
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef("datasource:other:tenant:crane:auth_secret", Prefix));
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef("forwardauth-secret", Prefix));
    }

    [Fact]
    public void ValidateApiClientRef_NonAsciiRef_Rejected()
    {
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef("datasource:acme:t:\u212Aey:auth_secret", Prefix));
    }

    [Fact]
    public void IsGitSyncRef_NonAsciiLookalike_FalseButSetSecretRejectsIt()
    {
        const string lookalike = "datasource:acme:_g\u0131tsync:weather:key";

        DatasourceSecretRefPolicy.IsGitSyncRef(lookalike).ShouldBeFalse();
        DatasourceSecretRefPolicy.TryCanonicalize(lookalike, out _).ShouldBeFalse();

        var provider = new DefaultEnvironmentSecretProvider(null, new TestHostEnvironment(Environments.Production), null, null, new InMemoryDatasourceSecretStore());
        Should.Throw<ArgumentException>(() => provider.SetSecret(lookalike, [1]));
    }

    [Theory]
    [InlineData("datasource:acme:_gitsync:w:k", true)]
    [InlineData("datasource:acme:tenant:w:k", false)]
    [InlineData("datasource:acme", false)]
    [InlineData("forwardauth-secret", false)]
    [InlineData(null, false)]
    public void IsGitSyncRef_DetectsThirdSegment(string? secretRef, bool expected)
    {
        DatasourceSecretRefPolicy.IsGitSyncRef(secretRef).ShouldBe(expected);
    }

    [Fact]
    public void TryCanonicalize_RejectsWhitespaceControlAndOverlong_AndLowerCases()
    {
        DatasourceSecretRefPolicy.TryCanonicalize("datasource:Acme:K", out var canonical).ShouldBeTrue();
        canonical.ShouldBe("datasource:acme:k");
        DatasourceSecretRefPolicy.TryCanonicalize("datasource:a b", out _).ShouldBeFalse();
        DatasourceSecretRefPolicy.TryCanonicalize("datasource:a\nb", out _).ShouldBeFalse();
        DatasourceSecretRefPolicy.TryCanonicalize("datasource:" + new string('a', 440), out _).ShouldBeFalse();
        DatasourceSecretRefPolicy.TryCanonicalize("datasource:" + new string('a', 439), out _).ShouldBeTrue();
    }
}
