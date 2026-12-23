namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using Autheris.Api.Configuration;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

/// <summary>Values the binder would silently drop, and misspelt keys of the root-bound sections, stop startup with the key named.</summary>
public sealed class UnbindableValueGuardTests
{
    private static IConfiguration Config(params (string Key, string? Value)[] values)
    {
        var map = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in values)
        {
            map[key] = value;
        }

        return new ConfigurationBuilder().AddInMemoryCollection(map).Build();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Gateway:DataSources:Configuration:Profiles:hr:MaxResponseRows", "10k")]
    [InlineData("Gateway:ResourceGroups:ScopeTiers:Corp.Agent", "AutonomousAgent")]
    [InlineData("Gateway:UsageAccounting:Quotas:0:Limit", "1.000.000")]
    public void ValueThatDoesNotConvert_NamesTheKeyAndNotTheValue(string key, string value)
    {
        var configuration = Config((key, value));

        UnbindableValueGuard.FindUnbindableKeys(configuration).ShouldBe([key]);
        var error = Should.Throw<InvalidOperationException>(() => UnbindableValueGuard.ThrowIfUnbindable(configuration));
        error.Message.ShouldContain(key);
        error.Message.ShouldNotContain(value);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ValidCollectionValues_AreAccepted()
    {
        var configuration = Config(
            ("Gateway:DataSources:Configuration:Profiles:hr:MaxResponseRows", "10000"),
            ("Gateway:DataSources:Configuration:Profiles:hr:AllowedTransports", "Rest"),
            ("Gateway:ResourceGroups:ScopeTiers:Corp.Agent", "AutonomousAgents"),
            ("Gateway:UsageAccounting:Quotas:0:Limit", "1000000"));

        Should.NotThrow(() => UnbindableValueGuard.ThrowIfUnbindable(configuration));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Authentication:Realms:Realms:partner:AllowedClientId:0", "Authentication:Realms:Realms:partner:AllowedClientId")]
    [InlineData("Authentication:Realms:Realms:partner:Admision:ClaimName", "Authentication:Realms:Realms:partner:Admision")]
    [InlineData("Authentication:Realms:Realm:partner:Kind", "Authentication:Realms:Realm")]
    [InlineData("Analytics:Privay:MinGroupSize", "Analytics:Privay")]
    [InlineData("Docs:Quotas:MaxDocuments", "Docs:Quotas")]
    public void MisspeltKeyInARootBoundSection_IsReported(string key, string expected)
    {
        var configuration = Config((key, "x"));

        UnknownGatewayKeyGuard.FindUnknownKeys(configuration).ShouldBe([expected]);
        var error = Should.Throw<InvalidOperationException>(() => UnknownGatewayKeyGuard.ThrowIfUnknownKeys(configuration));
        error.Message.ShouldContain(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CorrectRealmKeys_AreAccepted()
    {
        var configuration = Config(
            ("Authentication:Realms:Realms:partner:Kind", "GenericOidc"),
            ("Authentication:Realms:Realms:partner:AllowedClientIds:0", "portal"),
            ("Authentication:Realms:Realms:partner:Admission:ClaimName", "dept"),
            ("Authentication:Realms:Realms:partner:Admission:AllowedValues:0", "hr"),
            ("Authentication:Realms:DefaultRealm", "partner"));

        UnknownGatewayKeyGuard.FindUnknownKeys(configuration).ShouldBeEmpty();
        Should.NotThrow(() => UnbindableValueGuard.ThrowIfUnbindable(configuration));
    }
}
