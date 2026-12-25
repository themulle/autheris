namespace Autheris.Tests.Unit.Data;

using System;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.DataSources.Changes;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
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

    private const string Key = "a-cursor-signing-key-with-more-than-32-bytes!";

    private static string SecretOf(string? key, string environment)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAutherisDataApi();
        services.AddSingleton<IHostEnvironment>(new TestHostEnvironment(environment));
        services.AddSingleton(Options.Create(new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = key } } }));
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<ChangeDetectionOptions>>().Value.SigningSecret;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SigningSecret_OfTheHost_IsTheSameOnEveryReplica_AndNotTheKeyItself()
    {
        var secret = SecretOf(Key, Environments.Production);

        secret.ShouldBe(SecretOf(Key, Environments.Production));
        secret.ShouldNotBe(SecretOf(Key + "2", Environments.Production));
        secret.ShouldNotContain(Key);
        Convert.FromBase64String(secret).Length.ShouldBe(32);
        Should.Throw<InvalidOperationException>(() => SecretOf(null, Environments.Production));
    }
}
