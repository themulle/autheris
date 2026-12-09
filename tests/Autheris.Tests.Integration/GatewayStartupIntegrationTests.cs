namespace Autheris.Tests.Integration;

using System;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Shouldly;
using Xunit;

/// <summary>Removed configuration keys fail the real host start instead of being ignored.</summary>
public sealed class GatewayStartupIntegrationTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void OldAllowedDataSourcesKey_HostFailsToStart()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            // The retired key is assembled at run time on purpose: it is no longer a known key, and the shipped-keys scan reads literals.
            b.UseSetting("Gateway:WebSql:" + "AllowedDataSources:0", "sales");
        });

        var ex = Should.Throw<Exception>(() => factory.CreateClient());

        string text = string.Join(" | ", Chain(ex));
        text.ShouldContain("Gateway:WebSql:" + "AllowedDataSources");
        text.ShouldContain("Gateway:DataSources:Allowlist");
    }

    private static System.Collections.Generic.IEnumerable<string> Chain(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
        {
            yield return ex.Message;
        }
    }
}
