using System.Diagnostics;
using Autheris.Api.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Deployment;

/// <summary>
/// The chart renders every setting the application requires outside Development for the shared-state configuration (Redis) and for the
/// Entra ID and AD FS providers, and fails the render for an enabled Redis without its Secret and warns in NOTES.txt when a provider has no allowed client id. Sources are checked as
/// text; when <c>helm</c> is installed the rendered manifests are verified as well.
/// </summary>
[Trait("Category", "Security")]
public sealed class HelmRequiredSettingsWiringTests
{
    private const string BaseSet = " --set gateway.allowedHosts[0]=gw.example";
    private const string EntraSet = " --set gateway.authentication.entraId.enabled=true --set gateway.authentication.entraId.tenantId=t" +
        " --set gateway.authentication.entraId.clientId=c --set gateway.authentication.entraId.audience=a" +
        " --set gateway.authentication.realms.w.kind=EntraWorkforce";
    private const string AdfsSet = " --set gateway.authentication.adfs.enabled=true --set gateway.authentication.adfs.authority=https://adfs.example" +
        " --set gateway.authentication.adfs.audience=a --set gateway.authentication.realms.w.kind=Adfs";

    private static string Chart()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current != null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Autheris.sln")))
            {
                return Path.Combine(current.FullName, "deploy", "helm", "autheris");
            }

            current = current.Parent;
        }

        throw new InvalidOperationException("Repository root not found.");
    }

    private static string Read(string relative) => File.ReadAllText(Path.Combine(Chart(), relative));

    [Fact]
    public void Template_RendersRedisEnableSwitchTogetherWithTheRedisSettings()
    {
        var helpers = Read("templates/_helpers.tpl");

        var start = helpers.IndexOf("{{- if .Values.gateway.redis.enabled }}", StringComparison.Ordinal);
        start.ShouldBeGreaterThanOrEqualTo(0);
        var block = helpers[start..];
        block.IndexOf("name: Gateway__Caching__Redis__Enabled", StringComparison.Ordinal).ShouldBeGreaterThan(0);
        block.IndexOf("name: Gateway__Caching__Redis__Enabled", StringComparison.Ordinal)
            .ShouldBeLessThan(block.IndexOf("name: Gateway__Caching__Redis__Configuration", StringComparison.Ordinal));
        block.ShouldContain("Gateway__Caching__Redis__Enabled\n  value: \"true\"");
        block.ShouldContain("gateway.redis.existingSecret is required when gateway.redis.enabled is true");
    }

    [Fact]
    public void Template_RendersAllowedClientIdsForBothProviders_AndWarnsWhenMissing()
    {
        var helpers = Read("templates/_helpers.tpl");

        helpers.ShouldContain("Gateway__Authentication__EntraId__AllowedClientIds__{{ $i }}");
        helpers.ShouldContain("Gateway__Authentication__Adfs__AllowedClientIds__{{ $i }}");
        var notes = Read("templates/NOTES.txt");
        notes.ShouldContain("gateway.authentication.entraId.allowedClientIds is empty");
        notes.ShouldContain("gateway.authentication.adfs.allowedClientIds is empty");

        var values = Read("values.yaml");
        values.ShouldContain("allowedClientIds: []");
        values.ShouldContain("knownNetworks: []");
        helpers.ShouldContain("Gateway__ReverseProxy__KnownNetworks__{{ $i }}");
    }

    [RequiresHelmFact]
    public void Render_DefaultValues_EnablesRedis()
    {
        var result = RunHelm("template rel " + Chart() + BaseSet);

        result.ExitCode.ShouldBe(0, result.Output);
        result.Output.ShouldContain("- name: Gateway__Caching__Redis__Enabled\n              value: \"true\"");
        result.Output.ShouldContain("name: Gateway__Caching__Redis__Configuration");
    }

    [RequiresHelmFact]
    public void Render_RedisDisabledSingleReplica_RendersNoRedisSettings()
    {
        var result = RunHelm("template rel " + Chart() + BaseSet + " --set gateway.redis.enabled=false --set replicaCount=1 --set autoscaling.enabled=false");

        result.ExitCode.ShouldBe(0, result.Output);
        result.Output.ShouldNotContain("Gateway__Caching__Redis__");
    }

    [RequiresHelmFact]
    public void Render_RedisEnabledWithoutSecret_Fails()
    {
        var result = RunHelm("template rel " + Chart() + BaseSet + " --set replicaCount=1 --set autoscaling.enabled=false --set gateway.redis.existingSecret=");

        result.ExitCode.ShouldNotBe(0);
        result.Output.ShouldContain("gateway.redis.existingSecret is required");
    }

    [RequiresHelmFact]
    public void Render_EntraIdAndAdfs_RenderAllowedClientIds_AndDoNotFailWhenMissing()
    {
        var entraMissing = RunHelm("template rel " + Chart() + BaseSet + EntraSet);
        entraMissing.ExitCode.ShouldBe(0, entraMissing.Output);
        entraMissing.Output.ShouldNotContain("Gateway__Authentication__EntraId__AllowedClientIds");

        var entra = RunHelm("template rel " + Chart() + BaseSet + EntraSet + " --set gateway.authentication.entraId.allowedClientIds[0]=client-1");
        entra.ExitCode.ShouldBe(0, entra.Output);
        entra.Output.ShouldContain("Gateway__Authentication__EntraId__AllowedClientIds__0: \"client-1\"");

        var adfsMissing = RunHelm("template rel " + Chart() + BaseSet + AdfsSet);
        adfsMissing.ExitCode.ShouldBe(0, adfsMissing.Output);
        adfsMissing.Output.ShouldNotContain("Gateway__Authentication__Adfs__AllowedClientIds");

        var adfs = RunHelm("template rel " + Chart() + BaseSet + AdfsSet + " --set gateway.authentication.adfs.allowedClientIds[0]=client-2");
        adfs.ExitCode.ShouldBe(0, adfs.Output);
        adfs.Output.ShouldContain("Gateway__Authentication__Adfs__AllowedClientIds__0: \"client-2\"");
    }

    [RequiresHelmFact]
    public void Render_KnownNetworks_AreRenderedWhenSet()
    {
        var unset = RunHelm("template rel " + Chart() + BaseSet);
        unset.Output.ShouldNotContain("Gateway__ReverseProxy__KnownNetworks");

        var set = RunHelm("template rel " + Chart() + BaseSet + " --set gateway.reverseProxy.knownNetworks[0]=10.244.0.0/16");
        set.ExitCode.ShouldBe(0, set.Output);
        set.Output.ShouldContain("Gateway__ReverseProxy__KnownNetworks__0: \"10.244.0.0/16\"");
    }

    [Fact]
    public void Template_ReadsTheReverseProxyMapOnlyWithADefault_SoReuseValuesFromAnOlderChartRenders()
    {
        foreach (var file in Directory.EnumerateFiles(Path.Combine(Chart(), "templates")))
        {
            File.ReadAllText(file).ShouldNotContain(".Values.gateway.reverseProxy.", Case.Sensitive, file);
        }

        Read("templates/_helpers.tpl").ShouldContain("(.Values.gateway.reverseProxy | default dict).knownNetworks");
    }

    [RequiresHelmFact]
    public void Render_WithoutTheReverseProxyMap_Succeeds()
    {
        var result = RunHelm("template rel " + Chart() + BaseSet + " --set gateway.reverseProxy=null");

        result.ExitCode.ShouldBe(0, result.Output);
        result.Output.ShouldNotContain("Gateway__ReverseProxy__KnownNetworks");
    }

    [Theory]
    [InlineData("http://+:5000", "8080", "http://127.0.0.1:5000/health/live")]
    [InlineData("http://*:5000;https://+:5001", null, "http://127.0.0.1:5000/health/live")]
    [InlineData(null, "9090;9091", "http://127.0.0.1:9090/health/live")]
    [InlineData("  ", "9090", "http://127.0.0.1:9090/health/live")]
    [InlineData(null, null, "http://127.0.0.1:8080/health/live")]
    public void HealthCheck_ProbesThePortTheApplicationListensOn(string? urls, string? ports, string expected)
    {
        HealthCheckCli.ResolveTargetUrl(urls, ports, "http://127.0.0.1:8080/health/live").ShouldBe(expected);
    }

    private static (int ExitCode, string Output) RunHelm(string arguments)
    {
        var info = new ProcessStartInfo("helm", arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        using var process = Process.Start(info)!;
        var stderr = process.StandardError.ReadToEndAsync();
        var stdout = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, stdout + stderr.GetAwaiter().GetResult());
    }
}
