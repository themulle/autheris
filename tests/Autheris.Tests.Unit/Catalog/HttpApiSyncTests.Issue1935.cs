namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Shouldly;
using Xunit;

/// <summary>#1935: declared settings and scoped secret references of <c>kind: plugin</c> declarations.</summary>
public sealed partial class HttpApiSyncTests
{
    private const string SourceSecret = "datasource:default:_plugin:weather:apikey";
    private const string TableSecret = "datasource:default:_plugin:weather:forecast-token";

    private static string WithConfiguration(string root, string table) =>
        WeatherPluginYaml
            .Replace("plugin: SampleWeatherPlugin\ntags:", "plugin: SampleWeatherPlugin\n" + root + "tags:", StringComparison.Ordinal)
            .Replace("    description: Hourly forecast per city\n", "    description: Hourly forecast per city\n" + table, StringComparison.Ordinal);

    private static readonly string ConfiguredYaml = WithConfiguration(
        "settings:\n  baseUrl: https://weather.example.com\n  units: imperial\n  retries: 3\nsecrets:\n  apiKey: " + SourceSecret + "\n",
        "    settings:\n      units: metric\n    secrets:\n      password: " + TableSecret + "\n");

    [Fact]
    public async Task ApplyAsync_Issue1935_StoresMergedSettingsAndSecretRefs_OnTheCallContract()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);

        var result = await service.ApplyAsync(PluginRequest(ConfiguredYaml));

        result.Count(HttpApiSyncAction.Create).ShouldBe(1);
        var contract = repo.Tables[ForecastId].Table.HttpEndpoint!;
        contract.PluginSettings!["baseUrl"].ShouldBe("https://weather.example.com");
        contract.PluginSettings["units"].ShouldBe("metric");
        contract.PluginSettings["retries"].ShouldBe("3");
        contract.PluginSecretRefs!["apiKey"].ShouldBe(SourceSecret);
        contract.PluginSecretRefs["password"].ShouldBe(TableSecret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_PluginOnlyRepository_RejectsAnOlderCommitTimestamp()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        var files = new[] { new HttpApiSyncFile("apis/weather.api.yaml", WeatherPluginYaml) };
        var now = new DateTimeOffset(2026, 10, 1, 10, 0, 0, TimeSpan.Zero);
        await service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), NextCommit, files, Repository: "org/weather", CommitTimestamp: now));

        var stale = await Should.ThrowAsync<HttpApiSyncRejectedException>(() =>
            service.ApplyAsync(new HttpApiSyncRequest(DefaultCaller(), ValidCommit, files, Repository: "org/weather", CommitTimestamp: now.AddMinutes(-5))));

        stale.Reason.ShouldBe(HttpApiSyncReasons.StaleCommit);
    }

    [Fact]
    public async Task ApplyAsync_Issue1935_SameDeclaration_IsUnchanged_AndChangedSettingIsAnUpdate()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        await service.ApplyAsync(PluginRequest(ConfiguredYaml));

        var same = await service.ApplyAsync(PluginRequest(ConfiguredYaml, NextCommit));
        var changed = await service.ApplyAsync(PluginRequest(ConfiguredYaml.Replace("units: metric", "units: kelvin", StringComparison.Ordinal), "ccc3333333333333333333333333333333333333"));

        same.Count(HttpApiSyncAction.Unchanged).ShouldBe(1);
        changed.Count(HttpApiSyncAction.Update).ShouldBe(1);
    }

    [Fact]
    public async Task PlanAsync_Issue1935_PlanHash_CoversSettingsAndSecretRefs_AndIsStableWithoutThem()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);

        var plain = await service.PlanAsync(PluginRequest(WeatherPluginYaml));
        var plainAgain = await service.PlanAsync(PluginRequest(WithConfiguration(string.Empty, string.Empty)));
        var configured = await service.PlanAsync(PluginRequest(ConfiguredYaml));
        var otherSetting = await service.PlanAsync(PluginRequest(ConfiguredYaml.Replace("units: metric", "units: kelvin", StringComparison.Ordinal)));
        var otherSecret = await service.PlanAsync(PluginRequest(ConfiguredYaml.Replace(TableSecret, TableSecret + "-v2", StringComparison.Ordinal)));

        plainAgain.PlanHash.ShouldBe(plain.PlanHash);
        new[] { configured.PlanHash, otherSetting.PlanHash, otherSecret.PlanHash }.ShouldBeUnique();
        configured.PlanHash.ShouldNotBe(plain.PlanHash);
    }

    [Fact]
    public async Task ApplyAsync_Issue1935_ServerManagedPluginRef_OfTheSource_IsAccepted()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        var yaml = WithConfiguration("secrets:\n  apiKey: datasource:default:_pluginstore:weather:apikey\n", string.Empty);

        await service.ApplyAsync(PluginRequest(yaml));

        repo.Tables[ForecastId].Table.HttpEndpoint!.PluginSecretRefs!["apiKey"].ShouldBe("datasource:default:_pluginstore:weather:apikey");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("datasource:default:_pluginstore:other:apikey")]
    [InlineData("datasource:acme:_pluginstore:weather:apikey")]
    [InlineData("datasource:default:_gitsync:weather:apikey")]
    [InlineData("datasource:default:_plugin:other:apikey")]
    [InlineData("datasource:acme:_plugin:weather:apikey")]
    [InlineData("datasource:default:weather:auth_secret")]
    [InlineData("datasource:default:_plugin:weather:")]
    [InlineData("datasource:default:_plugin:weather:a/../b")]
    [InlineData("Gateway:GovernanceDb:AuditHmacKey")]
    [InlineData("file:/etc/passwd")]
    [InlineData("hunter2-plaintext-value")]
    public async Task PlanAndApply_Issue1935_SecretRefOutsideThePluginNamespace_IsRefused_WithoutEcho(string secretRef)
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        var yaml = WithConfiguration(string.Empty, "    secrets:\n      apiKey: \"" + secretRef + "\"\n");

        var plan = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(PluginRequest(yaml)));
        var apply = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(yaml)));

        plan.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        apply.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        apply.Message.ShouldNotContain(secretRef);
        apply.Message.ShouldContain("apiKey");
        repo.UpsertCount.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("upstreamPassword: abc")]
    [InlineData("clientSecret: abc")]
    [InlineData("token: abc")]
    [InlineData("header: \"Bearer abcdefghijklmnop\"")]
    [InlineData("jwt: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl")]
    [InlineData("url: https://user:pass@example.com")]
    [InlineData("conn: \"Server=x;Password=abc;\"")]
    [InlineData("ref: datasource:default:_plugin:weather:apikey")]
    public async Task ApplyAsync_Issue1935_SecretInSettings_IsRefusedAsPlaintextSecret_WithoutEcho(string setting)
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        var yaml = WithConfiguration("settings:\n  " + setting + "\n", string.Empty);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(yaml)));

        ex.Reason.ShouldBe(HttpApiSyncReasons.PlaintextSecretForbidden);
        ex.Message.ShouldNotContain("abc");
        ex.Message.ShouldNotContain("pass@");
        repo.UpsertCount.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("settings:\n  nested:\n    a: b\n")]
    [InlineData("settings:\n  list: [a, b]\n")]
    [InlineData("settings:\n  \"bad key\": x\n")]
    [InlineData("secrets:\n  apiKey:\n    value: x\n")]
    [InlineData("settings: just-a-string\n")]
    public async Task ApplyAsync_Issue1935_MalformedSettingsOrSecrets_AreRefused(string root)
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(WithConfiguration(root, string.Empty))));

        ex.Reason.ShouldBeOneOf(HttpApiSyncReasons.FieldInvalid, HttpApiSyncReasons.PlaintextSecretForbidden);
        repo.UpsertCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_Issue1935_TooManySettings_AreRefused()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        var settings = new System.Text.StringBuilder("settings:\n");
        for (int i = 0; i < 33; i++)
        {
            settings.Append("  k").Append(i).Append(": v\n");
        }

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(WithConfiguration(settings.ToString(), string.Empty))));

        ex.Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
        repo.UpsertCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Audit_Issue1935_CarriesNoSettingValuesOrSecretRefs()
    {
        var (service, _, audit) = CreatePluginHarness(WeatherPlugin);

        await service.ApplyAsync(PluginRequest(ConfiguredYaml));

        var details = JsonSerializer.Serialize(audit.Entries);
        details.ShouldNotContain(SourceSecret);
        details.ShouldNotContain(TableSecret);
        details.ShouldNotContain("weather.example.com");
    }
}
