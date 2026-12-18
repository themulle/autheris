namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

/// <summary>#1935: the operator-provisioned plugin secret namespace <c>datasource:{domain}:_plugin:{sourceName}:{key}</c>.</summary>
[Trait("Category", "Security")]
public sealed class PluginSecretFileMappingTests : IDisposable
{
    private const string PluginRef = "datasource:acme:_plugin:weather:api-key";
    private readonly TempDirectory _dir = new();
    private readonly InMemoryDatasourceSecretStore _store = new();

    public void Dispose() => _dir.Dispose();

    private string Root => Path.Combine(_dir.Path, "autheris-datasource");

    private DefaultEnvironmentSecretProvider Provider()
    {
        var cfg = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["DATASOURCE_SECRET_KEK"] = "0123456789abcdef0123456789abcdef-kek"
        }).Build();
        return new DefaultEnvironmentSecretProvider(cfg, new TestHostEnvironment(Environments.Production), null, _dir.Path, _store);
    }

    private void WriteFile(string relative, string content)
    {
        var path = Path.Combine(Root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    [Fact]
    public void PluginRef_ResolvesFromThePluginFolderOfTheMount()
    {
        WriteFile("acme/_plugin/weather/api-key", "plugin-secret\n");

        Encoding.UTF8.GetString(Provider().GetSecretBytes(PluginRef)).ShouldBe("plugin-secret");
    }

    [Fact]
    public void PluginRef_DoesNotResolveTheGitSyncFileOfTheSameSource_AndViceVersa()
    {
        WriteFile("acme/weather/api-key", "gitsync-secret");

        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes(PluginRef));

        WriteFile("acme/_plugin/weather/other", "plugin-secret");
        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes("datasource:acme:_gitsync:_plugin:other"));
    }

    [Theory]
    [InlineData("datasource:acme:_plugin:..:api-key")]
    [InlineData("datasource:acme:_plugin:weather:..")]
    [InlineData("datasource:acme:_plugin:weather:a/b")]
    [InlineData("datasource:acme:_plugin:weather:key:extra")]
    [InlineData("datasource:acme:_plugin:_x:key")]
    public void MalformedPluginRef_NeverLeavesTheMount(string secretRef)
    {
        WriteFile("acme/_plugin/weather/api-key", "v");

        Record.Exception(() => Provider().GetSecretBytes(secretRef)).ShouldNotBeNull();
    }

    [Fact]
    public void PluginRef_CannotBeSetAtRuntime()
    {
        Should.Throw<ArgumentException>(() => Provider().SetSecret(PluginRef, Encoding.UTF8.GetBytes("x")));
        _store.Rows.Count.ShouldBe(0);
    }

    [Theory]
    [InlineData("datasource:acme:_plugin:weather:api-key")]
    [InlineData("DATASOURCE:ACME:_PLUGIN:WEATHER:API-KEY")]
    public void ApiRegistration_CannotBindAPluginRef(string secretRef)
    {
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef(secretRef, DatasourceSecretRefPolicy.DomainPrefix("acme")));
    }

    [Fact]
    public void Policy_ClassifiesPluginRefs()
    {
        DatasourceSecretRefPolicy.IsPluginRef(PluginRef).ShouldBeTrue();
        DatasourceSecretRefPolicy.IsGitSyncRef(PluginRef).ShouldBeFalse();
        DatasourceSecretRefPolicy.IsOperatorProvisionedRef(PluginRef).ShouldBeTrue();
        DatasourceSecretRefPolicy.PluginSourcePrefix("acme", "weather").ShouldBe("datasource:acme:_plugin:weather:");
    }
}
