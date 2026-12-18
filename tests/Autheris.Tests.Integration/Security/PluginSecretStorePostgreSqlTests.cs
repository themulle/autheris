namespace Autheris.Tests.Integration.Security;

using System.Text;
using Autheris.Application.Plugins;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Integration.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

/// <summary>#1935: compare-and-replace of server-managed plugin secrets against the governance database (two replicas, one table).</summary>
[Trait("Category", "Security")]
public sealed class PluginSecretStorePostgreSqlTests
{
    private const string StoreRef = "datasource:acme:_pluginstore:weather:api-key";

    private static DefaultEnvironmentSecretProvider Replica(IDatasourceSecretStore store) => new(
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = "0123456789abcdef0123456789abcdef-kek" }).Build(),
        new TestHostEnvironment(Environments.Production),
        null,
        Path.GetTempPath(),
        store);

    [Fact]
    public void Replace_IsCompareAndSwap_AndVisibleToAnotherReplica_DatasourceSecretsStayWriteOnce()
    {
        var store = new DatasourceSecretStore(new PostgreSqlGovernanceDialect(GovernanceTestDatabase.Create("PluginSecretStore")));
        var replicaA = Replica(store);
        var replicaB = Replica(store);

        var created = replicaA.Write(StoreRef, Encoding.UTF8.GetBytes("v1"), null);
        created.Status.ShouldBe(PluginSecretWriteStatus.Written);
        replicaB.Describe(StoreRef).ETag.ShouldBe(created.ETag);

        var replaced = replicaB.Write(StoreRef, Encoding.UTF8.GetBytes("v2"), created.ETag);
        replaced.Status.ShouldBe(PluginSecretWriteStatus.Written);
        replicaA.Write(StoreRef, Encoding.UTF8.GetBytes("v3"), created.ETag).Status.ShouldBe(PluginSecretWriteStatus.PreconditionFailed);
        Encoding.UTF8.GetString(replicaB.GetSecretBytes(StoreRef)).ShouldBe("v2");

        replicaA.SetSecret("datasource:acme:weather:auth_secret", Encoding.UTF8.GetBytes("one"));
        Should.Throw<ArgumentException>(() => replicaB.SetSecret("datasource:acme:weather:auth_secret", Encoding.UTF8.GetBytes("two")));
    }
}
