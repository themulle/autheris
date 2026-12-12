namespace Autheris.Tests.Integration;

using System.Collections;
using System.Net;
using System.Reflection;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Issue #1825: SqlClient 7.x compares the <see cref="SspiContextProvider"/> of a pool key by reference (ConnectionPoolKey uses ==), so two
/// managed NTLM providers of the same credential identity never share a pool group; only the same instance does. The configurator
/// therefore hands out one cached provider per source configuration. No connection is opened (no server is needed): a pool group is
/// created when the connection string and provider are set. Every pool group needs at least one physical connection, i.e. one full NTLM
/// login, so the number of pool groups is a lower bound for the number of logins.
/// </summary>
public sealed class ManagedNtlmPoolKeyTests(ITestOutputHelper output)
{
    private const int SequentialOpens = 100;
    private const int ConcurrentOpens = 32;

    [Fact]
    public void SqlClient_pool_key_compares_the_provider_by_reference()
    {
        const string cs = "Server=tcp:p1825.invalid,1433;Database=D;Integrated Security=true;Encrypt=True";
        var credential = new NetworkCredential("svc", "pw-1825", "DOM");
        using var first = new SqlConnection(cs) { SspiContextProvider = new ManagedNtlmSspiContextProvider(credential) };
        using var equalIdentity = new SqlConnection(cs) { SspiContextProvider = new ManagedNtlmSspiContextProvider(credential) };
        using var sameInstance = new SqlConnection(cs) { SspiContextProvider = first.SspiContextProvider };

        first.SspiContextProvider.Equals(equalIdentity.SspiContextProvider).ShouldBeTrue();
        PoolGroup(first).ShouldNotBeSameAs(PoolGroup(equalIdentity));
        PoolGroup(first).ShouldBeSameAs(PoolGroup(sameInstance));
    }

    [Fact]
    public async Task Prepared_managed_ntlm_connections_of_one_source_share_one_pool_group()
    {
        var dir = Directory.CreateTempSubdirectory("autheris-p1825-pool-");
        try
        {
            var ntlmFile = Path.Combine(dir.FullName, "ntlm_users");
            await File.WriteAllTextAsync(ntlmFile, "DOM:svc:Pw-1825-pool\n");
            var options = new DataSourceConnectionOptions
            {
                Provider = "SqlServer",
                ConnectionString = $"Server=tcp:p1825.invalid,1433;Database=P{Guid.NewGuid():N};Integrated Security=true;Encrypt=True",
                WindowsAuth = new SqlServerWindowsAuthOptions { Mode = SqlServerWindowsAuthMode.Ntlm, NtlmUserFilePath = ntlmFile, UseManagedNtlm = true }
            };
            var env = new Dictionary<string, string?>(StringComparer.Ordinal);
            var gate = new object();
            SqlConnection Open()
            {
                lock (gate)
                {
                    // the configurator only touches the injected environment; the lock keeps the dictionary consistent
                    var cs = SqlServerWindowsAuthConfigurator.PrepareConnection(options, null, null, out var provider, gssStateDirectory: dir.FullName,
                        getEnvVar: k => env.GetValueOrDefault(k), setEnvVar: (k, v) => env[k] = v);
                    return new SqlConnection(cs) { SspiContextProvider = provider };
                }
            }

            var groupsBefore = FactoryPoolGroupCount();
            var sequential = Enumerable.Range(0, SequentialOpens).Select(_ => Open()).ToList();
            var concurrent = await Task.WhenAll(Enumerable.Range(0, ConcurrentOpens).Select(_ => Task.Run(Open)));
            var groupsAfter = FactoryPoolGroupCount();

            // before the fix (a provider per open), measured the same way
            var credential = new NetworkCredential("svc", "Pw-1825-pool", "DOM");
            var perOpen = Enumerable.Range(0, SequentialOpens)
                .Select(_ => new SqlConnection(sequential[0].ConnectionString) { SspiContextProvider = new ManagedNtlmSspiContextProvider(credential) })
                .ToList();
            var groupsPerOpen = FactoryPoolGroupCount();

            var sharedGroups = sequential.Concat(concurrent).Select(PoolGroup).Distinct(ReferenceEqualityComparer.Instance).Count();
            var perOpenGroups = perOpen.Select(PoolGroup).Distinct(ReferenceEqualityComparer.Instance).Count();
            output.WriteLine($"cached provider: {SequentialOpens} sequential + {ConcurrentOpens} concurrent opens -> {sharedGroups} pool group(s); factory groups {groupsBefore} -> {groupsAfter}");
            output.WriteLine($"provider per open: {SequentialOpens} sequential opens -> {perOpenGroups} pool group(s); factory groups {groupsAfter} -> {groupsPerOpen}");

            sharedGroups.ShouldBe(1, "one source configuration is one SqlClient pool");
            new SqlConnectionStringBuilder(sequential[0].ConnectionString).ConnectRetryCount
                .ShouldBe(0, "#1837: no resiliency reconnect, which would log in outside the serialized pool growth on the shared provider");
            perOpenGroups.ShouldBe(SequentialOpens, "a provider per open gives every open its own pool and its own NTLM login");

            foreach (var connection in sequential.Concat(concurrent).Concat(perOpen))
            {
                connection.Dispose();
            }

            ManagedNtlmProviderCache.Shared.Invalidate((ManagedNtlmSspiContextProvider)sequential[0].SspiContextProvider!).ShouldBeTrue();
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    private static object PoolGroup(SqlConnection connection) =>
        typeof(SqlConnection).GetProperty("PoolGroup", BindingFlags.Instance | BindingFlags.NonPublic)
            .ShouldNotBeNull("SqlClient internal PoolGroup property").GetValue(connection).ShouldNotBeNull();

    /// <summary>Best effort: the number of pool groups in SqlClient's connection factory, or -1 when the internals changed.</summary>
    private static int FactoryPoolGroupCount()
    {
        var factoryType = typeof(SqlConnection).Assembly.GetType("Microsoft.Data.SqlClient.SqlConnectionFactory");
        var instance = factoryType?.GetField("SingletonInstance", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)?.GetValue(null)
            ?? factoryType?.GetProperty("Instance", BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)?.GetValue(null);
        for (var type = factoryType; instance is not null && type is not null; type = type.BaseType)
        {
            if (type.GetField("_connectionPoolGroups", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(instance) is ICollection groups)
            {
                return groups.Count;
            }
        }

        return -1;
    }
}
