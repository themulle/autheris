namespace Autheris.Tests.Integration;

using System.Net;
using System.Reflection;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1825: SqlClient 7.x compares the <see cref="SspiContextProvider"/> of a pool key by reference (ConnectionPoolKey uses ==), so two
/// managed NTLM providers of the same credential identity never share a pool group; only the same instance does. No connection is
/// opened. If SqlClient starts using Equals, this test fails and the per-open provider of SqlConnectionFactory must be revisited.
/// </summary>
public sealed class ManagedNtlmPoolKeyTests
{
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

    private static object PoolGroup(SqlConnection connection) =>
        typeof(SqlConnection).GetProperty("PoolGroup", BindingFlags.Instance | BindingFlags.NonPublic)
            .ShouldNotBeNull("SqlClient internal PoolGroup property").GetValue(connection).ShouldNotBeNull();
}
