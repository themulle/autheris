using System.Net;
using System.Text;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// Issue #1825: SqlClient compares the SSPI provider of a pool key by reference, so pooling of a managed NTLM source needs one provider
/// instance per source configuration. A rotated password, another SPN, package or channel binding setting, or another connection string
/// never shares a provider; an SSPI failure that cleared the pool drops the provider so the next open starts fresh.
/// </summary>
[Collection("ManagedNtlmSwitch")]
public sealed class ManagedNtlmProviderCacheTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"autheris-ntlm-cache-{Guid.NewGuid():N}");
    private readonly string _connectionString = $"Server=tcp:p1825.invalid,1433;Database=D{Guid.NewGuid():N};Integrated Security=true;Encrypt=True";

    public ManagedNtlmProviderCacheTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_tempDir, recursive: true);
        }
        catch (IOException)
        {
            // best effort
        }
    }

    private static NetworkCredential Credential(string password = "Pw-1825-a") => new("svc", password, "DOM");

    [Fact]
    public void Sequential_opens_of_one_configuration_share_one_provider()
    {
        var cache = new ManagedNtlmProviderCache();

        var providers = Enumerable.Range(0, 50)
            .Select(_ => cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: false))
            .Distinct(ReferenceEqualityComparer.Instance)
            .ToList();

        providers.Count.ShouldBe(1, "one provider means one SqlClient pool group for the source");
        cache.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Concurrent_opens_of_one_configuration_share_one_provider()
    {
        var cache = new ManagedNtlmProviderCache();
        using var start = new ManualResetEventSlim();

        var tasks = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
        {
            start.Wait(TimeSpan.FromSeconds(10));
            return cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false);
        })).ToList();
        start.Set();
        var providers = await Task.WhenAll(tasks);

        providers.Distinct(ReferenceEqualityComparer.Instance).Count().ShouldBe(1);
        cache.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Rotated_password_never_reuses_the_cached_provider()
    {
        var cache = new ManagedNtlmProviderCache();
        var before = cache.GetOrCreate(_connectionString, Credential("Pw-old"), null, "NTLM", disableChannelBinding: false);

        var after = cache.GetOrCreate(_connectionString, Credential("Pw-new"), null, "NTLM", disableChannelBinding: false);

        after.ShouldNotBeSameAs(before, "a rotated secret gets a new provider and with it a new pool");
        after.Identity.ShouldNotBe(before.Identity);
        cache.GetOrCreate(_connectionString, Credential("Pw-new"), null, "NTLM", disableChannelBinding: false).ShouldBeSameAs(after);
        cache.Count.ShouldBe(1, "the rotated provider replaces the slot instead of piling up");
        before.IsDisposed.ShouldBeFalse("SqlClient may still hold the old provider in a pool key");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Distinct_spn_package_channel_binding_or_connection_string_never_share_a_provider()
    {
        var cache = new ManagedNtlmProviderCache();
        var baseline = cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: false);

        ManagedNtlmSspiContextProvider[] others =
        [
            cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/other:1433", "NTLM", disableChannelBinding: false),
            cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/db:1433", "Negotiate", disableChannelBinding: false),
            cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: true),
            cache.GetOrCreate(_connectionString + ";Application Name=other", Credential(), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: false),
            cache.GetOrCreate(_connectionString, new NetworkCredential("svc2", "Pw-1825-a", "DOM"), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: false),
        ];

        others.ShouldAllBe(p => !ReferenceEquals(p, baseline));
        others.Distinct(ReferenceEqualityComparer.Instance).Count().ShouldBe(others.Length);
        others[2].ChannelBindingDisabled.ShouldBeTrue();
        baseline.ChannelBindingDisabled.ShouldBeFalse();
        cache.GetOrCreate(_connectionString, Credential(), "MSSQLSvc/db:1433", "NTLM", disableChannelBinding: false).ShouldBeSameAs(baseline);
    }

    [Fact]
    public void Invalidate_drops_only_the_cached_instance_and_the_next_open_builds_a_fresh_provider()
    {
        var cache = new ManagedNtlmProviderCache();
        var failed = cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false);

        cache.Invalidate(failed).ShouldBeTrue();
        var fresh = cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false);

        fresh.ShouldNotBeSameAs(failed);
        cache.Invalidate(failed).ShouldBeFalse("a late failure of the old pool never drops the fresh provider");
        cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false).ShouldBeSameAs(fresh);
        failed.IsDisposed.ShouldBeFalse();
    }

    [Fact]
    public void Disposed_cached_provider_is_replaced()
    {
        var cache = new ManagedNtlmProviderCache();
        var disposed = cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false);
        disposed.Dispose();

        cache.GetOrCreate(_connectionString, Credential(), null, "NTLM", disableChannelBinding: false).ShouldNotBeSameAs(disposed);
    }

    [Fact]
    public void PrepareConnection_hands_out_one_provider_per_configuration_and_a_new_one_after_rotation()
    {
        var ntlmFile = Path.Combine(_tempDir, "ntlm_users");
        File.WriteAllText(ntlmFile, "DOM:svc:Pw-1825-one\n", Encoding.UTF8);
        var options = new DataSourceConnectionOptions
        {
            Provider = "SqlServer",
            ConnectionString = _connectionString,
            WindowsAuth = new SqlServerWindowsAuthOptions { Mode = SqlServerWindowsAuthMode.Ntlm, NtlmUserFilePath = ntlmFile, UseManagedNtlm = true }
        };
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);

        var first = Prepare(options, env);
        var second = Prepare(options, env);
        File.WriteAllText(ntlmFile, "DOM:svc:Pw-1825-two\n", Encoding.UTF8);
        var rotated = Prepare(options, env);

        second.ShouldBeSameAs(first, "repeated opens of a source reuse its provider, so SqlClient reuses its pool");
        rotated.ShouldNotBeSameAs(first);
        Prepare(options, env).ShouldBeSameAs(rotated);
        ManagedNtlmProviderCache.Shared.Invalidate(rotated).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PrepareConnection_turns_off_connection_resiliency_for_managed_ntlm_sources()
    {
        // a resiliency reconnect replaces the connection outside SqlClient's serialized pool growth: a concurrent login on the shared provider
        var options = ManagedNtlmOptions(_connectionString + ";ConnectRetryCount=3");

        var prepared = PrepareString(options, new Dictionary<string, string?>(StringComparer.Ordinal), out var provider);

        provider.ShouldBeOfType<ManagedNtlmSspiContextProvider>();
        new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(prepared).ConnectRetryCount.ShouldBe(0);
    }

    [Fact]
    public void PrepareConnection_keeps_connection_resiliency_without_managed_ntlm()
    {
        var options = ManagedNtlmOptions(_connectionString + ";ConnectRetryCount=3", useManagedNtlm: false);

        var prepared = PrepareString(options, new Dictionary<string, string?>(StringComparer.Ordinal), out var provider);

        provider.ShouldBeNull("SqlClient creates its own provider per connection for the native GSS path");
        new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(prepared).ConnectRetryCount.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void PrepareConnection_without_pooling_gives_every_open_its_own_provider()
    {
        // every non-pooled open is a login outside the serialized pool growth, so a shared provider would run concurrent logins
        var options = ManagedNtlmOptions(_connectionString + ";Pooling=false");
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        var countBefore = ManagedNtlmProviderCache.Shared.Count;

        var first = Prepare(options, env);
        var second = Prepare(options, env);

        second.ShouldNotBeSameAs(first);
        ManagedNtlmProviderCache.Shared.Invalidate(first).ShouldBeFalse("a non-pooled provider is never cached");
        ManagedNtlmProviderCache.Shared.Invalidate(second).ShouldBeFalse();
        ManagedNtlmProviderCache.Shared.Count.ShouldBeLessThanOrEqualTo(countBefore);
    }

    private DataSourceConnectionOptions ManagedNtlmOptions(string connectionString, bool useManagedNtlm = true)
    {
        var ntlmFile = Path.Combine(_tempDir, "ntlm_users");
        File.WriteAllText(ntlmFile, "DOM:svc:Pw-1837\n", Encoding.UTF8);
        return new DataSourceConnectionOptions
        {
            Provider = "SqlServer",
            ConnectionString = connectionString,
            WindowsAuth = new SqlServerWindowsAuthOptions { Mode = SqlServerWindowsAuthMode.Ntlm, NtlmUserFilePath = ntlmFile, UseManagedNtlm = useManagedNtlm }
        };
    }

    [Fact]
    public void Sspi_failure_reports_whether_it_cleared_the_pool()
    {
        var tracker = new SourceConnectionFailureTracker(new FakeTimeProvider());
        var evictor = new SqlServerConnectionRecoveryTests.RecordingEvictor();
        var error = new InvalidOperationException("Cannot generate SSPI context.");

        new SqlServerConnectionRecovery("erp", evictor, tracker, null).ObserveSspiFailure(new FakeDbConnection(), error)
            .ShouldBeTrue("the caller drops the shared provider of the cleared pool");
        new SqlServerConnectionRecovery("erp", evictor, tracker, null).ObserveSspiFailure(new FakeDbConnection(), error)
            .ShouldBeFalse("a suppressed clear keeps the provider, so a burst of failures does not churn providers and pools");
    }

    private ManagedNtlmSspiContextProvider Prepare(DataSourceConnectionOptions options, Dictionary<string, string?> env)
    {
        PrepareString(options, env, out var provider);
        return provider.ShouldBeOfType<ManagedNtlmSspiContextProvider>();
    }

    private string PrepareString(DataSourceConnectionOptions options, Dictionary<string, string?> env, out Microsoft.Data.SqlClient.SspiContextProvider? provider) =>
        SqlServerWindowsAuthConfigurator.PrepareConnection(
            options,
            secrets: null,
            environment: new FakeHostEnvironment("Production"),
            out provider,
            gssStateDirectory: _tempDir,
            getEnvVar: k => env.GetValueOrDefault(k),
            setEnvVar: (k, v) => env[k] = v);
}
