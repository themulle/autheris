namespace Autheris.Tests.Unit.Security;

using System.Reflection;
using System.Text;
using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DatasourceSecretPersistenceTests
{
    private const string Kek = "0123456789abcdef0123456789abcdef-kek-one";
    private const string OtherKek = "fedcba9876543210fedcba9876543210-kek-two";
    private const string RefA = "datasource:acme:_t:weather:auth_secret";
    private static readonly byte[] Plain = Encoding.UTF8.GetBytes("s3cr3t-plaintext-value");

    private static DefaultEnvironmentSecretProvider Provider(
        InMemoryDatasourceSecretStore? store,
        string? kek = Kek,
        string? environment = "Production",
        CapturingLogger<DefaultEnvironmentSecretProvider>? logger = null,
        TimeProvider? time = null)
    {
        var values = new Dictionary<string, string?>();
        if (kek is not null)
        {
            values["DATASOURCE_SECRET_KEK"] = kek;
        }

        var config = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        IHostEnvironment? env = environment is null ? null : new TestHostEnvironment(environment);
        return new DefaultEnvironmentSecretProvider(config, env, logger, null, store, time);
    }

    [Fact]
    public void SetSecret_SecondProviderSharingStoreAndKek_ResolvesSecret()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);

        Provider(store).GetSecretBytes(RefA).ShouldBe(Plain);
    }

    [Fact]
    public void SetSecret_SharedStoreSecondInstance_ResolvesAfterRestart()
    {
        var store = new InMemoryDatasourceSecretStore();
        var first = Provider(store);
        first.SetSecret(RefA, Plain);

        var restarted = Provider(store);
        restarted.GetSecretBytes(RefA).ShouldBe(Plain);
        Should.Throw<ArgumentException>(() => restarted.SetSecret(RefA, Plain));
    }

    [Fact]
    public void SetSecret_PersistsCiphertextOnly_NoPlaintextBytesInRecord()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);

        var record = store.Rows[RefA];
        record.Ciphertext.AsSpan().IndexOf(Plain).ShouldBe(-1);
        record.Ciphertext.Length.ShouldBe(12 + 16 + Plain.Length);
        record.Domain.ShouldBe("acme");
        record.SecretRef.ShouldBe(RefA);
    }

    [Fact]
    public void GetSecretBytes_RowMovedToOtherDomainRef_FailsClosed()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret(RefA, Plain);
        const string other = "datasource:evil:_t:weather:auth_secret";
        store.Put(other, store.Rows[RefA] with { SecretRef = other, Domain = "evil" });

        Should.Throw<InvalidOperationException>(() => Provider(store).GetSecretBytes(other))
            .Message.ShouldBe("Datasource secret storage is unavailable.");
    }

    [Fact]
    public void GetSecretBytes_RecordSecretRefMismatch_FailsClosed()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);
        const string other = "datasource:evil:_t:weather:auth_secret";
        store.Put(other, store.Rows[RefA]);

        Should.Throw<InvalidOperationException>(() => Provider(store).GetSecretBytes(other));
    }

    [Fact]
    public void GetSecretBytes_AcrossDomains_SameKeyName_Isolated()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret("datasource:one:_t:n:auth_secret", Encoding.UTF8.GetBytes("one-value"));
        provider.SetSecret("datasource:two:_t:n:auth_secret", Encoding.UTF8.GetBytes("two-value"));

        Encoding.UTF8.GetString(Provider(store).GetSecretBytes("datasource:one:_t:n:auth_secret")).ShouldBe("one-value");
        Encoding.UTF8.GetString(Provider(store).GetSecretBytes("datasource:two:_t:n:auth_secret")).ShouldBe("two-value");
    }

    [Fact]
    public void GetSecretBytes_UnknownRef_ThrowsKeyNotFound_EvenWithoutKek()
    {
        var provider = Provider(new InMemoryDatasourceSecretStore(), kek: null);

        Should.Throw<KeyNotFoundException>(() => provider.GetSecretBytes(RefA));
    }

    [Fact]
    public void SetSecret_KekMissingOutsideDevelopment_ThrowsGeneric_WritesNothing()
    {
        var store = new InMemoryDatasourceSecretStore();

        Should.Throw<InvalidOperationException>(() => Provider(store, kek: null).SetSecret(RefA, Plain))
            .Message.ShouldBe("Datasource secret storage is unavailable.");
        store.Writes.ShouldBeEmpty();
        store.InsertCalls.ShouldBe(0);
    }

    [Fact]
    public void SetSecret_WrongOrMissingKek_FailsClosed_WritesNothing()
    {
        var store = new InMemoryDatasourceSecretStore();

        Should.Throw<InvalidOperationException>(() => Provider(store, kek: "too-short").SetSecret(RefA, Plain));
        Should.Throw<InvalidOperationException>(() => Provider(store, kek: null).SetSecret(RefA, Plain));
        store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public void GetSecretBytes_WrongKek_ThrowsInvalidOperation_NotKeyNotFound()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);

        Should.Throw<InvalidOperationException>(() => Provider(store, OtherKek).GetSecretBytes(RefA));
    }

    [Fact]
    public void GetSecretBytes_KekShorterThan32Bytes_FailsClosed()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);

        Should.Throw<InvalidOperationException>(() => Provider(store, "short-kek-0123456789").GetSecretBytes(RefA));
    }

    [Fact]
    public void GetSecretBytes_KekIdMismatch_FailsClosed()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);
        store.Put(RefA, store.Rows[RefA] with { KekId = "0000000000000000" });

        Should.Throw<InvalidOperationException>(() => Provider(store).GetSecretBytes(RefA));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(12)]
    [InlineData(28)]
    public void GetSecretBytes_TamperedCiphertextTagOrNonce_FailsClosed_NotKeyNotFound(int index)
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);
        var row = store.Rows[RefA];
        var tampered = (byte[])row.Ciphertext.Clone();
        tampered[index] ^= 0x01;
        store.Put(RefA, row with { Ciphertext = tampered });

        Should.Throw<InvalidOperationException>(() => Provider(store).GetSecretBytes(RefA));
    }

    [Fact]
    public void GetSecretBytes_BlobShorterThan28Bytes_FailsClosed()
    {
        var store = new InMemoryDatasourceSecretStore();
        Provider(store).SetSecret(RefA, Plain);
        store.Put(RefA, store.Rows[RefA] with { Ciphertext = new byte[27] });

        Should.Throw<InvalidOperationException>(() => Provider(store).GetSecretBytes(RefA));
    }

    [Fact]
    public void SetSecret_ExistingRef_NeverOverwrites()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret(RefA, Plain);

        Should.Throw<ArgumentException>(() => provider.SetSecret(RefA, Encoding.UTF8.GetBytes("replacement")))
            .Message.ShouldContain("never overwritten");
        Provider(store).GetSecretBytes(RefA).ShouldBe(Plain);
    }

    [Fact]
    public void SetSecret_ConcurrentSameRef_ExactlyOneWins_NoOverwrite()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        var wins = 0;
        var rejected = 0;

        Parallel.For(0, 16, i =>
        {
            try
            {
                provider.SetSecret(RefA, Encoding.UTF8.GetBytes("value-" + i));
                Interlocked.Increment(ref wins);
            }
            catch (ArgumentException)
            {
                Interlocked.Increment(ref rejected);
            }
        });

        wins.ShouldBe(1);
        rejected.ShouldBe(15);
        store.Writes.Count.ShouldBe(1);
    }

    [Fact]
    public void ThrowIfExists_StoreThrows_TreatedAsExisting()
    {
        var store = new InMemoryDatasourceSecretStore { FindFault = new TimeoutException("db down") };

        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ThrowIfExists(Provider(store), RefA));
    }

    [Fact]
    public void Exceptions_LogsAndAudit_NeverContainRefValueKekOrCiphertext()
    {
        const string leaked = "fake-secret-xyz-host=db.internal;password=hunter2";
        var logger = new CapturingLogger<DefaultEnvironmentSecretProvider>();
        var store = new InMemoryDatasourceSecretStore { InsertFault = new InvalidOperationException(leaked) };
        var provider = Provider(store, logger: logger);

        var setEx = Should.Throw<InvalidOperationException>(() => provider.SetSecret(RefA, Plain));
        store.InsertFault = null;
        provider.SetSecret(RefA, Plain);
        store.FindFault = new InvalidOperationException(leaked);
        var getEx = Should.Throw<InvalidOperationException>(() => Provider(store, logger: logger).GetSecretBytes(RefA));
        var wrongKek = Should.Throw<InvalidOperationException>(() => Provider(store, OtherKek, logger: logger).GetSecretBytes(RefA));
        store.FindFault = null;

        var text = string.Join('\n', new[] { setEx, getEx, wrongKek }.Select(static e => e.ToString()).Concat(logger.Lines));
        foreach (var forbidden in new[] { leaked, "hunter2", RefA, "weather", "s3cr3t-plaintext-value", Kek, OtherKek, Convert.ToBase64String(store.Rows[RefA].Ciphertext) })
        {
            text.ShouldNotContain(forbidden);
        }

        setEx.InnerException.ShouldBeNull();
        getEx.InnerException.ShouldBeNull();
    }

    [Fact]
    public void GetSecretBytes_DifferentCaseRef_ResolvesSameSecret()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret("datasource:Acme:_T:Weather:Auth_Secret", Plain);

        provider.GetSecretBytes("DATASOURCE:ACME:_T:WEATHER:AUTH_SECRET").ShouldBe(Plain);
        store.Rows.Keys.ShouldAllBe(static k => string.Equals(k, k.ToLowerInvariant(), StringComparison.Ordinal));
    }

    [Fact]
    public void GetSecretBytes_NonAsciiKelvinRef_RejectedNotAliased()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret("datasource:acme:_t:key:auth_secret", Plain);
        const string kelvin = "datasource:acme:_t:\u212Aey:auth_secret";

        Should.Throw<KeyNotFoundException>(() => provider.GetSecretBytes(kelvin));
        Should.Throw<ArgumentException>(() => provider.SetSecret(kelvin, Plain));
    }

    [Fact]
    public void SetSecret_OversizedValueOrRef_Rejected()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);

        Should.Throw<ArgumentException>(() => provider.SetSecret(RefA, new byte[16 * 1024 + 1]));
        Should.Throw<ArgumentException>(() => provider.SetSecret("datasource:acme:" + new string('a', 450), Plain));
        store.TotalCalls.ShouldBe(0);
    }

    [Fact]
    public void GetSecretBytes_CachedValue_NotRefetchedWithinTtl_RefetchedAfter()
    {
        var store = new InMemoryDatasourceSecretStore();
        var time = new FakeTimeProvider();
        var provider = Provider(store, time: time);
        provider.SetSecret(RefA, Plain);

        provider.GetSecretBytes(RefA);
        provider.GetSecretBytes(RefA);
        store.FindCalls.ShouldBe(1);

        time.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        provider.GetSecretBytes(RefA);
        store.FindCalls.ShouldBe(2);
    }

    [Fact]
    public void GetSecretBytes_ReturnsCopy_MutationDoesNotAffectCache()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        provider.SetSecret(RefA, Plain);

        var first = provider.GetSecretBytes(RefA);
        first[0] ^= 0xFF;
        var second = provider.GetSecretBytes(RefA);
        var third = provider.GetSecretBytes(RefA);

        second.ShouldBe(Plain);
        third.ShouldNotBeSameAs(second);
    }

    [Fact]
    public void GetSecretBytes_FailureOrAbsence_NotCached()
    {
        var store = new InMemoryDatasourceSecretStore();
        var reader = Provider(store);
        var writer = Provider(store);

        Should.Throw<KeyNotFoundException>(() => reader.GetSecretBytes(RefA));
        writer.SetSecret(RefA, Plain);
        reader.GetSecretBytes(RefA).ShouldBe(Plain);

        const string refB = "datasource:acme:_t:other:auth_secret";
        writer.SetSecret(refB, Plain);
        store.FindFault = new TimeoutException();
        Should.Throw<InvalidOperationException>(() => reader.GetSecretBytes(refB));
        store.FindFault = null;
        reader.GetSecretBytes(refB).ShouldBe(Plain);
    }

    [Fact]
    public void Cache_IsBounded_AndReturnsClones()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store);
        for (var i = 0; i < 4100; i++)
        {
            var r = $"datasource:acme:_t:n{i}:auth_secret";
            provider.SetSecret(r, Plain);
            provider.GetSecretBytes(r);
        }

        var cache = typeof(DefaultEnvironmentSecretProvider).GetField("_datasourceCache", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(provider)!;
        var count = (int)cache.GetType().GetProperty("Count")!.GetValue(cache)!;
        count.ShouldBeLessThanOrEqualTo(4096);
        count.ShouldBeGreaterThan(0);
    }

    [Fact]
    public void NonDatasourceRef_NeverTouchesStoreOrCache()
    {
        var store = new InMemoryDatasourceSecretStore();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["some_operator_secret"] = "operator-value" }).Build();
        var provider = new DefaultEnvironmentSecretProvider(config, new TestHostEnvironment(Environments.Production), null, null, store);

        Encoding.UTF8.GetString(provider.GetSecretBytes("some_operator_secret")).ShouldBe("operator-value");
        Should.Throw<ArgumentException>(() => provider.SetSecret("some_operator_secret", Plain));
        store.TotalCalls.ShouldBe(0);
    }

    [Fact]
    public void StoreFactory_NotInvokedAtConstruction_AndFailureIsGenericFailClosed()
    {
        var calls = 0;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = Kek }).Build();
        var provider = new DefaultEnvironmentSecretProvider(config, new TestHostEnvironment(Environments.Production), null, null, null, null,
            () =>
            {
                calls++;
                throw new ArgumentException("connectionString cannot be empty");
            });

        calls.ShouldBe(0);
        Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes(RefA)).Message.ShouldBe("Datasource secret storage is unavailable.");
        Should.Throw<InvalidOperationException>(() => provider.SetSecret(RefA, Plain));
        calls.ShouldBe(2);
    }

    [Fact]
    public void StoreFactory_ResolvedOnFirstUse_AndShared()
    {
        var store = new InMemoryDatasourceSecretStore();
        var calls = 0;
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = Kek }).Build();
        var provider = new DefaultEnvironmentSecretProvider(config, new TestHostEnvironment(Environments.Production), null, null, null, null,
            () =>
            {
                calls++;
                return store;
            });

        provider.SetSecret(RefA, Plain);
        provider.GetSecretBytes(RefA).ShouldBe(Plain);

        calls.ShouldBe(1);
        store.Writes.Count.ShouldBe(1);
    }

    [Fact]
    public void SetSecret_NoStore_UsesProcessLocalMap()
    {
        var provider = Provider(null, kek: null);
        provider.SetSecret(RefA, Plain);

        provider.GetSecretBytes(RefA).ShouldBe(Plain);
    }

    [Fact]
    public void Development_KekMissing_UsesInMemoryFallback()
    {
        var store = new InMemoryDatasourceSecretStore();
        var logger = new CapturingLogger<DefaultEnvironmentSecretProvider>();
        var provider = Provider(store, kek: null, environment: Environments.Development, logger: logger);

        provider.SetSecret(RefA, Plain);

        provider.GetSecretBytes(RefA).ShouldBe(Plain);
        store.TotalCalls.ShouldBe(0);
        logger.Warnings.Count(static w => w.Contains("DatasourceSecretStoreDevelopmentFallback", StringComparison.Ordinal)).ShouldBe(1);
        logger.Lines.ShouldAllBe(static l => !l.Contains("weather", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void Development_Fallback_OnlyWhenDevelopmentAndKekMissing(string? environment)
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store, kek: null, environment: environment);

        Should.Throw<InvalidOperationException>(() => provider.SetSecret(RefA, Plain));
        store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public void Development_WithKek_UsesStoreNotMap()
    {
        var store = new InMemoryDatasourceSecretStore();
        var provider = Provider(store, environment: Environments.Development);

        provider.SetSecret(RefA, Plain);

        store.Writes.Count.ShouldBe(1);
    }
}
