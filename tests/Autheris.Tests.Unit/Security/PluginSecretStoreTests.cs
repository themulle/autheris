namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Plugins;
using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>#1935: server-managed plugin secrets (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>): create, replace, isolation, caching.</summary>
[Trait("Category", "Security")]
public sealed class PluginSecretStoreTests : IDisposable
{
    private const string Kek = "0123456789abcdef0123456789abcdef-kek-one";
    private const string StoreRef = "datasource:acme:_pluginstore:weather:api-key";
    private const string FileRef = "datasource:acme:_plugin:weather:api-key";
    private readonly TempDirectory _dir = new();
    private readonly InMemoryDatasourceSecretStore _store = new();
    private readonly FakeTimeProvider _time = new();

    public void Dispose() => _dir.Dispose();

    private DefaultEnvironmentSecretProvider Provider() =>
        new(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = Kek }).Build(),
            new TestHostEnvironment(Environments.Production),
            null,
            _dir.Path,
            _store,
            _time);

    private static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);

    private static string Text(byte[] value) => Encoding.UTF8.GetString(value);

    /// <summary>The atomic rename Kubernetes uses to swap <c>..data</c> (<c>mv -T</c> renames the link itself).</summary>
    private static int Rename(string oldPath, string newPath)
    {
        var start = new System.Diagnostics.ProcessStartInfo("mv") { UseShellExecute = false };
        start.ArgumentList.Add("-T");
        start.ArgumentList.Add(oldPath);
        start.ArgumentList.Add(newPath);
        using var process = System.Diagnostics.Process.Start(start)!;
        process.WaitForExit();
        return process.ExitCode;
    }

    [Fact]
    public void Create_StoresCiphertextOnly_AndResolves_AndASecondCreateIsRefused()
    {
        var provider = Provider();

        var created = provider.Write(StoreRef, Bytes("v1-secret"), expectedETag: null);

        created.Status.ShouldBe(PluginSecretWriteStatus.Written);
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("v1-secret");
        var row = _store.Rows[StoreRef];
        Encoding.UTF8.GetString(row.Ciphertext).ShouldNotContain("v1-secret");
        provider.Write(StoreRef, Bytes("other"), expectedETag: null).Status.ShouldBe(PluginSecretWriteStatus.AlreadyExists);
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("v1-secret");
    }

    [Fact]
    public void Replace_WithTheCurrentETag_ReplacesInPlace_AndTheLocalCacheIsDroppedAtOnce()
    {
        var provider = Provider();
        var created = provider.Write(StoreRef, Bytes("v1-secret"), null);
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("v1-secret");

        var replaced = provider.Write(StoreRef, Bytes("v2-secret"), created.ETag);

        replaced.Status.ShouldBe(PluginSecretWriteStatus.Written);
        replaced.ETag.ShouldNotBe(created.ETag);
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("v2-secret");
        provider.Describe(StoreRef).ETag.ShouldBe(replaced.ETag);
    }

    [Fact]
    public void Replace_WithAStaleOrMissingETag_IsRefused()
    {
        var provider = Provider();
        var created = provider.Write(StoreRef, Bytes("v1-secret"), null);
        provider.Write(StoreRef, Bytes("v2-secret"), created.ETag);

        provider.Write(StoreRef, Bytes("v3-secret"), created.ETag).Status.ShouldBe(PluginSecretWriteStatus.PreconditionFailed);
        provider.Write("datasource:acme:_pluginstore:weather:missing", Bytes("x"), "0000").Status.ShouldBe(PluginSecretWriteStatus.PreconditionFailed);
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("v2-secret");
    }

    [Fact]
    public void AnotherReplica_SeesTheReplacement_WithinTheCacheBound()
    {
        var replicaA = Provider();
        var replicaB = Provider();
        var created = replicaA.Write(StoreRef, Bytes("v1-secret"), null);
        Text(replicaB.GetSecretBytes(StoreRef)).ShouldBe("v1-secret");

        replicaA.Write(StoreRef, Bytes("v2-secret"), created.ETag);
        _time.Advance(DefaultEnvironmentSecretProvider.StoredSecretCacheTtl + TimeSpan.FromSeconds(1));

        Text(replicaB.GetSecretBytes(StoreRef)).ShouldBe("v2-secret");
    }

    [Fact]
    public void Describe_ReturnsMetadataOnly_AndTheETagIsNoDigestOfThePlaintext()
    {
        var provider = Provider();
        provider.Describe(StoreRef).Exists.ShouldBeFalse();
        var created = provider.Write(StoreRef, Bytes("v1-secret"), null);

        var metadata = provider.Describe(StoreRef);

        metadata.Exists.ShouldBeTrue();
        metadata.ETag.ShouldBe(created.ETag);
        var plaintextDigest = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Bytes("v1-secret")));
        plaintextDigest.ShouldNotStartWith(metadata.ETag!);
        metadata.ToString().ShouldNotContain("v1-secret");
    }

    [Fact]
    public void StoredAndMountedNamespaces_NeverShadowEachOther()
    {
        var provider = Provider();
        provider.Write(StoreRef, Bytes("stored"), null);
        var file = Path.Combine(_dir.Path, "autheris-datasource", "acme", "_pluginstore", "weather", "api-key");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "mounted");

        Should.Throw<KeyNotFoundException>(() => provider.GetSecretBytes(FileRef));
        Text(provider.GetSecretBytes(StoreRef)).ShouldBe("stored");
    }

    [Theory]
    [InlineData(FileRef)]
    [InlineData("datasource:acme:_gitsync:weather:api-key")]
    [InlineData("datasource:acme:weather:auth_secret")]
    [InlineData("datasource:acme:_pluginstore:weather:a:b")]
    [InlineData("datasource:acme:_pluginstore:we.ather:key")]
    [InlineData("forwardauth-secret")]
    public void PluginStoreWrites_AreConfinedToTheStoredPluginNamespace(string secretRef)
    {
        Should.Throw<ArgumentException>(() => Provider().Write(secretRef, Bytes("x"), null));
        _store.Rows.ShouldBeEmpty();
    }

    [Fact]
    public void GenericSecretWriteAndApiRegistration_CannotTouchTheStoredPluginNamespace()
    {
        Should.Throw<ArgumentException>(() => Provider().SetSecret(StoreRef, Bytes("x")));
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateApiClientRef(StoreRef, DatasourceSecretRefPolicy.DomainPrefix("acme")));
        _store.Rows.ShouldBeEmpty();
    }

    [Fact]
    public void DatasourceSecrets_StayWriteOnce()
    {
        var provider = Provider();
        provider.SetSecret("datasource:acme:weather:auth_secret", Bytes("one"));

        Should.Throw<ArgumentException>(() => provider.SetSecret("datasource:acme:weather:auth_secret", Bytes("two")));
        Text(provider.GetSecretBytes("datasource:acme:weather:auth_secret")).ShouldBe("one");
    }

    [Fact]
    public void ValueLimits_AreEnforced()
    {
        Should.Throw<ArgumentException>(() => Provider().Write(StoreRef, [], null));
        Should.Throw<ArgumentException>(() => Provider().Write(StoreRef, new byte[(16 * 1024) + 1], null));
    }

    [Fact]
    public void WithoutAKeyEncryptionKey_OutsideDevelopment_FailsClosed()
    {
        var provider = new DefaultEnvironmentSecretProvider(
            new ConfigurationBuilder().Build(), new TestHostEnvironment(Environments.Production), null, _dir.Path, _store, _time);

        provider.IsAvailable.ShouldBeFalse();
        Should.Throw<InvalidOperationException>(() => provider.Write(StoreRef, Bytes("x"), null));
        _store.Rows.ShouldBeEmpty();
    }

    [Fact]
    public void MountedPluginSecret_IsReReadAfterTheKubernetesDataLinkSwap()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // Kubernetes projected volume: key -> ..data/key, ..data -> ..<timestamp>; an update swaps ..data atomically.
        var folder = Path.Combine(_dir.Path, "autheris-datasource", "acme", "_plugin", "weather");
        var first = Path.Combine(folder, "..2026_12_18_v1");
        var second = Path.Combine(folder, "..2026_12_18_v2");
        Directory.CreateDirectory(first);
        Directory.CreateDirectory(second);
        File.WriteAllText(Path.Combine(first, "api-key"), "mounted-v1");
        File.WriteAllText(Path.Combine(second, "api-key"), "mounted-v2");
        var data = Path.Combine(folder, "..data");
        Directory.CreateSymbolicLink(data, "..2026_12_18_v1");
        File.CreateSymbolicLink(Path.Combine(folder, "api-key"), Path.Combine("..data", "api-key"));
        var provider = Provider();
        Text(provider.GetSecretBytes(FileRef)).ShouldBe("mounted-v1");

        var swap = Path.Combine(folder, "..data_tmp");
        Directory.CreateSymbolicLink(swap, "..2026_12_18_v2");
        Rename(swap, data).ShouldBe(0);

        Text(provider.GetSecretBytes(FileRef)).ShouldBe("mounted-v2");
    }
}
