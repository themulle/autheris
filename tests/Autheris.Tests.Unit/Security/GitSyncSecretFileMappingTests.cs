namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GitSyncSecretFileMappingTests : IDisposable
{
    private const string GitRef = "datasource:acme:_gitsync:weather:api-key";
    private readonly TempDirectory _dir = new();
    private readonly InMemoryDatasourceSecretStore _store = new();

    public void Dispose() => _dir.Dispose();

    private string Root => Path.Combine(_dir.Path, "autheris-datasource");

    private DefaultEnvironmentSecretProvider Provider(Dictionary<string, string?>? config = null)
    {
        var values = new Dictionary<string, string?> { ["DATASOURCE_SECRET_KEK"] = "0123456789abcdef0123456789abcdef-kek" };
        foreach (var (k, v) in config ?? [])
        {
            values[k] = v;
        }

        var cfg = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        return new DefaultEnvironmentSecretProvider(cfg, new TestHostEnvironment(Environments.Production), null, _dir.Path, _store);
    }

    private string WriteFile(string relative, string content)
    {
        var path = Path.Combine(Root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void GitSyncRef_ResolvesFromMountedFile_TrimmedTrailingNewline()
    {
        WriteFile("acme/weather/api-key", "file-secret-value\r\n \n");

        Encoding.UTF8.GetString(Provider().GetSecretBytes(GitRef)).ShouldBe("file-secret-value");
    }

    [Fact]
    public void GitSyncRef_UppercaseRef_ResolvesLowercaseFileOnly()
    {
        WriteFile("acme/weather/api-key", "v");

        Encoding.UTF8.GetString(Provider().GetSecretBytes("DATASOURCE:ACME:_GITSYNC:WEATHER:API-KEY")).ShouldBe("v");
    }

    [Fact]
    public void GitSyncRef_MissingFile_ThrowsKeyNotFound()
    {
        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes(GitRef));
    }

    [Fact]
    public void GitSyncRef_EmptyFile_ThrowsGeneric()
    {
        WriteFile("acme/weather/api-key", "\n");

        Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef));
    }

    [Theory]
    [InlineData("datasource:acme:_gitsync:..:api-key")]
    [InlineData("datasource:acme:_gitsync:weather:..")]
    [InlineData("datasource:acme:_gitsync:weather:a/b")]
    [InlineData("datasource:acme:_gitsync:weather:a\\b")]
    [InlineData("datasource:acme:_gitsync:weather:a.b")]
    [InlineData("datasource:acme:_gitsync:we.ather:key")]
    [InlineData("datasource:acme:_gitsync:weather:key:extra")]
    [InlineData("datasource:acme:_gitsync:weather")]
    [InlineData("datasource:ac/me:_gitsync:weather:key")]
    [InlineData("datasource:ac.me:_gitsync:weather:key")]
    public void GitSyncRef_DotDotSlashBackslashColonDotSegments_ThrowsKeyNotFound(string secretRef)
    {
        WriteFile("acme/weather/key", "v");
        WriteFile("secret", "outside");

        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes(secretRef));
    }

    [Fact]
    public void GitSyncRef_TrailingNewlineInRef_Rejected()
    {
        WriteFile("acme/weather/api-key", "v");

        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes(GitRef + "\n"));
    }

    [Fact]
    public void GitSyncRef_DirectoryOrOversizedFile_Rejected()
    {
        Directory.CreateDirectory(Path.Combine(Root, "acme", "weather", "api-key"));
        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes(GitRef));

        WriteFile("acme/weather/big", new string('x', 16 * 1024 + 1));
        Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes("datasource:acme:_gitsync:weather:big"));
    }

    [Fact]
    public void GitSyncRef_SymlinkOutsideRoot_Rejected()
    {
        var outside = Path.Combine(_dir.Path, "outside-secret");
        File.WriteAllText(outside, "stolen");
        Directory.CreateDirectory(Path.Combine(Root, "acme", "weather"));
        File.CreateSymbolicLink(Path.Combine(Root, "acme", "weather", "api-key"), outside);

        Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef));
    }

    [Fact]
    public void GitSyncRef_SymlinkedDirectoryOutsideRoot_Rejected()
    {
        var outsideDir = Path.Combine(_dir.Path, "outside-dir");
        Directory.CreateDirectory(Path.Combine(outsideDir, "weather"));
        File.WriteAllText(Path.Combine(outsideDir, "weather", "api-key"), "stolen");
        Directory.CreateDirectory(Root);
        Directory.CreateSymbolicLink(Path.Combine(Root, "acme"), outsideDir);

        Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef));
    }

    private string CreateIntermediateLinkLayout(string baseDir)
    {
        var outsideDir = Path.Combine(_dir.Path, "outside-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(outsideDir);
        File.WriteAllText(Path.Combine(outsideDir, "api-key"), "stolen");
        var weather = Path.Combine(baseDir, "weather");
        Directory.CreateDirectory(weather);
        Directory.CreateSymbolicLink(Path.Combine(weather, "..data"), outsideDir);
        File.CreateSymbolicLink(Path.Combine(weather, "api-key"), Path.Combine("..data", "api-key"));
        return Path.Combine(weather, "api-key");
    }

    [Fact]
    public void GitSyncRef_IntermediateDirectoryLinkOutsideRoot_Rejected()
    {
        if (!TryCreateLinks(() => CreateIntermediateLinkLayout(Path.Combine(Root, "acme"))))
        {
            return;
        }

        Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef));
    }

    [Fact]
    public void FileRef_IntermediateDirectoryLinkOutsideRoot_Rejected()
    {
        var secrets = Path.Combine(_dir.Path, "secrets");
        string? keyPath = null;
        if (!TryCreateLinks(() => keyPath = CreateIntermediateLinkLayout(secrets)))
        {
            return;
        }

        var provider = new DefaultEnvironmentSecretProvider(null, new TestHostEnvironment(Environments.Production), null, secrets, _store);

        Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes("file:" + keyPath));
    }

    [Fact]
    public async Task GitSyncRef_LinkLoop_RejectedFailClosed()
    {
        var weather = Path.Combine(Root, "acme", "weather");
        Directory.CreateDirectory(weather);
        if (!TryCreateLinks(() =>
            {
                File.CreateSymbolicLink(Path.Combine(weather, "a"), "b");
                File.CreateSymbolicLink(Path.Combine(weather, "b"), "a");
                File.CreateSymbolicLink(Path.Combine(weather, "api-key"), "a");
                return null;
            }))
        {
            return;
        }

        var task = Task.Run(() => Should.Throw<Exception>(() => Provider().GetSecretBytes(GitRef)));
        var ex = await task.WaitAsync(TimeSpan.FromSeconds(10));
        (ex is InvalidOperationException or KeyNotFoundException).ShouldBeTrue();
    }

    private static bool TryCreateLinks(Func<object?> create)
    {
        try
        {
            create();
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    [Fact]
    public void GitSyncRef_SymlinkInsideRoot_Accepted()
    {
        // Kubernetes projected volume layout: acme/weather/api-key -> ..data/api-key, ..data -> ..2026_ts
        var weather = Path.Combine(Root, "acme", "weather");
        Directory.CreateDirectory(Path.Combine(weather, "..2026_ts"));
        File.WriteAllText(Path.Combine(weather, "..2026_ts", "api-key"), "k8s-value\n");
        Directory.CreateSymbolicLink(Path.Combine(weather, "..data"), "..2026_ts");
        File.CreateSymbolicLink(Path.Combine(weather, "api-key"), Path.Combine("..data", "api-key"));

        Encoding.UTF8.GetString(Provider().GetSecretBytes(GitRef)).ShouldBe("k8s-value");
    }

    [Fact]
    public void GitSyncRef_NeverReadsStoreOrMemory()
    {
        var provider = Provider();
        provider.SetSecret("datasource:acme:t:weather:api-key", Encoding.UTF8.GetBytes("db"));

        Should.Throw<KeyNotFoundException>(() => provider.GetSecretBytes(GitRef));
        _store.Writes.ShouldNotBeEmpty();
        _store.FindCalls.ShouldBe(0);
    }

    [Fact]
    public void NonGitSyncDatasourceRef_NeverReadsFilesConfigOrEnv()
    {
        WriteFile("acme/weather/api-key", "file-value");
        const string ref2 = "datasource:acme:t:weather:api-key";
        var provider = Provider(new Dictionary<string, string?>
        {
            [ref2] = "config-value",
            ["DATASOURCE__ACME__T__WEATHER__API_KEY"] = "config-value"
        });

        Should.Throw<KeyNotFoundException>(() => provider.GetSecretBytes(ref2));
    }

    [Fact]
    public void SetSecret_GitSyncRef_Rejected()
    {
        var provider = Provider();

        Should.Throw<ArgumentException>(() => provider.SetSecret(GitRef, [1, 2, 3]));
        Should.Throw<ArgumentException>(() => provider.SetSecret(GitRef.ToUpperInvariant(), [1, 2, 3]));
        _store.TotalCalls.ShouldBe(0);
    }

    [Fact]
    public void GitSyncRef_OtherSourceOrOtherDomainFile_NotReachableFromSyncBinding()
    {
        WriteFile("acme/other/api-key", "other-source");
        WriteFile("evil/weather/api-key", "other-domain");
        var ownPrefix = DatasourceSecretRefPolicy.GitSyncSourcePrefix("acme", "weather");

        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateClientRef("datasource:acme:_gitsync:other:api-key", ownPrefix));
        Should.Throw<ArgumentException>(() => DatasourceSecretRefPolicy.ValidateClientRef("datasource:evil:_gitsync:weather:api-key", ownPrefix));
        Should.Throw<KeyNotFoundException>(() => Provider().GetSecretBytes("datasource:acme:_gitsync:weather:api-key"));
    }

    [Fact]
    public void GitSyncRef_InProduction_PassesConsumerPolicyAndResolvesTrimmedFileValue()
    {
        WriteFile("acme/weather/api-key", "provisioned-token\n");
        var provider = Provider();
        IHostEnvironment production = new TestHostEnvironment(Environments.Production);

        // The check the declarative HTTP executor and the OAuth2 token provider apply before resolving a persisted reference.
        Should.NotThrow(() => DatasourceSecretRefPolicy.ValidateClientRef(GitRef, DatasourceSecretRefPolicy.DomainPrefix("acme")));
        SecretReferenceResolver.Resolve(provider, GitRef, production, allowPlaintextInDevelopment: true, null, "declarative HTTP API credential")
            .ShouldBe("provisioned-token");
    }

    [Fact]
    public void GitSyncRef_UnreadableFile_ThrowsGenericWithoutPathOrRef()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var path = WriteFile("acme/weather/api-key", "v");
        File.SetUnixFileMode(path, UnixFileMode.None);
        if (Environment.UserName == "root")
        {
            return; // root can read mode-000 files
        }

        var ex = Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef));
        ex.Message.ShouldNotContain("weather");
        ex.Message.ShouldNotContain(_dir.Path);
    }

    [Fact]
    public async Task GitSyncRef_Fifo_RejectedWithoutBlocking()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var path = Path.Combine(Root, "acme", "weather", "api-key");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo", path) { RedirectStandardError = true }))
        {
            mk?.WaitForExit();
            if (mk is null || mk.ExitCode != 0)
            {
                return;
            }
        }

        var task = Task.Run(() => Should.Throw<InvalidOperationException>(() => Provider().GetSecretBytes(GitRef)));
        await task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task FileRef_Fifo_RejectedWithoutBlocking()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        var secrets = Path.Combine(_dir.Path, "secrets");
        Directory.CreateDirectory(secrets);
        var path = Path.Combine(secrets, "fifo-key");
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo", path) { RedirectStandardError = true }))
        {
            mk?.WaitForExit();
            if (mk is null || mk.ExitCode != 0)
            {
                return;
            }
        }

        var provider = new DefaultEnvironmentSecretProvider(null, new TestHostEnvironment(Environments.Production), null, secrets, _store);

        var task = Task.Run(() => Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes("file:" + path)));
        var ex = await task.WaitAsync(TimeSpan.FromSeconds(10));
        ex.Message.ShouldNotContain(secrets);
        ex.Message.ShouldNotContain("fifo-key");
    }

    [Fact]
    public void FileRef_EmptyFile_Rejected()
    {
        var secrets = Path.Combine(_dir.Path, "secrets");
        Directory.CreateDirectory(secrets);
        var path = Path.Combine(secrets, "empty-key");
        File.WriteAllBytes(path, []);
        var blank = Path.Combine(secrets, "blank-key");
        File.WriteAllText(blank, " \r\n");

        var provider = new DefaultEnvironmentSecretProvider(null, new TestHostEnvironment(Environments.Production), null, secrets, _store);

        var ex = Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes("file:" + path));
        ex.Message.ShouldNotContain(secrets);
        var blankEx = Should.Throw<InvalidOperationException>(() => provider.GetSecretBytes("file:" + blank));
        blankEx.Message.ShouldNotContain(secrets);
    }
}
