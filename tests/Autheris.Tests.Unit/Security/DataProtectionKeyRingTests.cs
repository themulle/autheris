namespace Autheris.Tests.Unit.Security;

using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using Autheris.Api.Extensions.DependencyInjection.StartupChecks;
using Autheris.Api.Security;
using Autheris.Tests.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>#1735: one Data Protection registration, one key ring location shared by all replicas.</summary>
public sealed class DataProtectionKeyRingTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-dp-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // best effort cleanup of the temp key directories
        }
    }

    private static GatewayOptions Options(string? gatewayDir, string? basicAuthDir = null) =>
        new()
        {
            DataProtection = new DataProtectionKeyRingOptions { KeyDirectory = gatewayDir },
            Authentication = new AuthenticationOptions
            {
                BasicAuth = new BasicAuthOptions { Session = new BasicAuthSessionOptions { KeyDirectory = basicAuthDir } },
            },
        };

    private static ServiceProvider Host(GatewayOptions options)
    {
        var services = new ServiceCollection();
        services.AddAutherisDataProtection(options);
        return services.BuildServiceProvider();
    }

    private static DataProtectionProductCursorProtector Cursor(ServiceProvider provider) =>
        new(provider.GetRequiredService<IDataProtectionProvider>());

    [Trait("Category", "Security")]
    [Fact]
    public void CursorSealedByOneHost_IsAcceptedByASecondHostSharingTheKeyDirectory()
    {
        var dir = Path.Combine(_root, "shared");
        using var first = Host(Options(dir));
        using var second = Host(Options(dir));

        var sealedCursor = Cursor(first).Protect("payload-1");

        Cursor(second).TryUnprotect(sealedCursor, out var payload).ShouldBeTrue();
        payload.ShouldBe("payload-1");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void CursorSealedByOneHost_IsRejectedByAHostWithAnotherKeyDirectory()
    {
        using var first = Host(Options(Path.Combine(_root, "a")));
        using var second = Host(Options(Path.Combine(_root, "b")));

        var sealedCursor = Cursor(first).Protect("payload-1");

        Cursor(second).TryUnprotect(sealedCursor, out _).ShouldBeFalse();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void LegacyBasicAuthKeyDirectory_StillSharesTheKeyRing()
    {
        var dir = Path.Combine(_root, "legacy");
        using var first = Host(Options(null, dir));
        using var second = Host(Options(dir));

        Cursor(second).TryUnprotect(Cursor(first).Protect("p"), out _).ShouldBeTrue();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void ConflictingDirectories_FailClosed_AndEqualOnesAreAccepted()
    {
        var ex = Should.Throw<ValidationException>(() => DataProtectionKeyRing.ResolveKeyDirectory(Options("/keys/a", "/keys/b")));
        ex.Message.ShouldContain("Gateway:DataProtection:KeyDirectory");
        Should.Throw<ValidationException>(() => Host(Options("/keys/a", "/keys/b")));

        DataProtectionKeyRing.ResolveKeyDirectory(Options("/keys/a", "/keys/a/")).ShouldBe("/keys/a");
        DataProtectionKeyRing.ResolveKeyDirectory(Options(null, null)).ShouldBeNull();
        DataProtectionKeyRing.ResolveKeyDirectory(Options("  ", "/keys/b")).ShouldBe("/keys/b");
    }

    private static void RunCheck(GatewayOptions options, string environment) =>
        GatewayStartupChecks.DataProtectionKeyRing(new StartupCheckContext(options, new TestHostEnvironment(environment), _ => null, null));

    private static GatewayOptions WithTopology(string? directory, int replicas, bool multiNode, string? legacyDirectory = null)
    {
        // the startup check only requires a configured key encryption certificate (#1780); loading it is covered by DataProtectionKeyEncryptionTests
        var baseOptions = Options(directory, legacyDirectory);
        return new GatewayOptions
        {
            DataProtection = new DataProtectionKeyRingOptions
            {
                KeyDirectory = baseOptions.DataProtection.KeyDirectory,
                Certificate = new DataProtectionCertificateOptions { Path = "/certs/dp.pfx" },
            },
            Authentication = baseOptions.Authentication,
            HighAvailability = new HighAvailabilityOptions { Replicas = replicas, MultiNodeClusterMode = multiNode },
        };
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(2, false, "Production")]
    [InlineData(3, false, "Development")]
    [InlineData(1, true, "Production")]
    [InlineData(1, true, "Development")]
    public void MultipleReplicasWithoutDirectory_FailClosed(int replicas, bool multiNode, string environment)
    {
        var ex = Should.Throw<ValidationException>(() => RunCheck(WithTopology(null, replicas, multiNode), environment));

        ex.Message.ShouldBe(DataProtectionKeyRing.MultiReplicaFailure);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void BlankDirectoryWithMultipleReplicas_FailsClosed() =>
        Should.Throw<ValidationException>(() => RunCheck(WithTopology("  ", 2, false), "Production"));

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(2, false)]
    [InlineData(1, true)]
    public void MultipleReplicasWithDirectory_Start(int replicas, bool multiNode) =>
        Should.NotThrow(() => RunCheck(WithTopology(Path.Combine(_root, "shared"), replicas, multiNode), "Production"));

    [Trait("Category", "Security")]
    [Fact]
    public void LegacyDirectoryAlsoSatisfiesMultipleReplicas() =>
        Should.NotThrow(() => RunCheck(WithTopology(null, 2, false, Path.Combine(_root, "legacy-dir")), "Production"));

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public void SingleInstanceWithoutDirectory_OnlyWarns(string environment) =>
        Should.NotThrow(() => RunCheck(WithTopology(null, 1, false), environment));

    [Trait("Category", "Security")]
    [Fact]
    public void WritableDirectory_PassesTheProbe_CreatesItAndLeavesNoFile()
    {
        var dir = Path.Combine(_root, "probe-ok");

        Should.NotThrow(() => RunCheck(WithTopology(dir, 1, false), "Production"));

        Directory.Exists(dir).ShouldBeTrue();
        Directory.GetFileSystemEntries(dir).ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UnwritableDirectory_FailsClosed_NamingTheDirectory()
    {
        // a regular file in place of the directory makes both creation and the probe fail on every platform and for root
        Directory.CreateDirectory(_root);
        var blocker = Path.Combine(_root, "not-a-directory");
        File.WriteAllText(blocker, "x");

        var ex = Should.Throw<ValidationException>(() => RunCheck(WithTopology(blocker, 2, false), "Production"));

        ex.Message.ShouldContain(blocker);
        ex.Message.ShouldContain("not writable");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void UnwritableDirectory_FailureLeaksNoExceptionDetail()
    {
        Directory.CreateDirectory(_root);
        var blocker = Path.Combine(_root, "blocked");
        File.WriteAllText(blocker, "x");

        var ex = Should.Throw<ValidationException>(() => DataProtectionKeyRing.EnsureWritable(blocker));

        // fixed text plus the configured directory: no inner exception, no OS error text, no probe file name
        ex.InnerException.ShouldBeNull();
        ex.Message.ShouldBe(
            $"Gateway:DataProtection:KeyDirectory '{blocker}' is not writable by the gateway process; the key ring needs a writable shared volume (check ownership and mode for the container user).");
        ex.Message.ShouldNotContain(".write-probe-");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void MultiReplicaFailure_NamesOnlyConfigurationKeys()
    {
        var options = WithTopology(null, 3, false, legacyDirectory: "   ");

        var ex = Should.Throw<ValidationException>(() => RunCheck(options, "Production"));

        ex.Message.ShouldBe(DataProtectionKeyRing.MultiReplicaFailure);
        ex.InnerException.ShouldBeNull();
        ex.Message.ShouldNotContain("3");
    }
}
