namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Plugins;
using Autheris.Infrastructure.Plugins.Auth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>#1857: the one trust gate shared by <see cref="PluginManager"/> and <see cref="AuthPluginHost"/>.</summary>
public sealed class TrustedPluginDirectoryTests : IDisposable
{
    private static readonly byte[] PluginBytes = [0x4d, 0x5a, 0x90, 0x00, 0x01];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris_trusted_dir_" + Guid.NewGuid().ToString("N"));

    public TrustedPluginDirectoryTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void Missing_or_empty_directory_yields_nothing_to_load()
    {
        TrustedPluginDirectory.Open(null, new PluginsOptions(), isDevelopment: false, NullLogger.Instance, "plugin").ShouldBeNull();
        TrustedPluginDirectory.Open(Path.Combine(_dir, "absent"), new PluginsOptions(), isDevelopment: false, NullLogger.Instance, "plugin").ShouldBeNull();
        TrustedPluginDirectory.Open(_dir, new PluginsOptions(), isDevelopment: false, NullLogger.Instance, "plugin").ShouldBeNull();
    }

    [Fact]
    public void Assemblies_are_discovered_in_ordinal_order()
    {
        File.WriteAllBytes(Path.Combine(_dir, "b.dll"), PluginBytes);
        File.WriteAllBytes(Path.Combine(_dir, "B.dll"), PluginBytes);
        File.WriteAllBytes(Path.Combine(_dir, "a.dll"), PluginBytes);

        var directory = TrustedPluginDirectory.Open(_dir, TrustAll("a.dll", "b.dll", "B.dll"), isDevelopment: false, NullLogger.Instance, "plugin")!;

        directory.AssemblyFiles.Select(Path.GetFileName).ShouldBe(["B.dll", "a.dll", "b.dll"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Signed_module_directories_are_never_plugin_candidates()
    {
        var moduleDir = Path.Combine(_dir, "openmetadata");
        Directory.CreateDirectory(moduleDir);
        File.WriteAllText(Path.Combine(moduleDir, "module.json"), "{}");
        File.WriteAllBytes(Path.Combine(moduleDir, "Module.dll"), PluginBytes);
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);

        var directory = TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin")!;

        directory.AssemblyFiles.Select(Path.GetFileName).ShouldBe(["Plugin.dll"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Listed_plugins_that_are_not_present_are_fatal_outside_development()
    {
        // directory missing, directory empty, and a listed file that is absent or skipped as a signed module
        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(Path.Combine(_dir, "absent"), TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin"));
        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin"));

        File.WriteAllBytes(Path.Combine(_dir, "Other.dll"), PluginBytes);
        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, TrustAll("Other.dll", "Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin"))
            .Message.ShouldContain("Plugin.dll");

        // Development and an unconfigured list keep the lenient behaviour
        TrustedPluginDirectory.Open(Path.Combine(_dir, "absent"), TrustAll("Plugin.dll"), isDevelopment: true, NullLogger.Instance, "plugin").ShouldBeNull();
    }

    [Theory]
    [InlineData("module.json", "Plugin.dll")]
    [InlineData("acme/module.json", "acme/Plugin.dll")]
    [Trait("Category", "Security")]
    public void Listed_plugins_that_a_module_file_hides_are_fatal_outside_development(string moduleFile, string plugin)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(_dir, plugin))!);
        File.WriteAllBytes(Path.Combine(_dir, plugin), PluginBytes);
        TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin").ShouldNotBeNull();

        File.WriteAllText(Path.Combine(_dir, moduleFile), string.Empty);

        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin"))
            .Message.ShouldContain("Plugin.dll");
        TrustedPluginDirectory.Open(_dir, new PluginsOptions(), isDevelopment: false, NullLogger.Instance, "plugin").ShouldBeNull("a directory with modules only needs no list");
    }

    [Theory]
    [InlineData("libacme.so", "libacme.so")]
    [InlineData("runtimes/linux-x64/native/libacme.so.1", "runtimes/linux-x64/native/libacme.so.1")]
    [InlineData("runtimes/osx/native/libacme.dylib", "libacme.dylib")]
    [Trait("Category", "Security")]
    public void Listed_native_libraries_only_have_to_exist(string file, string entry)
    {
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);
        var options = TrustAll("Plugin.dll", entry);
        Should.Throw<SecurityException>(() => TrustedPluginDirectory.Open(_dir, options, isDevelopment: false, NullLogger.Instance, "plugin"))
            .Message.ShouldContain(entry);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(_dir, file))!);
        File.WriteAllBytes(Path.Combine(_dir, file), PluginBytes);

        var directory = TrustedPluginDirectory.Open(_dir, options, isDevelopment: false, NullLogger.Instance, "plugin")!;
        directory.AssemblyFiles.Select(Path.GetFileName).ShouldBe(["Plugin.dll"]);
        directory.TrustList!.TryGetExpectedHash(Path.Combine(_dir, file), out _).ShouldBeTrue();
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [Trait("Category", "Security")]
    public void Types_that_cannot_be_loaded_are_fatal_for_an_assembly_with_plugin_contracts(bool usesContracts, bool fatal)
    {
        var path = Path.Combine(_dir, "Plugin.dll");
        WriteAssemblyWithAMissingDependency(path, usesContracts ? typeof(Autheris.Application.Plugins.Auth.IPluginAuthorizationHook) : typeof(IDisposable));
        var plugins = new PluginsOptions { TrustedPluginHashes = new Dictionary<string, string> { ["Plugin.dll"] = Sha256(File.ReadAllBytes(path)) } };
        using var host = new AuthPluginHost(Options.Create(new GatewayOptions { Plugins = plugins }), new Autheris.Tests.Common.Fakes.InMemoryAuditWriter());

        if (fatal)
        {
            Should.Throw<SecurityException>(() => host.LoadPluginsFromDirectory(_dir)).Message.ShouldContain("Plugin.dll");
        }
        else
        {
            host.LoadPluginsFromDirectory(_dir).ShouldBe(0);
        }

        using var development = new AuthPluginHost(
            Options.Create(new GatewayOptions { Plugins = plugins }), new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(), serviceProvider: DevelopmentServices());
        development.LoadPluginsFromDirectory(_dir).ShouldBe(0);
    }

    /// <summary>One abstract type that implements <paramref name="contract"/> and derives from a class of an assembly that does not exist.</summary>
    private static void WriteAssemblyWithAMissingDependency(string path, Type contract)
    {
        var missing = new System.Reflection.Emit.PersistedAssemblyBuilder(new System.Reflection.AssemblyName("Contoso.Missing"), typeof(object).Assembly);
        var missingBase = missing.DefineDynamicModule("Contoso.Missing").DefineType("Contoso.Base", System.Reflection.TypeAttributes.Public | System.Reflection.TypeAttributes.Abstract);
        missingBase.CreateType();
        var plugin = new System.Reflection.Emit.PersistedAssemblyBuilder(new System.Reflection.AssemblyName("Contoso.Plugin" + Guid.NewGuid().ToString("N")), typeof(object).Assembly);
        var hook = plugin.DefineDynamicModule("Contoso.Plugin").DefineType(
            "Contoso.Hook", System.Reflection.TypeAttributes.Public | System.Reflection.TypeAttributes.Abstract, missingBase, [contract]);
        hook.CreateType();
        plugin.Save(path);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void No_trust_anchor_outside_development_is_fatal_even_with_a_local_manifest()
    {
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);
        File.WriteAllText(Path.Combine(_dir, "manifest.json"), $"{{\"Plugin.dll\":\"{Sha256(PluginBytes)}\"}}");

        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, new PluginsOptions(), isDevelopment: false, NullLogger.Instance, "plugin"));
        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, new PluginsOptions { RequireIntegrityManifest = true }, isDevelopment: true, NullLogger.Instance, "plugin"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Manifest_contradicting_the_configured_hashes_is_fatal()
    {
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);
        File.WriteAllText(Path.Combine(_dir, "manifest.json"), $"{{\"Plugin.dll\":\"{new string('0', 64)}\"}}");

        Should.Throw<SecurityException>(() =>
            TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Unparsable_manifest_is_fatal_for_both_plugin_hosts()
    {
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);
        File.WriteAllText(Path.Combine(_dir, "manifest.json"), "{ not json");
        var options = Options.Create(new GatewayOptions { Plugins = TrustAll("Plugin.dll") });

        Should.Throw<SecurityException>(() =>
            new PluginManager(NullLogger<PluginManager>.Instance, DevelopmentServices(), options).LoadPluginsFromDirectory(_dir));
        Should.Throw<SecurityException>(() =>
            new AuthPluginHost(options, NSubstitute.Substitute.For<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginHost>.Instance, DevelopmentServices()).LoadPluginsFromDirectory(_dir));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Verified_bytes_are_returned_and_a_changed_file_is_rejected()
    {
        var path = Path.Combine(_dir, "Plugin.dll");
        File.WriteAllBytes(path, PluginBytes);
        var directory = TrustedPluginDirectory.Open(_dir, TrustAll("Plugin.dll"), isDevelopment: false, NullLogger.Instance, "plugin")!;

        directory.ReadVerifiedAssembly(directory.AssemblyFiles[0]).ShouldBe(PluginBytes);

        File.WriteAllBytes(path, [.. PluginBytes, 0x02]);
        Should.Throw<SecurityException>(() => directory.ReadVerifiedAssembly(directory.AssemblyFiles[0]));
    }

    [Fact]
    public void Development_without_anchor_loads_unverified_with_a_warning()
    {
        File.WriteAllBytes(Path.Combine(_dir, "Plugin.dll"), PluginBytes);
        var logger = new RecordingLogger();

        var directory = TrustedPluginDirectory.Open(_dir, new PluginsOptions(), isDevelopment: true, logger, "plugin")!;

        directory.TrustList.ShouldBeNull();
        logger.Warnings.ShouldContain(m => m.Contains("WITHOUT integrity verification", StringComparison.Ordinal));
    }

    [Fact]
    public void Development_is_read_only_from_the_host_environment()
    {
        TrustedPluginDirectory.IsDevelopment(null).ShouldBeFalse();
        TrustedPluginDirectory.IsDevelopment(new ServiceCollection().BuildServiceProvider()).ShouldBeFalse();
        TrustedPluginDirectory.IsDevelopment(DevelopmentServices()).ShouldBeTrue();
    }

    private PluginsOptions TrustAll(params string[] files)
    {
        var hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            hashes[file] = Sha256(PluginBytes);
        }

        return new PluginsOptions { TrustedPluginHashes = hashes };
    }

    private static string Sha256(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    private static ServiceProvider DevelopmentServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IHostEnvironment>(new DevelopmentEnvironment());
        return services.BuildServiceProvider();
    }

    private sealed class DevelopmentEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = Directory.GetCurrentDirectory();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<string> Warnings { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
            {
                Warnings.Add(formatter(state, exception));
            }
        }
    }
}
