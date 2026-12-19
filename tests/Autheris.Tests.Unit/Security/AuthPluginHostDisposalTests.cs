namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Plugins.Auth;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Plugins;
using Autheris.Domain.Plugins.Auth;
using Autheris.Infrastructure.Plugins;
using Autheris.Infrastructure.Plugins.Auth;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Regression tests for AuthPluginHost collectible ALC unloading and disposal races.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuthPluginHostDisposalTests
{
    private static AuthPluginHost CreateDevHost(string? dir = null, int executionTimeoutMilliseconds = 30000, TimeSpan? drainTimeout = null)
    {
        var options = new GatewayOptions
        {
            Plugins = new PluginsOptions
            {
                Directory = dir ?? string.Empty,
                RequireIntegrityManifest = false,
                Auth = new AuthPluginOptions
                {
                    Enabled = true,
                    AllowRoleEnrichment = true,
                    AllowAuthorizationHooks = true,
                    ExecutionTimeoutMilliseconds = executionTimeoutMilliseconds
                }
            }
        };

        var services = new ServiceCollection();
        services.AddSingleton<IHostEnvironment>(new DevEnvironment());
        return new AuthPluginHost(
            Options.Create(options),
            NSubstitute.Substitute.For<Autheris.Application.Audit.IAuditWriter>(),
            NullLogger<AuthPluginHost>.Instance,
            serviceProvider: services.BuildServiceProvider())
        {
            DrainTimeout = drainTimeout ?? AuthPluginHost.DefaultDrainTimeout
        };
    }

    private static PluginSecurityContext CreateSecurityContext() => new()
    {
        UserSid = new Sid("S-1-5-21-1000-2000-3000-1001"),
        GroupSids = new HashSet<Sid>(),
        ExistingRoles = new HashSet<string>(StringComparer.Ordinal),
        Claims = [],
        AuthenticationScheme = "Bearer"
    };

    private static PluginAuthorizationContext CreateAuthorizationContext() => new()
    {
        UserSid = new Sid("S-1-5-21-1000-2000-3000-1001"),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(StringComparer.Ordinal),
        TableIdentifier = new TableIdentifier("sales", "public", "orders")
    };

    [Fact]
    public void LoadPluginsFromDirectory_WithNonPluginDll_UnloadsUnusedContextAndLeavesContextsClean()
    {
        var dir = Path.Combine(Path.GetTempPath(), "autheris_alc_nonplugin_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // Copy a valid .NET assembly containing no auth plugin types.
            var sourceDll = typeof(Sid).Assembly.Location;
            File.Copy(sourceDll, Path.Combine(dir, "Autheris.Domain.Dependency.dll"));

            using var host = CreateDevHost(dir);

            var (loadedCount, alreadyUnloaded, weakAlc) = LoadNonPluginAssembly(host, dir);

            loadedCount.ShouldBe(0);
            host.LoadedContextCount.ShouldBe(0);
            alreadyUnloaded.ShouldBeTrue();

            if (weakAlc is not null)
            {
                for (var attempt = 0; attempt < 10 && weakAlc.IsAlive; attempt++)
                {
                    GC.Collect();
                    GC.WaitForPendingFinalizers();
                    GC.Collect();
                }

                weakAlc.IsAlive.ShouldBeFalse();
            }
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, true);
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (int LoadedCount, bool AlreadyUnloaded, WeakReference? AlcRef) LoadNonPluginAssembly(AuthPluginHost host, string dir)
    {
        var count = host.LoadPluginsFromDirectory(dir);
        var alc = AssemblyLoadContext.All
            .OfType<PluginAssemblyLoadContext>()
            .FirstOrDefault(c => c.Assemblies.Any(a => string.Equals(a.GetName().Name, "Autheris.Domain", StringComparison.Ordinal)));

        if (alc is null)
        {
            return (count, true, null);
        }

        // AssemblyLoadContext.Unloading fires only on the first Unload() call; if LoadPluginsFromDirectory
        // already unloaded the unused context, calling Unload() here must not fire Unloading again.
        var firedHere = false;
        alc.Unloading += _ => firedHere = true;
        alc.Unload();

        return (count, !firedHere, new WeakReference(alc));
    }

    [Fact]
    public void LoadPluginsFromDirectory_WithCorruptDll_UnloadsContextAndLeavesContextsClean()
    {
        var dir = Path.Combine(Path.GetTempPath(), "autheris_alc_corrupt_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllBytes(Path.Combine(dir, "corrupt_native.dll"), [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00]);

            using var host = CreateDevHost(dir);
            var loadedCount = host.LoadPluginsFromDirectory(dir);

            loadedCount.ShouldBe(0);
            host.LoadedContextCount.ShouldBe(0);
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, true);
            }
        }
    }

    [Fact]
    public async Task EnrichRolesAsync_AfterDispose_DoesNotThrowAndFailsClosedWithoutInvokingPlugins()
    {
        var host = CreateDevHost();
        var provider = new CountingRoleProvider("test_role_provider");
        host.RegisterRoleProvider(provider);

        host.Dispose();

        PluginRoleEnrichmentExecutionResult? result = null;
        await Should.NotThrowAsync(async () =>
            result = await host.EnrichRolesAsync(CreateSecurityContext(), CancellationToken.None));

        result.ShouldNotBeNull().IsSuccess.ShouldBeFalse();
        Volatile.Read(ref provider.InvocationCount).ShouldBe(0);
    }

    [Fact]
    public async Task EvaluateAuthorizationHooksAsync_AfterDispose_DoesNotThrowAndFailsClosedWithoutInvokingPlugins()
    {
        var host = CreateDevHost();
        var hook = new CountingAuthorizationHook("test_authz_hook");
        host.RegisterAuthorizationHook(hook);

        host.Dispose();

        PluginAuthorizationResult? result = null;
        await Should.NotThrowAsync(async () =>
            result = await host.EvaluateAuthorizationHooksAsync(CreateAuthorizationContext(), CancellationToken.None));

        result.ShouldNotBeNull().Outcome.ShouldBe(PluginAuthorizationOutcome.Deny);
        Volatile.Read(ref hook.InvocationCount).ShouldBe(0);
    }

    [Fact]
    public void Dispose_CalledTwice_IsIdempotent()
    {
        var host = CreateDevHost();
        host.RegisterRoleProvider(new CountingRoleProvider("role_provider"));
        host.RegisterAuthorizationHook(new CountingAuthorizationHook("authz_hook"));

        Should.NotThrow(() =>
        {
            host.Dispose();
            host.Dispose();
        });
    }

    [Fact]
    public async Task Dispose_WaitsForInFlightInvocationBeforeDisposingInvoker()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // Only `release` may end the in-flight invocation (#1981). With a finite execution timeout or the 5 s production drain
        // bound, a starved thread pool can delay the probe loop below until the invocation has timed out or Dispose() has
        // stopped draining, and Dispose() then completes legitimately before the assertion runs. An effectively unbounded
        // execution timeout (Timeout.Infinite is fail-closed and cancels immediately) and an infinite drain make the
        // assertion deterministic: Dispose() cannot complete, and so cannot dispose the invoker, until `release` is set.
        var host = CreateDevHost(executionTimeoutMilliseconds: int.MaxValue, drainTimeout: Timeout.InfiniteTimeSpan);
        host.RegisterRoleProvider(new BlockingRoleProvider(entered, release));

        var enrichTask = host.EnrichRolesAsync(CreateSecurityContext(), CancellationToken.None).AsTask();
        await entered.Task.WaitAsync(WaitHelper.HangGuard);

        // Dispose() blocks while it drains; a dedicated thread keeps it from occupying a thread-pool thread the probe loop needs.
        var disposeTask = Task.Factory.StartNew(host.Dispose, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        // Wait until Dispose() has flipped _disposed and entered the drain loop; probe authz hooks (no blocking hook registered)
        // so the probe itself never blocks on BlockingRoleProvider if it runs before _disposed flips.
        await WaitHelper.WaitUntil(async () =>
        {
            var probe = await host.EvaluateAuthorizationHooksAsync(CreateAuthorizationContext(), CancellationToken.None);
            return probe.Outcome == PluginAuthorizationOutcome.Deny;
        }, WaitHelper.HangGuard, "Dispose did not enter draining state in time.");

        disposeTask.IsCompleted.ShouldBeFalse();

        release.TrySetResult();

        var result = await enrichTask.WaitAsync(WaitHelper.HangGuard);
        await disposeTask.WaitAsync(WaitHelper.HangGuard);

        result.IsSuccess.ShouldBeTrue();
    }

    private sealed class DevEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = Directory.GetCurrentDirectory();
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private sealed class CountingRoleProvider(string name) : IPluginRoleProvider
    {
        public int InvocationCount;
        public string Name => name;

        public ValueTask<PluginRoleEnrichmentResult> EnrichRolesAsync(PluginSecurityContext context, CancellationToken ct)
        {
            Interlocked.Increment(ref InvocationCount);
            return ValueTask.FromResult(new PluginRoleEnrichmentResult(["Reader"], []));
        }
    }

    private sealed class CountingAuthorizationHook(string name) : IPluginAuthorizationHook
    {
        public int InvocationCount;
        public string HookName => name;
        public int Order => 0;

        public ValueTask<PluginAuthorizationResult> EvaluateAccessAsync(PluginAuthorizationContext context, CancellationToken ct)
        {
            Interlocked.Increment(ref InvocationCount);
            return ValueTask.FromResult(PluginAuthorizationResult.Allow());
        }
    }

    private sealed class BlockingRoleProvider(TaskCompletionSource entered, TaskCompletionSource release) : IPluginRoleProvider
    {
        public string Name => "blocking_role_provider";

        public async ValueTask<PluginRoleEnrichmentResult> EnrichRolesAsync(PluginSecurityContext context, CancellationToken ct)
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
            return PluginRoleEnrichmentResult.Empty;
        }
    }
}
