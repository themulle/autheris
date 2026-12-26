namespace Autheris.Tests.Unit.Plugins.Auth;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Plugins;
using Autheris.Infrastructure.Plugins;
using Autheris.Infrastructure.Plugins.Auth;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GuardedPluginInvokerSecurityTests
{
    [Fact]
    public async Task InvokeAsync_SynchronouslyBlockingPlugin_ReturnsTimeoutWithinBudget()
    {
        var fakeTime = new TrackingTimeProvider();
        using var invoker = new GuardedPluginInvoker(fakeTime, NullLogger<GuardedPluginInvoker>.Instance);
        var timeout = TimeSpan.FromMilliseconds(150);
        using var gate = new ManualResetEventSlim(false);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var invokeTask = invoker.InvokeAsync(
            "blocking-plugin",
            "role_enrichment",
            timeout,
            _ =>
            {
                started.TrySetResult();
                gate.Wait(TimeSpan.FromSeconds(30), CancellationToken.None);
                return ValueTask.FromResult((true, string.Empty));
            },
            (errCode, _) => (false, errCode),
            CancellationToken.None).AsTask();

        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(30));

            // The WaitAsync timer is armed after the plugin task starts; advance only once both the timeout CTS and the WaitAsync timer exist.
            await WaitHelper.WaitUntil(() => fakeTime.PendingTimers >= 2, WaitHelper.HangGuard, "timeout CTS and WaitAsync timers must both be armed");

            fakeTime.Advance(timeout - TimeSpan.FromTicks(1));
            invokeTask.IsCompleted.ShouldBeFalse();

            fakeTime.Advance(TimeSpan.FromTicks(1));
            var (ok, code) = await invokeTask.WaitAsync(TimeSpan.FromSeconds(30));

            gate.IsSet.ShouldBeFalse();
            ok.ShouldBeFalse();
            code.ShouldBe("AUTH_PLUGIN_TIMEOUT");
        }
        finally
        {
            gate.Set();
        }
    }

    [Fact]
    public async Task InvokeAsync_ConcurrencyBulkhead_FailsClosedWhenExceeded()
    {
        using var invoker = new GuardedPluginInvoker(
            TimeProvider.System,
            NullLogger<GuardedPluginInvoker>.Instance,
            maxConcurrencyPerPlugin: 1,
            maxAbandonedCallsPerPlugin: 4);

        using var gate = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var firstCall = invoker.InvokeAsync(
            "bulkhead-plugin",
            "role_enrichment",
            TimeSpan.FromSeconds(5),
            _ =>
            {
                entered.TrySetResult();
                gate.Wait(TimeSpan.FromSeconds(5), CancellationToken.None);
                return ValueTask.FromResult((true, "OK"));
            },
            (errCode, _) => (false, errCode),
            CancellationToken.None).AsTask();

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));

        try
        {
            var secondResult = await invoker.InvokeAsync(
                "bulkhead-plugin",
                "role_enrichment",
                TimeSpan.FromSeconds(5),
                _ => ValueTask.FromResult((true, "OK")),
                (errCode, _) => (false, errCode),
                CancellationToken.None);

            secondResult.Item1.ShouldBeFalse();
            secondResult.Item2.ShouldBe("AUTH_PLUGIN_FAILED");
        }
        finally
        {
            gate.Set();
        }

        var firstResult = await firstCall.WaitAsync(TimeSpan.FromSeconds(30));
        firstResult.Item1.ShouldBeTrue();
    }

    [Fact]
    public async Task InvokeAsync_AbandonedCallsCircuit_OpensAndRecoversAfterCompletion()
    {
        using var invoker = new GuardedPluginInvoker(
            TimeProvider.System,
            NullLogger<GuardedPluginInvoker>.Instance,
            maxConcurrencyPerPlugin: 4,
            maxAbandonedCallsPerPlugin: 2);

        using var stuckGate = new ManualResetEventSlim(false);
        var stuckCount = 0;
        var twoEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            for (var i = 0; i < 2; i++)
            {
                var r = await invoker.InvokeAsync(
                    "stalling-plugin",
                    "authorization_hook",
                    TimeSpan.FromMilliseconds(50),
                    _ =>
                    {
                        if (Interlocked.Increment(ref stuckCount) == 2)
                        {
                            twoEntered.TrySetResult();
                        }

                        stuckGate.Wait(TimeSpan.FromSeconds(5), CancellationToken.None);
                        return ValueTask.FromResult((true, "OK"));
                    },
                    (errCode, _) => (false, errCode),
                    CancellationToken.None);

                r.Item1.ShouldBeFalse();
                r.Item2.ShouldBe("AUTH_PLUGIN_TIMEOUT");
            }

            await twoEntered.Task.WaitAsync(TimeSpan.FromSeconds(30));

            var invokedWhileOpen = false;
            var sw = Stopwatch.StartNew();
            var circuitOpenResult = await invoker.InvokeAsync(
                "stalling-plugin",
                "authorization_hook",
                TimeSpan.FromSeconds(5),
                _ =>
                {
                    invokedWhileOpen = true;
                    return ValueTask.FromResult((true, "OK"));
                },
                (errCode, _) => (false, errCode),
                CancellationToken.None);
            sw.Stop();

            invokedWhileOpen.ShouldBeFalse();
            circuitOpenResult.Item1.ShouldBeFalse();
            circuitOpenResult.Item2.ShouldBe("AUTH_PLUGIN_FAILED");
            // Fail-fast is proven against the 5 s call budget; a 1 s wall-clock bound flaked on loaded CI runners (#1701).
            sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(4));
        }
        finally
        {
            stuckGate.Set();
        }

        await Autheris.Tests.Common.WaitHelper.WaitUntil(async () =>
        {
            var probe = await invoker.InvokeAsync(
                "stalling-plugin",
                "authorization_hook",
                TimeSpan.FromSeconds(30),
                _ => ValueTask.FromResult((true, "OK")),
                (errCode, _) => (false, errCode),
                CancellationToken.None);
            return probe.Item1;
        }, TimeSpan.FromSeconds(5), "circuit did not recover after abandoned calls completed");
    }

    [Fact]
    public async Task PluginManager_ExecuteActionAsync_SynchronouslyBlockingHandler_TimesOutAndHonorsBulkhead()
    {
        var timeout = TimeSpan.FromMilliseconds(120);
        using var manager = new PluginManager(
            NullLogger<PluginManager>.Instance,
            serviceProvider: null,
            options: null,
            timeProvider: TimeProvider.System,
            actionTimeout: timeout,
            maxConcurrencyPerPlugin: 1,
            maxAbandonedCallsPerPlugin: 2);

        using var gate = new ManualResetEventSlim(false);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.RegisterActionHandler(new BlockingActionHandler("slow.action", _ =>
        {
            entered.TrySetResult();
            gate.Wait(TimeSpan.FromSeconds(5), CancellationToken.None);
        }));

        var ctx = new PluginActionContext("slow.action", new Dictionary<string, object?>());

        var sw = Stopwatch.StartNew();
        PluginActionResult firstResult;
        try
        {
            firstResult = await manager.ExecuteActionAsync("slow.action", ctx);
            sw.Stop();

            firstResult.Success.ShouldBeFalse();
            firstResult.ErrorMessage.ShouldNotBeNull();
            firstResult.ErrorMessage!.ShouldContain("timed out");
            // The handler blocks for 5 s; returning well before that proves the timeout fired. A 1 s wall-clock bound flaked on loaded CI runners (1.035 s on main 065c57d27, #1701).
            sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(4));

            await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
            var bulkheadResult = await manager.ExecuteActionAsync("slow.action", ctx);
            bulkheadResult.Success.ShouldBeFalse();
            bulkheadResult.ErrorMessage!.ShouldContain("concurrency");
        }
        finally
        {
            gate.Set();
        }
    }

    private sealed class BlockingActionHandler(string actionName, Action<CancellationToken> onExecute) : IPluginActionHandler
    {
        public string ActionName => actionName;

        public Task<PluginActionResult> ExecuteActionAsync(PluginActionContext context, CancellationToken ct = default)
        {
            onExecute(ct);
            return Task.FromResult(PluginActionResult.Succeeded("ok"));
        }
    }
}
