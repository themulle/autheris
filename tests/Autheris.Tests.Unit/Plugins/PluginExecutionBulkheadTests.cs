namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Autheris.Infrastructure.Plugins;
using Autheris.Infrastructure.Plugins.Auth;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class PluginExecutionBulkheadTests
{
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

    private sealed class SignalingTimeProvider : FakeTimeProvider
    {
        private readonly Channel<TimeSpan> _created = Channel.CreateUnbounded<TimeSpan>();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = base.CreateTimer(callback, state, dueTime, period);
            _created.Writer.TryWrite(dueTime);
            return timer;
        }

        public async Task WaitForTimersAsync(int count)
        {
            for (var i = 0; i < count; i++)
            {
                await _created.Reader.ReadAsync().AsTask().WaitAsync(Bound);
            }
        }
    }

    [Fact]
    public async Task CallerCancelledCalls_DoNotTripBreaker_FifthCallSucceeds()
    {
        using var bulkhead = new PluginExecutionBulkhead(
            maxConcurrencyPerPlugin: 8,
            maxAbandonedCallsPerPlugin: 4,
            circuitCooldown: TimeSpan.FromSeconds(30),
            timeProvider: TimeProvider.System);

        var gates = new ManualResetEventSlim[4];
        var backgroundTasks = new List<Task>();

        try
        {
            for (var i = 0; i < 4; i++)
            {
                var gate = new ManualResetEventSlim(false);
                gates[i] = gate;
                var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var callerCts = new CancellationTokenSource();

                bulkhead.TryEnter("auth-plugin", out var slot, out var circuitOpen, out var isHalfOpenProbe).ShouldBeTrue();
                circuitOpen.ShouldBeFalse();
                isHalfOpenProbe.ShouldBeFalse();

                var task = bulkhead.ExecuteOffloadedAsync(
                    slot,
                    TimeSpan.FromSeconds(10),
                    TimeProvider.System,
                    _ =>
                    {
                        entered.TrySetResult();
                        gate.Wait(Bound, CancellationToken.None);
                        return ValueTask.FromResult("done");
                    },
                    callerCts.Token).AsTask();
                backgroundTasks.Add(task);

                await entered.Task.WaitAsync(Bound);
                callerCts.Cancel();
                await Should.ThrowAsync<OperationCanceledException>(() => task);
            }

            // Caller cancellations must never count as abandoned plugin calls.
            bulkhead.GetAbandonedCount("auth-plugin").ShouldBe(0);

            // Even while the 4 caller-cancelled calls are still unwinding, the 5th call enters and succeeds.
            bulkhead.TryEnter("auth-plugin", out var fifthSlot, out var fifthCircuitOpen, out var fifthProbe).ShouldBeTrue();
            fifthCircuitOpen.ShouldBeFalse();
            fifthProbe.ShouldBeFalse();

            var fifthResult = await bulkhead.ExecuteOffloadedAsync(
                fifthSlot,
                TimeSpan.FromSeconds(5),
                TimeProvider.System,
                _ => ValueTask.FromResult("ok-5th"),
                CancellationToken.None);

            fifthResult.ShouldBe("ok-5th");
        }
        finally
        {
            foreach (var gate in gates)
            {
                gate?.Set();
                gate?.Dispose();
            }
        }
    }

    [Fact]
    public async Task GuardedPluginInvoker_FourCallerCancellations_DoNotTripBreaker_FifthCallSucceeds()
    {
        using var invoker = new GuardedPluginInvoker(
            TimeProvider.System,
            NullLogger<GuardedPluginInvoker>.Instance,
            maxConcurrencyPerPlugin: 8,
            maxAbandonedCallsPerPlugin: 4);

        var gates = new List<ManualResetEventSlim>();
        try
        {
            for (var i = 0; i < 4; i++)
            {
                var gate = new ManualResetEventSlim(false);
                gates.Add(gate);
                var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var callerCts = new CancellationTokenSource();

                var call = invoker.InvokeAsync(
                    "caller-cancel-plugin",
                    "role_enrichment",
                    TimeSpan.FromSeconds(10),
                    _ =>
                    {
                        entered.TrySetResult();
                        gate.Wait(Bound, CancellationToken.None);
                        return ValueTask.FromResult((true, "OK"));
                    },
                    (code, _) => (false, code),
                    callerCts.Token).AsTask();

                await entered.Task.WaitAsync(Bound);
                callerCts.Cancel();
                await Should.ThrowAsync<OperationCanceledException>(() => call);
            }

            var fifth = await invoker.InvokeAsync(
                "caller-cancel-plugin",
                "role_enrichment",
                TimeSpan.FromSeconds(5),
                _ => ValueTask.FromResult((true, "OK")),
                (code, _) => (false, code),
                CancellationToken.None);

            fifth.Item1.ShouldBeTrue();
            fifth.Item2.ShouldBe("OK");
        }
        finally
        {
            foreach (var gate in gates)
            {
                gate.Set();
                gate.Dispose();
            }
        }
    }

    [Fact]
    public async Task FourTimeouts_TripBreaker_AndCooldownEnablesHalfOpenRecoveryAndReopenOnTimeout()
    {
        var time = new SignalingTimeProvider();
        var timeout = TimeSpan.FromSeconds(5);
        var cooldown = TimeSpan.FromSeconds(30);

        using var invoker = new GuardedPluginInvoker(
            time,
            NullLogger<GuardedPluginInvoker>.Instance,
            maxConcurrencyPerPlugin: 16,
            maxAbandonedCallsPerPlugin: 4,
            circuitCooldown: cooldown);

        using var stuckGate = new ManualResetEventSlim(false);
        try
        {
            // 1. Four hung calls time out and trip the breaker (held blocked so ActiveAbandonedCount stays at 4).
            for (var i = 0; i < 4; i++)
            {
                var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var callTask = invoker.InvokeAsync(
                    "hung-plugin",
                    "authorization_hook",
                    timeout,
                    _ =>
                    {
                        entered.TrySetResult();
                        stuckGate.Wait(TimeSpan.FromSeconds(30), CancellationToken.None);
                        return ValueTask.FromResult((true, "LATE"));
                    },
                    (code, _) => (false, code),
                    CancellationToken.None).AsTask();

                await entered.Task.WaitAsync(Bound);
                await time.WaitForTimersAsync(2);
                time.Advance(timeout);

                var res = await callTask.WaitAsync(Bound);
                res.Item1.ShouldBeFalse();
                res.Item2.ShouldBe("AUTH_PLUGIN_TIMEOUT");
            }

            // 2. While within cooldown, invocations are rejected immediately without calling the plugin.
            var invokedDuringCooldown = false;
            var blockedResult = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ =>
                {
                    invokedDuringCooldown = true;
                    return ValueTask.FromResult((true, "OK"));
                },
                (code, _) => (false, code),
                CancellationToken.None);

            invokedDuringCooldown.ShouldBeFalse();
            blockedResult.Item1.ShouldBeFalse();
            blockedResult.Item2.ShouldBe("AUTH_PLUGIN_FAILED");

            // Advancing almost to cooldown still rejects.
            time.Advance(cooldown - TimeSpan.FromSeconds(1));
            var stillBlocked = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ => ValueTask.FromResult((true, "OK")),
                (code, _) => (false, code),
                CancellationToken.None);
            stillBlocked.Item1.ShouldBeFalse();
            stillBlocked.Item2.ShouldBe("AUTH_PLUGIN_FAILED");

            // 3. Advancing past cooldown allows a single half-open probe; a second concurrent call is blocked while probing.
            time.Advance(TimeSpan.FromSeconds(2));
            var probeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var failingProbeTask = invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ =>
                {
                    probeEntered.TrySetResult();
                    stuckGate.Wait(TimeSpan.FromSeconds(30), CancellationToken.None);
                    return ValueTask.FromResult((true, "LATE_PROBE"));
                },
                (code, _) => (false, code),
                CancellationToken.None).AsTask();

            await probeEntered.Task.WaitAsync(Bound);
            await time.WaitForTimersAsync(2);

            var concurrentWhileProbing = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ => ValueTask.FromResult((true, "SHOULD_NOT_RUN")),
                (code, _) => (false, code),
                CancellationToken.None);
            concurrentWhileProbing.Item1.ShouldBeFalse();
            concurrentWhileProbing.Item2.ShouldBe("AUTH_PLUGIN_FAILED");

            // Probe timeout re-opens the circuit for another full cooldown.
            time.Advance(timeout);
            var probeTimeoutResult = await failingProbeTask.WaitAsync(Bound);
            probeTimeoutResult.Item1.ShouldBeFalse();
            probeTimeoutResult.Item2.ShouldBe("AUTH_PLUGIN_TIMEOUT");

            time.Advance(cooldown - TimeSpan.FromSeconds(1));
            var reopenedBlocked = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ => ValueTask.FromResult((true, "OK")),
                (code, _) => (false, code),
                CancellationToken.None);
            reopenedBlocked.Item1.ShouldBeFalse();
            reopenedBlocked.Item2.ShouldBe("AUTH_PLUGIN_FAILED");

            // 4. Advancing past the second cooldown allows a healthy recovery probe that closes the circuit.
            time.Advance(TimeSpan.FromSeconds(2));
            var healthyProbe = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ => ValueTask.FromResult((true, "RECOVERED")),
                (code, _) => (false, code),
                CancellationToken.None);

            healthyProbe.Item1.ShouldBeTrue();
            healthyProbe.Item2.ShouldBe("RECOVERED");

            // Circuit is now closed; subsequent healthy calls succeed immediately even though earlier hung calls remain blocked.
            var afterRecovery = await invoker.InvokeAsync(
                "hung-plugin",
                "authorization_hook",
                timeout,
                _ => ValueTask.FromResult((true, "HEALTHY")),
                (code, _) => (false, code),
                CancellationToken.None);

            afterRecovery.Item1.ShouldBeTrue();
            afterRecovery.Item2.ShouldBe("HEALTHY");
        }
        finally
        {
            stuckGate.Set();
        }
    }
}
