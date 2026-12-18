namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Plugins;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1930: every plugin table call runs in the per-plugin bulkhead with a deadline; failures never echo the plugin's message.</summary>
[Trait("Category", "Security")]
public sealed class PluginExecutionDeadlineTests
{
    private static readonly TableIdentifier TableId = new("ext", "slow", "table");

    private static TableMetadata Table(int timeoutSeconds) => new()
    {
        Identifier = TableId,
        Table = new Table
        {
            DataSourceType = DataSourceType.HttpPlugin,
            PluginName = "Slow",
            HttpEndpoint = new HttpEndpointDescriptor { Name = "Slow", Timeout = TimeSpan.FromSeconds(timeoutSeconds) }
        }
    };

    private static PluginHttpDataSourceExecutor Executor(IHttpDataSourcePlugin plugin, int maxConcurrency = 16)
    {
        var manager = Substitute.For<IPluginManager>();
        manager.GetPlugin("Slow").Returns(plugin);
        return new PluginHttpDataSourceExecutor(manager, Substitute.For<IHttpClientFactory>(), Substitute.For<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>(), NullLogger<PluginHttpDataSourceExecutor>.Instance, TimeProvider.System, maxConcurrency);
    }

    private static DataSourceExecutionContext Context(int timeoutSeconds = 30) => new(
        "ext",
        Table(timeoutSeconds),
        new ClaimsPrincipal(),
        TableAccessDecision.Allowed(TableId, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true),
        new Dictionary<string, object?>(),
        []);

    [Fact]
    public async Task CallOverTheDeclaredDeadline_FailsWith504()
    {
        using var executor = Executor(new BlockingPlugin(ignoreCancellation: true));

        var ex = await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(Context(timeoutSeconds: 1)));

        ex.UpstreamStatus.ShouldBe(504);
    }

    [Fact]
    public async Task CallOverTheBulkhead_IsRefusedWith503_WithoutCallingThePlugin()
    {
        var plugin = new BlockingPlugin(ignoreCancellation: false);
        using var executor = Executor(plugin, maxConcurrency: 1);
        using var cts = new CancellationTokenSource();

        var first = executor.ExecuteAsync(Context(), cts.Token);
        await plugin.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
        var ex = await Should.ThrowAsync<HttpUpstreamException>(() => executor.ExecuteAsync(Context()));

        ex.UpstreamStatus.ShouldBe(503);
        plugin.Calls.ShouldBe(1);
        await cts.CancelAsync();
        await Should.ThrowAsync<OperationCanceledException>(() => first);
    }

    [Fact]
    public async Task PluginException_IsSanitized_AndAnUpstreamStatusIsKept()
    {
        using var failing = Executor(new ThrowingPlugin(new InvalidOperationException("password=hunter2 at https://internal")));
        using var notFound = Executor(new ThrowingPlugin(new HttpRequestException("body: secret", null, System.Net.HttpStatusCode.NotFound)));

        var ex = await Should.ThrowAsync<HttpUpstreamException>(() => failing.ExecuteAsync(Context()));
        var ex404 = await Should.ThrowAsync<HttpUpstreamException>(() => notFound.ExecuteAsync(Context()));

        ex.UpstreamStatus.ShouldBe(502);
        ex.Message.ShouldNotContain("hunter2");
        ex404.UpstreamStatus.ShouldBe(404);
        ex404.Message.ShouldNotContain("secret");
    }

    private sealed class BlockingPlugin(bool ignoreCancellation) : IHttpDataSourcePlugin
    {
        private int _calls;
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Calls => _calls;
        public string Name => "Slow";

        public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            Started.TrySetResult();
            var never = new TaskCompletionSource();
            await (ignoreCancellation ? never.Task : never.Task.WaitAsync(ct));
            return [];
        }
    }

    private sealed class ThrowingPlugin(Exception exception) : IHttpDataSourcePlugin
    {
        public string Name => "Slow";

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default) =>
            Task.FromException<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(exception);
    }
}
