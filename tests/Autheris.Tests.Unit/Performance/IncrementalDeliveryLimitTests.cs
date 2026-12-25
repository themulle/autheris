namespace Autheris.Tests.Unit.Performance;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Observability.IncrementalDelivery;
using Autheris.Domain.Options;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Types;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The limits of incremental delivery apply to deferred payloads only; a subscription outlives both of them.</summary>
public sealed class IncrementalDeliveryLimitTests
{
    private const int MaxChunks = 3;
    private const int MaxTimeMs = 200;

    [Theory]
    [InlineData(ExecutionResultKind.DeferredResult, MaxChunks + 1)]
    [InlineData(ExecutionResultKind.SubscriptionResult, 10)]
    public async Task ChunkLimit_EndsADeferredResultButNotASubscription(ExecutionResultKind kind, int expected)
    {
        var results = await ReadAsync(kind, Ten, maxTimeMs: 60_000);

        results.Count.ShouldBe(expected);
        if (kind == ExecutionResultKind.DeferredResult)
        {
            results[^1].HasNext.ShouldBe(false);
            results[^1].Errors.ShouldHaveSingleItem().Code.ShouldBe("INCREMENTAL_STREAM_LIMIT_EXCEEDED");
        }

        static async IAsyncEnumerable<OperationResult> Ten()
        {
            for (var i = 0; i < 10; i++)
            {
                await Task.Yield();
                yield return Payload(hasNext: true);
            }
        }
    }

    [Fact]
    public async Task DeferredResult_ThatEndsExactlyAtTheChunkLimit_IsComplete()
    {
        var results = await ReadAsync(ExecutionResultKind.DeferredResult, Three, maxTimeMs: 60_000);

        results.Count.ShouldBe(MaxChunks);
        results[^1].Extensions["n"].ShouldBe(3);

        static async IAsyncEnumerable<OperationResult> Three()
        {
            for (var i = 1; i <= MaxChunks; i++)
            {
                await Task.Yield();
                yield return Payload(hasNext: i < MaxChunks, i);
            }
        }
    }

    [Fact]
    public async Task HttpDeferredField_ThatExceedsTheTimeLimit_EndsWithTheLimitError()
    {
        using var host = await StartAsync();

        var body = await PostAsync(host, "{ fast ... @defer { never } }");

        body.ShouldContain("\"fast\"");
        body.ShouldContain("INCREMENTAL_STREAM_LIMIT_EXCEEDED");
    }

    [Theory]
    [InlineData("text/event-stream")]
    [InlineData("multipart/mixed, text/event-stream")]
    public async Task HttpSubscription_OutlivesTheTimeAndChunkLimits(string accept)
    {
        using var host = await StartAsync();

        var body = await PostAsync(host, "subscription { ticks }", accept);

        body.ShouldContain("\"ticks\":" + TestSubscription.Last);
        body.ShouldNotContain("INCREMENTAL_STREAM_LIMIT_EXCEEDED");
    }

    private static OperationResult Payload(bool hasNext, int n = 0) =>
        new(HotChocolate.Collections.Immutable.ImmutableOrderedDictionary<string, object?>.Empty.Add("n", n)) { HasNext = hasNext };

    private static IncrementalDeliveryManager Manager(int maxTimeMs) => new(
        Options.Create(new GatewayOptions { IncrementalDelivery = new IncrementalDeliveryOptions { MaxDeferredExecutionTimeMs = maxTimeMs, MaxIncrementalChunks = MaxChunks } }),
        NullLogger<IncrementalDeliveryManager>.Instance);

    private static async Task<List<OperationResult>> ReadAsync(
        ExecutionResultKind kind, Func<IAsyncEnumerable<OperationResult>> payloads, int maxTimeMs)
    {
        var executor = await new ServiceCollection()
            .AddSingleton<IIncrementalDeliveryManager>(Manager(maxTimeMs))
            .AddGraphQL()
            .AddQueryType<TestQuery>()
            .UseRequest<IncrementalDeliveryLimitMiddleware>()
            .UseRequest(_ => context =>
            {
                context.Result = new ResponseStream(payloads, kind);
                return ValueTask.CompletedTask;
            })
            .BuildRequestExecutorAsync();
        await using var result = await executor.ExecuteAsync("{ fast }");
        var read = new List<OperationResult>();
        await foreach (var payload in result.ExpectResponseStream().ReadResultsAsync())
        {
            read.Add(payload);
        }

        return read;
    }

    private static async Task<IHost> StartAsync()
    {
        var host = new HostBuilder().ConfigureWebHost(web =>
        {
            web.UseTestServer();
            web.ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddLogging();
                services.AddSingleton<IIncrementalDeliveryManager>(Manager(MaxTimeMs));
                services.AddGraphQLServer()
                    .AddQueryType<TestQuery>()
                    .AddSubscriptionType<TestSubscription>()
                    .ModifyOptions(o => o.EnableDefer = true)
                    .UseRequest<IncrementalDeliveryLimitMiddleware>()
                    .UseDefaultPipeline();
            });
            web.Configure(app =>
            {
                app.UseMiddleware<IncrementalDeliveryMiddleware>();
                app.UseRouting();
                app.UseEndpoints(e => e.MapGraphQL());
            });
        }).Build();
        await host.StartAsync();
        return host;
    }

    private static async Task<string> PostAsync(IHost host, string query, string accept = "multipart/mixed")
    {
        using var client = host.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/graphql")
        {
            Content = new StringContent(System.Text.Json.JsonSerializer.Serialize(new { query }), Encoding.UTF8, "application/json")
        };
        request.Headers.Accept.ParseAdd(accept);
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }

    public sealed class TestQuery
    {
        public string Fast() => "ok";

        public async Task<string> Never(CancellationToken ct)
        {
            await new TaskCompletionSource().Task.WaitAsync(ct);
            return "unreachable";
        }
    }

    public sealed class TestSubscription
    {
        public const int Last = 10;

        [Subscribe(With = nameof(SourceAsync))]
        public int Ticks([EventMessage] int tick) => tick;

        /// <summary>More events than the chunk limit, over more than twice the time limit.</summary>
        public async IAsyncEnumerable<int> SourceAsync([EnumeratorCancellation] CancellationToken ct)
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(MaxTimeMs * 2 / Last + 10));
            for (var i = 1; i <= Last; i++)
            {
                await timer.WaitForNextTickAsync(ct);
                yield return i;
            }
        }
    }
}
