namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common.Fakes;
using HotChocolate.Execution;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Documents whose fragments spread each other cost a fixed amount of work in the query simulator and in the table resolver.</summary>
[Trait("Category", "Security")]
public sealed class McpFragmentWalkBoundsTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    /// <summary><paramref name="levels"/> fragments, each spreading the next one <paramref name="spreads"/> times.</summary>
    private static string Chain(int levels, int spreads, string last) =>
        string.Concat(Enumerable.Range(0, levels).Select(i => $" fragment f{i} on T {{ {string.Concat(Enumerable.Repeat($"...f{i + 1} ", spreads))}}}")) +
        $" fragment f{levels} on T {{ {last} }}";

    private static GatewayMcpQueryExecutor Executor(IScopeQueryExecutionGuard? guard = null) => new(
        new NoRequestExecutor(),
        new StubGatewayExecutionService(),
        NullLogger<GatewayMcpQueryExecutor>.Instance,
        McpRowCapTests.Options(20),
        new PersistedToolValidator(),
        new PreFlightQuerySimulator(NullLogger<PreFlightQuerySimulator>.Instance),
        scopeGuard: guard);

    private static async Task<JsonObject> SimulateAsync(string query, IScopeQueryExecutionGuard? guard = null, CancellationToken ct = default)
    {
        var tool = new McpToolRegistry(Options.Create(new GatewayOptions()), new NoDemoData()).FindTool("simulate_query")!;
        var session = new McpSessionContext("s1", "agent", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-USER", Roles: ["Analyst"]);
        var arguments = JsonSerializer.Serialize(new { query });
        var json = await Task.Run(() => Executor(guard).ExecuteOperationAsync(tool, arguments, session, ct), CancellationToken.None).WaitAsync(Limit, CancellationToken.None);
        return JsonNode.Parse(json)!.AsObject();
    }

    [Theory]
    [InlineData(30, 2)]
    [InlineData(10, 50)]
    public async Task SimulateQuery_FragmentsThatMultiply_AreRefusedWithoutExpandingThem(int levels, int spreads)
    {
        var result = await SimulateAsync("{ t(first: 1) { ...f0 } }" + Chain(levels, spreads, "id"));

        result["isAllowed"]!.GetValue<bool>().ShouldBeFalse();
        result["blockReason"]!.GetValue<string>().ShouldContain("too complex");
    }

    [Fact]
    public async Task SimulateQuery_EverySpreadCounts_AndNestedFragmentsAreAccepted()
    {
        // 2^3 spreads of one field, one row: eight values plus the root field.
        var spread = await SimulateAsync("{ t(first: 1) { ...f0 } }" + Chain(3, 2, "id"));
        spread["isAllowed"]!.GetValue<bool>().ShouldBeTrue();
        spread["estimatedResponseTokens"]!.GetValue<int>().ShouldBe(9 * 4);

        // 32 fragments inside each other are the deepest accepted chain; an empty rest of the budget does not matter for siblings.
        (await SimulateAsync("{ t(first: 1) { ...f0 ...f0 } }" + Chain(31, 1, "id")))["isAllowed"]!.GetValue<bool>().ShouldBeTrue();
        (await SimulateAsync("{ t(first: 1) { ...f0 } }" + Chain(32, 1, "id")))["isAllowed"]!.GetValue<bool>().ShouldBeFalse();
    }

    [Theory]
    [InlineData("{ t(first: 1) { ...a } } fragment a on T { id } fragment a on T { name }", "unique")]
    [InlineData("{ t(first: 1) { ...a } } fragment a on T { ...b } fragment b on T { ...a }", "cycle")]
    [InlineData("{ t(first: 1) { ...missing } }", "unknown fragment")]
    public async Task SimulateQuery_InvalidFragments_AreRefusedWithAReason(string query, string reason)
    {
        var result = await SimulateAsync(query);

        result["isAllowed"]!.GetValue<bool>().ShouldBeFalse();
        result["blockReason"]!.GetValue<string>().ShouldContain(reason);
    }

    [Fact]
    public async Task SimulateQuery_RunsInsideTheConcurrencyLimitOfTheCaller()
    {
        var result = await SimulateAsync("{ t(first: 1) { id } }", new RefusingScopeGuard());

        result.ToJsonString().ShouldContain("SCOPE_CONCURRENCY_EXCEEDED");
    }

    [Fact]
    public async Task Simulator_StopsWhenTheCallIsCanceled()
    {
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();

        await Should.ThrowAsync<OperationCanceledException>(() =>
            new PreFlightQuerySimulator(NullLogger<PreFlightQuerySimulator>.Instance).SimulateQueryAsync("{ t(first: 1) { id } }", ct: canceled.Token));
    }

    [Fact]
    public async Task TableResolver_ExpandsAFragmentOnce()
    {
        var document = "{ orders { id } ...f0 }" + Chain(14, 30, "customers { id }");

        var tables = await Task.Run(() => McpGraphQlTableResolver.ResolveTables(document)).WaitAsync(Limit);

        tables.ShouldBe([new TableIdentifier("default", "dbo", "orders"), new TableIdentifier("default", "dbo", "customers")]);
    }

    [Theory]
    [InlineData("{ ...a } fragment a on Query { ...b } fragment b on Query { ...a }")]
    [InlineData("{ ...a } fragment a on Query { orders { id } } fragment a on Query { customers { id } }")]
    [InlineData("{ ...missing }")]
    public void TableResolver_InvalidFragments_ResolveToNothing(string document) =>
        McpGraphQlTableResolver.ResolveTables(document).ShouldBeNull();

    private sealed class NoRequestExecutor : IRequestExecutorProvider
    {
        public System.Collections.Immutable.ImmutableArray<string> SchemaNames => [];

        public ValueTask<IRequestExecutor> GetExecutorAsync(string? schemaName = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class NoDemoData : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private sealed class RefusingScopeGuard : IScopeQueryExecutionGuard
    {
        public Task RunAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, Func<ScopeExecutionLease, CancellationToken, Task> work, CancellationToken callerToken = default) =>
            throw new ScopeConcurrencyExceededException(1);

        public Task<T> RunAsync<T>(ClaimsPrincipal? principal, string? apiKey, string? clientIp, Func<ScopeExecutionLease, CancellationToken, Task<T>> work, CancellationToken callerToken = default) =>
            throw new ScopeConcurrencyExceededException(1);

        public bool TryGetAmbient(out ScopeExecutionLease lease)
        {
            lease = default!;
            return false;
        }
    }
}
