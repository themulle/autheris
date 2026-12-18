namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed partial class GovernedTreeQueryServiceTests
{
    [Fact]
    public async Task ClearOperation_WhileResolveOnceInFlight_DoesNotThrowObjectDisposedException()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resolver = Substitute.For<ITableAccessResolver>();
        resolver.ResolveTableAccessAsync(
                Arg.Any<ClaimsPrincipal?>(),
                Arg.Any<TableIdentifier>(),
                Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(),
                Arg.Any<CancellationToken>())
            .Returns(async _ =>
            {
                entered.TrySetResult();
                await release.Task.ConfigureAwait(false);
                return Allowed(Meta(Authors, "blog", ("id", "integer"), ("name", "text"), ("email", "text")));
            });

        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["blog"] = new() { Provider = "PostgreSql", ConnectionString = StubConnectionString }
                }
            }
        };

        var service = new GovernedTreeQueryService(
            resolver,
            new CountingFactory(),
            Substitute.For<IAuditLogRepository>(),
            Substitute.For<IColumnMaskingProvider>(),
            Options.Create(options));

        var tree = new TreeQueryNode(Authors, ["id"]);
        const string opId = "op-concurrent-clear";

        var executeTask = service.ExecuteAsync(Caller(), tree, null, opId);
        await entered.Task;

        service.ClearOperation(opId);
        release.TrySetResult();

        using var doc = await executeTask;
        doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Array);
    }
}
