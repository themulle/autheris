using System;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.GraphQL.Interceptors;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>The shield's own evaluation of a request document is bounded: fragments are expanded once and only the selected operation is read.</summary>
[Trait("Category", "Security")]
public sealed class GraphQlShieldWorkBoundSecurityTests
{
    public sealed class Q
    {
        public string Ping() => "pong";
    }

    private static string DoublingDocument(int fragments, int operations)
    {
        var sb = new StringBuilder();
        for (var i = 1; i < fragments; i++)
        {
            sb.Append($"fragment f{i} on Query {{ ...f{i + 1} ...f{i + 1} }}\n");
        }

        sb.Append($"fragment f{fragments} on Query {{ __typename }}\n");
        for (var i = 0; i < operations; i++)
        {
            sb.Append($"query q{i} {{ ...f1 }}\n");
        }

        return sb.ToString();
    }

    [Fact]
    public async Task DoublingFragmentsWithManyOperations_AreAnsweredWithinASmallBound()
    {
        var executor = await new ServiceCollection()
            .AddGraphQLServer()
            .AddQueryType<Q>()
            .UseExceptions()
            .UseRequest<GraphQlEnumerationShieldMiddleware>()
            .UseDocumentParser()
            .UseDocumentValidation()
            .UseOperationCompiler()
            .UseOperationVariableCoercion()
            .UseOperationExecution()
            .AddValidationRule<QueryCostAnalyzerRule>((_, _) => new QueryCostAnalyzerRule(maxAllowedCost: 1000))
            .BuildRequestExecutorAsync();
        var document = DoublingDocument(fragments: 16, operations: 5000);

        var watch = Stopwatch.StartNew();
        var result = (OperationResult)await executor.ExecuteAsync(OperationRequestBuilder.New().SetDocument(document).Build());
        watch.Stop();

        result.Errors.ShouldNotBeNull();
        watch.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void SelectOperation_ReturnsOnlyTheNamedOrTheSingleOperation()
    {
        var document = Utf8GraphQLParser.Parse("query a { __typename } query b { __typename }");
        GraphQlEnumerationShieldMiddleware.SelectOperation(document, "b")!.Name!.Value.ShouldBe("b");
        GraphQlEnumerationShieldMiddleware.SelectOperation(document, "missing").ShouldBeNull();
        GraphQlEnumerationShieldMiddleware.SelectOperation(document, null).ShouldBeNull();
        GraphQlEnumerationShieldMiddleware.SelectOperation(Utf8GraphQLParser.Parse("{ __typename }"), null).ShouldNotBeNull();
    }

    [Fact]
    public void WalkBudget_StopsWhenTheStepLimitIsReached()
    {
        var budget = new GraphQlEnumerationShieldMiddleware.WalkBudget(default, maxSteps: 10);
        for (var i = 0; i < 10; i++)
        {
            budget.Step();
        }

        Should.Throw<GraphQlEnumerationShieldMiddleware.WalkBudgetExceededException>(budget.Step);
    }

    [Fact]
    public void WalkBudget_StopsWhenTheWorkIsCancelled()
    {
        using var cts = new System.Threading.CancellationTokenSource();
        var budget = new GraphQlEnumerationShieldMiddleware.WalkBudget(cts.Token);
        cts.Cancel();

        Should.Throw<OperationCanceledException>(() =>
        {
            for (var i = 0; i < 1000; i++)
            {
                budget.Step();
            }
        });
    }
}
