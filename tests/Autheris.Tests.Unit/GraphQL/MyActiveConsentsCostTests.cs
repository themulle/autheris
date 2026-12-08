using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Types;
using HotChocolate;
using HotChocolate.Types;
using HotChocolate.Execution;
using HotChocolate.Language;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>The page payload of <c>myActiveConsents</c> is priced by <c>first</c> like the list it replaced.</summary>
[Collection("CatalogRelation")]
public sealed class MyActiveConsentsCostTests
{
    private static async Task<ISchemaDefinition> SchemaAsync()
    {
        var services = new ServiceCollection();
        services.AddGraphQLServer().AddQueryType<Query>().AddMutationType<Mutation>();
        var executor = await services.BuildServiceProvider().GetRequiredService<IRequestExecutorProvider>().GetExecutorAsync();
        return executor.Schema;
    }

    private static int Cost(ISchemaDefinition schema, string arguments)
    {
        var doc = Utf8GraphQLParser.Parse($"{{ myActiveConsents{arguments} {{ items {{ id tableIdentifier effect }} nextCursor groupsTruncated }} }}");
        return new QueryCostAnalyzerRule(maxAllowedCost: 1_000_000, maxResponseRows: 5000).ComputeCost(doc, schema);
    }

    private static int CostOf(ISchemaDefinition schema, string query, Dictionary<string, object?>? variables = null) =>
        new QueryCostAnalyzerRule(maxAllowedCost: 1_000_000, maxResponseRows: 5000).ComputeCost(Utf8GraphQLParser.Parse(query), schema, variables);

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_cost_is_the_same_through_alias_fragment_and_variable_first()
    {
        var schema = await SchemaAsync();
        const string selection = "items { id tableIdentifier effect } nextCursor groupsTruncated";

        foreach (var first in new[] { 0, 1, 10, 100, 500 })
        {
            var direct = Cost(schema, $"(first: {first})");
            CostOf(schema, $"{{ mine: myActiveConsents(first: {first}) {{ {selection} }} }}").ShouldBe(direct);
            CostOf(schema, $"{{ ...F }} fragment F on Query {{ myActiveConsents(first: {first}) {{ {selection} }} }}").ShouldBe(direct);
            CostOf(schema, $"{{ myActiveConsents(first: {first}) {{ ...P }} }} fragment P on MyActiveConsentsPage {{ {selection} }}").ShouldBe(direct);
            CostOf(
                schema,
                $"query($first: Int) {{ myActiveConsents(first: $first) {{ {selection} }} }}",
                new Dictionary<string, object?> { ["first"] = first }).ShouldBe(direct);
            CostOf(schema, $"query($first: Int = {first}) {{ myActiveConsents(first: $first) {{ {selection} }} }}").ShouldBe(direct);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_cost_scales_with_first_and_first_zero_is_minimum_cost()
    {
        var schema = await SchemaAsync();

        var zero = Cost(schema, "(first: 0)");
        var one = Cost(schema, "(first: 1)");
        var ten = Cost(schema, "(first: 10)");
        var hundred = Cost(schema, "(first: 100)");
        var max = Cost(schema, "(first: 500)");

        zero.ShouldBeGreaterThan(0);
        zero.ShouldBe(one);
        ten.ShouldBeGreaterThan(one);
        hundred.ShouldBeGreaterThan(ten);
        max.ShouldBeGreaterThan(hundred);
        Cost(schema, string.Empty).ShouldBe(hundred);
        Cost(schema, "(first: 5000)").ShouldBeGreaterThanOrEqualTo(max);
    }
}
