namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Autheris.Tests.Common;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using HotChocolate;
using HotChocolate.Configuration;
using HotChocolate.Execution;
using HotChocolate.Language;
using HotChocolate.Types.Descriptors.Configurations;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GraphQlDiamondFragmentSecurityTests
{
    private const int DiamondLevels = 40;

    // Linear work bound: 4 selection kinds per allowed spread expansion (+1 for the root). Exponential expansion (2^15 and up) cannot stay under it.
    private const long WorkBound = 4L * (QueryCostAnalyzerRule.MaxSpreadExpansions + 1);

    private static string BuildDiamondDocument(int levels, string targetType, string leafSelection, string rootBody = "...F0")
    {
        var sb = new StringBuilder();
        sb.Append($"query {{ {rootBody} }} ");
        for (int i = 0; i < levels - 1; i++)
        {
            sb.Append($"fragment F{i} on {targetType} {{ ...F{i + 1} ...F{i + 1} }} ");
        }

        sb.Append($"fragment F{levels - 1} on {targetType} {{ {leafSelection} }}");
        return sb.ToString();
    }

    private static async Task<IRequestExecutor> CreateExecutorAsync(QueryCostAnalyzerRule rule)
    {
        const string sdl = """
            type Query {
              orders: [OrderRow!]!
              sales_groups: [sales_group_row!]!
            }
            type OrderRow {
              id: String!
            }
            type sales_group_row {
              region: String
              count: Int
            }
            """;

        var builder = new ServiceCollection()
            .AddGraphQLServer()
            .AddDocumentFromString(sdl)
            .TryAddTypeInterceptor<FlatGroupsFeatureInterceptor>()
            .AddValidationRule<QueryCostAnalyzerRule>((_, _) => rule);

        foreach (var type in Utf8GraphQLParser.Parse(sdl).Definitions.OfType<ObjectTypeDefinitionNode>())
        {
            foreach (var field in type.Fields)
            {
                builder = builder.AddResolver(type.Name.Value, field.Name.Value, _ => (object?)null);
            }
        }

        var executor = await builder.BuildRequestExecutorAsync();
        // Warm up HotChocolate's document validation pipeline once so the work meter baseline excludes initialization.
        await executor.ExecuteAsync("{ __typename }");
        return executor;
    }

    [Fact]
    public void DiamondFragmentBomb_40Levels_CountMaxRootFields_FailsFastWithBoundedWork()
    {
        var doc = Utf8GraphQLParser.Parse(BuildDiamondDocument(DiamondLevels, "Query", "__typename"));

        var before = QueryCostAnalyzerRule.CurrentThreadSelectionVisits;
        int counted = QueryCostAnalyzerRule.CountMaxRootFields(doc, stopAfter: 10);
        var visits = QueryCostAnalyzerRule.CurrentThreadSelectionVisits - before;

        counted.ShouldBeGreaterThan(10);
        visits.ShouldBeGreaterThan(0);
        visits.ShouldBeLessThanOrEqualTo(WorkBound);
    }

    [Fact]
    public async Task DiamondFragmentBomb_40Levels_CountAggregateRootFields_FailsFastWithBoundedWork()
    {
        var executor = await CreateExecutorAsync(new QueryCostAnalyzerRule());
        var doc = Utf8GraphQLParser.Parse(BuildDiamondDocument(DiamondLevels, "Query", "__typename"));

        var before = QueryCostAnalyzerRule.CurrentThreadSelectionVisits;
        int counted = QueryCostAnalyzerRule.CountAggregateRootFields(doc, executor.Schema, stopAfter: 5);
        var visits = QueryCostAnalyzerRule.CurrentThreadSelectionVisits - before;

        counted.ShouldBeGreaterThan(5);
        visits.ShouldBeGreaterThan(0);
        visits.ShouldBeLessThanOrEqualTo(WorkBound);
    }

    [Fact]
    public async Task DiamondFragmentBomb_40Levels_FlatGroups_ComputeCostDetails_FailsFastWithBoundedWork()
    {
        var rule = new QueryCostAnalyzerRule(maxAllowedCost: 500, maxRootFields: 1_000, maxAggregateFieldsPerOperation: 100);
        var executor = await CreateExecutorAsync(rule);
        var doc = Utf8GraphQLParser.Parse(BuildDiamondDocument(
            DiamondLevels,
            "sales_group_row",
            "region",
            rootBody: "sales_groups { ...F0 }"));

        var before = QueryCostAnalyzerRule.CurrentThreadSelectionVisits;
        var (totalCost, _) = rule.ComputeCostDetails(doc, executor.Schema);
        var visits = QueryCostAnalyzerRule.CurrentThreadSelectionVisits - before;

        totalCost.ShouldBeGreaterThan(500);
        visits.ShouldBeGreaterThan(0);
        visits.ShouldBeLessThanOrEqualTo(WorkBound);
    }

    [Fact]
    public async Task DiamondFragmentBomb_40Levels_ExecutorValidation_RejectsWithBoundedWork()
    {
        var rule = new QueryCostAnalyzerRule(maxAllowedCost: 500, maxRootFields: 10);
        var executor = await CreateExecutorAsync(rule);
        var query = BuildDiamondDocument(DiamondLevels, "Query", "__typename");

        var before = rule.ValidationSelectionVisits;
        var result = await executor.ExecuteAsync(query).WaitAsync(WaitHelper.HangGuard); // hang guard only; the work bound below is the assertion
        var visits = rule.ValidationSelectionVisits - before;

        visits.ShouldBeLessThanOrEqualTo(WorkBound);
        var errors = result.ExpectOperationResult().Errors;
        errors.ShouldNotBeNull();
        var errorSummary = string.Join(" | ", errors.Select(e => $"{e.Code}:{e.Message}"));
        errors.ShouldContain(e => e.Code == "QUERY_TOO_COMPLEX" || e.Code == "HC0139", errorSummary);
    }

    [Fact]
    public async Task DiamondFragmentBomb_15Levels_ExecutorValidation_RootCounter_ReturnsQueryTooComplexWithBoundedWork()
    {
        // 2^15 = 32,768 < HotChocolate's 100,000 selection cap (HC0139), so QueryCostAnalyzerRule itself enforces the spread budget.
        var rule = new QueryCostAnalyzerRule(maxAllowedCost: 500, maxRootFields: 10);
        var executor = await CreateExecutorAsync(rule);
        var query = BuildDiamondDocument(15, "Query", "__typename");

        var before = rule.ValidationSelectionVisits;
        var result = await executor.ExecuteAsync(query).WaitAsync(WaitHelper.HangGuard); // hang guard only; the work bound below is the assertion
        var visits = rule.ValidationSelectionVisits - before;

        visits.ShouldBeLessThanOrEqualTo(WorkBound);
        visits.ShouldBeGreaterThan(0);
        var errors = result.ExpectOperationResult().Errors;
        errors.ShouldNotBeNull();
        var errorSummary = string.Join(" | ", errors.Select(e => $"{e.Code}:{e.Message}"));
        errors.ShouldContain(e => e.Code == "QUERY_TOO_COMPLEX", errorSummary);
    }

    [Fact]
    public async Task DiamondFragmentBomb_15Levels_ExecutorValidation_AggregateCounter_ReturnsQueryTooComplexWithBoundedWork()
    {
        var rule = new QueryCostAnalyzerRule(
            maxAllowedCost: 100_000,
            maxRootFields: 1_000,
            maxAggregateFieldsPerOperation: 5);
        var executor = await CreateExecutorAsync(rule);
        var query = BuildDiamondDocument(15, "Query", "__typename");

        var before = rule.ValidationSelectionVisits;
        var result = await executor.ExecuteAsync(query).WaitAsync(WaitHelper.HangGuard); // hang guard only; the work bound below is the assertion
        var visits = rule.ValidationSelectionVisits - before;

        visits.ShouldBeLessThanOrEqualTo(WorkBound);
        visits.ShouldBeGreaterThan(0);
        var errors = result.ExpectOperationResult().Errors;
        errors.ShouldNotBeNull();
        var errorSummary = string.Join(" | ", errors.Select(e => $"{e.Code}:{e.Message}"));
        errors.ShouldContain(e => e.Code == "QUERY_TOO_COMPLEX", errorSummary);
    }

    [Fact]
    public async Task DiamondFragmentBomb_15Levels_FlatGroups_FailsFastWithBoundedWork()
    {
        var rule = new QueryCostAnalyzerRule(
            maxAllowedCost: 100_000,
            maxRootFields: 1_000,
            maxAggregateFieldsPerOperation: 100);
        var executor = await CreateExecutorAsync(rule);
        var query = BuildDiamondDocument(
            15,
            "sales_group_row",
            "region",
            rootBody: "sales_groups { ...F0 }");

        var before = rule.ValidationSelectionVisits;
        var result = await executor.ExecuteAsync(query).WaitAsync(WaitHelper.HangGuard); // hang guard only; the work bound below is the assertion
        var visits = rule.ValidationSelectionVisits - before;

        visits.ShouldBeLessThanOrEqualTo(WorkBound);
        visits.ShouldBeGreaterThan(0);
        var errors = result.ExpectOperationResult().Errors;
        errors.ShouldNotBeNull();
        var errorSummary = string.Join(" | ", errors.Select(e => $"{e.Code}:{e.Message}"));
        errors.ShouldContain(e => e.Code == "QUERY_TOO_COMPLEX", errorSummary);
    }

    [Fact]
    public void LegitimateSmallFragmentReuse_CountsExpandedRootFieldsAccurately()
    {
        var doc = Utf8GraphQLParser.Parse(@"
            query {
                ...SharedFields
                ...SharedFields
            }
            fragment SharedFields on Query {
                orders { id }
            }");

        QueryCostAnalyzerRule.CountMaxRootFields(doc, stopAfter: 10).ShouldBe(2);
    }

    // Helper types placed after all [Fact]/[Theory] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class FlatGroupsFeatureInterceptor : TypeInterceptor
    {
        public override void OnBeforeCompleteType(ITypeCompletionContext completionContext, TypeSystemConfiguration configuration)
        {
            if (configuration is ObjectTypeConfiguration { Name: "Query" } query)
            {
                var field = query.Fields.FirstOrDefault(f => f.Name == "sales_groups");
                field?.Features.Set(new CatalogRootFieldFeature(null!, null!));
            }
        }
    }
}
