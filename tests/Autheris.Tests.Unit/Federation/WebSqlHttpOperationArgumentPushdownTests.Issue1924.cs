namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>#1924: wire names, IN-list pushdown of repeatable parameters, constant parameters and the upstream error through WebSQL federation.</summary>
public sealed partial class WebSqlHttpOperationArgumentPushdownTests
{
    private static readonly FederationBudget LookupBudget = new(5, 1000, 1000, 1024 * 1024, 1024 * 1024, 30, 2);

    private static TableMetadata CreateLookupTable() => new()
    {
        Identifier = new TableIdentifier("jobs", "api", "lookup"),
        Table = new Table
        {
            SourceName = "jobs",
            SchemaName = "api",
            TableName = "lookup",
            DataSourceType = DataSourceType.HttpDeclarative,
            IsActive = true,
            HttpEndpoint = new HttpEndpointDescriptor
            {
                BaseUrl = "https://jobs.example.com",
                PathTemplate = "/api.php",
                CompleteResponse = true,
                Parameters =
                [
                    new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "getLicense"),
                    new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "devices[]")
                ]
            }
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "varchar" },
            new TableColumn { ColumnName = "title", DataType = "varchar" }
        ]
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1924_WireNameAndConstant_ArePushedWithoutTheCallerRepeatingThem()
    {
        var table = CreateLookupTable();
        var (planner, staging, requests) = BuildPipeline(table);

        var (plan, _) = PlanQuery(planner, table, "SELECT id FROM jobs.api.lookup WHERE devices = 'SN1'");
        await staging.StageAsync(plan.StagingRequests, Caller(), LookupBudget);

        requests.ShouldHaveSingleItem().RequestUri!.OriginalString.ShouldBe("https://jobs.example.com/api.php?action=getLicense&devices[]=SN1");
        plan.GeneratedDuckDbSql.ShouldNotContain("\"devices\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1924_InList_OnRepeatableParameter_SendsRepeatedValues()
    {
        var table = CreateLookupTable();
        var (planner, staging, requests) = BuildPipeline(table);

        var (plan, _) = PlanQuery(planner, table, "SELECT id FROM jobs.api.lookup WHERE devices IN ('SN1', 'SN2')");
        var staged = await staging.StageAsync(plan.StagingRequests, Caller(), LookupBudget);

        requests.ShouldHaveSingleItem().RequestUri!.OriginalString
            .ShouldBe("https://jobs.example.com/api.php?action=getLicense&devices[]=SN1&devices[]=SN2");
        staged.ShouldHaveSingleItem().GovernedRows.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1924_InList_AboveTheRepeatBound_IsNotPushed_AndFailsClosed()
    {
        var table = CreateLookupTable();
        var (planner, staging, requests) = BuildPipeline(table, _ => throw new InvalidOperationException("Upstream must never be called."));
        var values = string.Join(", ", Enumerable.Range(0, HttpEndpointParameterRules.MaxRepeatedValues + 1).Select(i => $"'v{i}'"));

        var (plan, _) = PlanQuery(planner, table, $"SELECT id FROM jobs.api.lookup WHERE devices IN ({values})");

        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() => staging.StageAsync(plan.StagingRequests, Caller(), LookupBudget));
        requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1924_UpstreamFailure_MapsToStableCodeWithStatusOnly()
    {
        var table = CreateLookupTable();
        var (planner, staging, _) = BuildPipeline(table, _ => new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("upstream says: password=hunter2", Encoding.UTF8, "text/plain")
        });

        var (plan, _) = PlanQuery(planner, table, "SELECT id FROM jobs.api.lookup WHERE devices = 'SN1'");
        var ex = await Should.ThrowAsync<Exception>(() => staging.StageAsync(plan.StagingRequests, Caller(), LookupBudget));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(502);
        mapped.Code.ShouldBe(HttpUpstreamException.Code);
        mapped.Title.ShouldBe(HttpUpstreamException.FixedMessage(400));
        mapped.Title.ShouldNotContain("hunter2");
        mapped.Title.ShouldNotContain("SN1");
    }
}
