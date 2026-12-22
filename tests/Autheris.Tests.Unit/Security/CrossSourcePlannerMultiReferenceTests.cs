namespace Autheris.Tests.Unit.Security;

using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>A table that a federated statement reads more than once is staged once, whole: no reference narrows what another one reads.</summary>
[Trait("Category", "Security")]
public sealed class CrossSourcePlannerMultiReferenceTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata Table(string domain, string name, DataSourceType type, bool required = false, params string[] columns) => new()
    {
        Identifier = new TableIdentifier(domain, "public", name),
        Table = new Table
        {
            TableName = name,
            SchemaName = "public",
            SourceType = type == DataSourceType.Sql ? "PostgreSql" : "Http",
            DataSourceType = type,
            SourceName = domain,
            IsActive = true,
            RequiredFilterColumns = required ? ["region"] : default
        },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
    };

    private static CrossSourcePlan Plan(string sql, TableMetadata emp, TableMetadata other)
    {
        var metadata = Engine.Analyze(sql.AsMemory());
        var tables = metadata.ReferencedTables
            .Select(t => t.TableName == emp.Table.TableName
                ? new ResolvedSourceTable(t, emp.Identifier, emp, emp.Table.SourceName!)
                : new ResolvedSourceTable(t, other.Identifier, other, other.Table.SourceName!))
            .ToList();
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [emp.Identifier] = TableAccessDecision.Allowed(emp.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [other.Identifier] = TableAccessDecision.Allowed(other.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        return new CrossSourcePlanner(Engine).Plan(sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true }, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User);
    }

    private static TableMetadata Emp(bool required = false) => Table("crm", "emp", DataSourceType.Sql, required, "id", "mgr", "region", "unused");

    private static TableMetadata Users() => Table("hr", "users", DataSourceType.Sql, false, "id", "name");

    [Theory]
    [InlineData("SELECT a.id, b.id FROM crm.public.emp a JOIN hr.public.users u ON a.id = u.id JOIN crm.public.emp b ON a.mgr = b.id WHERE a.region = 'EU'")]
    [InlineData("SELECT a.id FROM crm.public.emp a JOIN hr.public.users u ON a.id = u.id WHERE a.region = 'EU' AND a.mgr IN (SELECT b.id FROM crm.public.emp b)")]
    [InlineData("SELECT a.id FROM crm.public.emp a JOIN hr.public.users u ON a.id = u.id WHERE a.region = 'EU' AND a.mgr NOT IN (SELECT b.id FROM crm.public.emp b WHERE b.region = 'US')")]
    public void SecondReference_IsNotNarrowedByTheFilterOfTheFirst(string sql)
    {
        var plan = Plan(sql, Emp(), Users());

        var staged = plan.StagingRequests.Where(r => r.Metadata.Identifier == Emp().Identifier).ToList();
        staged.Count.ShouldBe(1, "one staging table serves every reference");
        staged[0].PushdownFilter.ShouldBeNull();
        staged[0].KeySetPlan.ShouldBeNull();
        staged[0].Projection.ShouldContain("region");
        staged[0].Projection.ShouldContain("mgr");
        staged[0].Projection.ShouldNotContain("unused");
        plan.GeneratedDuckDbSql.ShouldContain($"\"{staged[0].StagingName}\" AS \"a\"");
    }

    [Fact]
    public void SingleReference_KeepsItsPushdown()
    {
        var plan = Plan("SELECT a.id FROM crm.public.emp a JOIN hr.public.users u ON a.id = u.id WHERE a.region = 'EU'", Emp(), Users());

        plan.StagingRequests.Single(r => r.Metadata.Identifier == Emp().Identifier).PushdownFilter.ShouldNotBeNull();
    }

    [Fact]
    public void RequiredFilter_OnAMultiReferenceTable_StillFailsClosedWithoutPushdown()
    {
        var sql = "SELECT a.id FROM crm.public.emp a JOIN hr.public.users u ON a.id = u.id JOIN crm.public.emp b ON a.mgr = b.id";

        Should.Throw<TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException>(() => Plan(sql, Emp(required: true), Users()));
    }

    private static TableMetadata Operations() => new()
    {
        Identifier = new TableIdentifier("logistics", "public", "shipments"),
        Table = new Table
        {
            TableName = "shipments",
            SchemaName = "public",
            SourceType = "Http",
            DataSourceType = DataSourceType.HttpDeclarative,
            SourceName = "logistics",
            IsActive = true,
            HttpEndpoint = new HttpEndpointDescriptor
            {
                BaseUrl = "https://logistics.example.com",
                PathTemplate = "/shipments",
                CompleteResponse = true,
                Parameters = [new HttpEndpointParameter("status", HttpParameterLocation.Query, "string", Required: false)]
            }
        },
        Columns = new[] { "id", "status" }.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
    };

    [Fact]
    public void OperationTable_ReferencedTwice_WithRequestArguments_IsRefused()
    {
        var sql = "SELECT a.id FROM logistics.public.shipments a JOIN hr.public.users u ON a.id = u.id JOIN logistics.public.shipments b ON a.id = b.id WHERE a.status = 'open'";

        Should.Throw<WebSqlPolicyException>(() => Plan(sql, Operations(), Users()));
    }

    [Fact]
    public void OperationTable_ReferencedTwice_WithoutArguments_IsStagedOnce()
    {
        var sql = "SELECT a.id FROM logistics.public.shipments a JOIN hr.public.users u ON a.id = u.id JOIN logistics.public.shipments b ON a.id = b.id";

        var plan = Plan(sql, Operations(), Users());

        plan.StagingRequests.Count(r => r.Metadata.Identifier == Operations().Identifier).ShouldBe(1);
    }
}
