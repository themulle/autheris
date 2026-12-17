namespace Autheris.Tests.Unit.Sql;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>#1930: WebSQL stages a plugin table only when it is declared and its plugin is listed in <c>CrossSource:AllowedPlugins</c>.</summary>
[Trait("Category", "Security")]
public sealed class CrossSourceQueryRouterPluginTableTests
{
    private const string Sql = "SELECT o.id, l.licconversion FROM crm.public.orders o JOIN dom.api.license l ON l.devices = o.id";

    private static TableMetadata Orders() => new()
    {
        Identifier = new TableIdentifier("crm", "public", "orders"),
        Table = new Table { TableName = "orders", SchemaName = "public", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, SourceName = "crm", IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };

    private static TableMetadata License(bool declared) => new()
    {
        Identifier = new TableIdentifier("dom", "api", "license"),
        Table = new Table
        {
            TableName = "license",
            SchemaName = "api",
            DataSourceType = DataSourceType.HttpPlugin,
            PluginName = "LicensePlugin",
            SourceName = "dom",
            IsActive = true,
            HttpEndpoint = declared
                ? new HttpEndpointDescriptor { Name = "LicensePlugin", Parameters = [new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true)] }
                : null
        },
        Columns = [new TableColumn { ColumnName = "licconversion", DataType = "string" }]
    };

    private static Task<QueryRoutingDecision> Route(bool declared, params string[] allowedPlugins)
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(call => call.Arg<TableIdentifier>().TableName switch
            {
                "orders" => Orders(),
                "license" => License(declared),
                _ => null
            });
        var crossSource = new CrossSourceOptions { Enabled = true, AllowedPlugins = [.. allowedPlugins] };
        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "crm", CrossSource = crossSource },
            DataSources = new SqlDataSourceOptions { Allowlist = ["crm", "dom"] }
        };
        var router = new CrossSourceQueryRouter(repo, crossSource, options);
        return router.RouteAsync(FastSqlEngine.Default.Analyze(Sql.AsMemory()), null, isDml: false, CancellationToken.None);
    }

    [Fact]
    public async Task DeclaredPluginTable_OfAnAllowedPlugin_IsStagedCrossSource()
    {
        var decision = await Route(declared: true, "LicensePlugin");

        decision.SourceClass.ShouldBe(QuerySourceClass.CrossSource);
        decision.Tables.Select(t => t.Metadata.Identifier.TableName).ShouldBe(["orders", "license"], ignoreOrder: true);
    }

    [Fact]
    public async Task PluginTable_WithoutAllowedPlugins_IsDeniedByDefault()
    {
        await Should.ThrowAsync<WebSqlTableDeniedException>(() => Route(declared: true));
    }

    [Fact]
    public async Task UndeclaredPluginTable_IsDenied_EvenWhenThePluginIsListed()
    {
        await Should.ThrowAsync<WebSqlTableDeniedException>(() => Route(declared: false, "LicensePlugin"));
    }
}
