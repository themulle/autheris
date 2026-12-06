namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

public sealed partial class DatabricksTransportParityTests
{
    [SparkFact]
    public async Task WebSql_PagedOrderBy_OnDatabricks_ReturnsSecondPageViaNextToken()
    {
        using var client = CreateTransportClient("acme", "Reader");
        const string sql = "SELECT id FROM dbx.default.orders ORDER BY id";

        var firstResp = await client.PostAsJsonAsync("/api/v1/sql", new { sql, dataSource = "dbx", page = new { size = 1 } });
        firstResp.StatusCode.ShouldBe(HttpStatusCode.OK, await firstResp.Content.ReadAsStringAsync());
        using var first = JsonDocument.Parse(await firstResp.Content.ReadAsStringAsync());
        first.RootElement.GetProperty("rows").GetArrayLength().ShouldBe(1);
        var firstId = GetId(first.RootElement.GetProperty("rows")[0], 0);
        var next = first.RootElement.GetProperty("next").GetString();
        next.ShouldNotBeNullOrWhiteSpace();

        var secondResp = await client.PostAsJsonAsync("/api/v1/sql", new { sql, dataSource = "dbx", page = new { size = 1 }, next });
        secondResp.StatusCode.ShouldBe(HttpStatusCode.OK, await secondResp.Content.ReadAsStringAsync());
        using var second = JsonDocument.Parse(await secondResp.Content.ReadAsStringAsync());
        second.RootElement.GetProperty("rows").GetArrayLength().ShouldBe(1);
        GetId(second.RootElement.GetProperty("rows")[0], 0).ShouldNotBe(firstId);
    }
}
