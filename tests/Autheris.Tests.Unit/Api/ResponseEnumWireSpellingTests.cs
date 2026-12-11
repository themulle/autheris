namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Governance.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>#1822: the last response values that rendered enums PascalCase now use the UPPER_SNAKE wire spelling (#1627).</summary>
public sealed class ResponseEnumWireSpellingTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private static JsonElement Json(object view) => JsonSerializer.SerializeToElement(view, Web);

    private static TableMetadata Table(string sourceType) => new()
    {
        Table = new Table { SourceType = sourceType, SourceName = "sales", SchemaName = "dbo", TableName = "orders", DataSourceType = DataSourceType.Sql },
        Identifier = new TableIdentifier("sales", "dbo", "orders"),
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
    };

    [Theory]
    [InlineData(GranteeType.User, "USER")]
    [InlineData(GranteeType.Group, "GROUP")]
    [InlineData(GranteeType.ServicePrincipal, "SERVICE_PRINCIPAL")]
    public void VirtualFilterProfile_GranteeType_IsUpperSnake(GranteeType type, string expected)
    {
        var profile = new VirtualFilterAccessProfile
        {
            TenantId = new TenantId("acme"),
            Name = "p",
            GranteeType = type,
            GranteeSid = new Sid("S-1-5-21-WIRE"),
            Scope = "sales.dbo.*",
            Bindings = [],
        };

        Json(VirtualFilterEndpoints.ProfileView(profile)).GetProperty("grantee").GetProperty("type").GetString().ShouldBe(expected);
    }

    [Theory]
    [InlineData("SqlServer", "SQL_SERVER")]
    [InlineData("PostgreSql", "POSTGRESQL")]
    [InlineData("Databricks", "DATABRICKS")]
    public void EffectiveFilterExplanation_Dialect_IsUpperSnake(string sourceType, string expected)
    {
        var explanation = new MandatoryFilterExplanation(1, MandatoryFilterOutcome.None, []);

        Json(VirtualFilterEndpoints.ExplanationView("S-1-5-21-WIRE", Table(sourceType), explanation))
            .GetProperty("dialect").GetString().ShouldBe(expected);
    }

    [Theory]
    [InlineData(DatabaseDialect.SqlServer, "SQL_SERVER")]
    [InlineData(DatabaseDialect.PostgreSql, "POSTGRESQL")]
    [InlineData(DatabaseDialect.Oracle, "ORACLE")]
    public void WritePrivilegesReport_Dialect_IsUpperSnake(DatabaseDialect dialect, string expected)
    {
        var report = AdminWritePrivilegesEndpoints.BuildPrivilegesReport("sales", dialect, new TenantId("acme"), [], new Dictionary<TableIdentifier, TableMetadata>());

        Json(report).GetProperty("dialect").GetString().ShouldBe(expected);
    }

    [Fact]
    public async Task SunsettingProblem_Phase_IsUpperSnake()
    {
        var service = new SchemaSunsettingService();
        var start = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);
        await service.RegisterRuleAsync(new FieldSunsettingRule(
            Guid.NewGuid(), "Users", "legacy_phone", start, start.AddDays(10), "phone_e164", "E.164", TimeSpan.FromDays(2), 0, 0, 426));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-WIRE"), new Claim("tenant_id", "acme"), new Claim(ClaimTypes.Role, "acme:GovernanceAdmin")],
            "Bearer"));
        var context = new DefaultHttpContext
        {
            User = principal,
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
        };
        context.Response.Body = new MemoryStream();
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("acme");
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId("acme"));

        var result = await GovernanceEndpoints.EvaluateSunsettingAsync(
            new EvaluateFieldSunsettingRequest("Users", "legacy_phone", start.AddDays(20)), service, context);
        await result.ExecuteAsync(context);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status410Gone);
        context.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(context.Response.Body);
        body.RootElement.GetProperty("phase").GetString().ShouldBe("HARD_SUNSET");
    }
}
