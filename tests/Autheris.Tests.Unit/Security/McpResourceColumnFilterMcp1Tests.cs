namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// MCP-1: resources/list and resources/read must apply the same table and column visibility as the GraphQL catalog:
/// unconditional Deny consents hide the table, denied or not granted columns appear in no resource.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpResourceColumnFilterMcp1Tests
{
    private static readonly TableIdentifier Hr = new("corp", "public", "employees");
    private static readonly TableIdentifier Payroll = new("corp", "public", "payroll");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, SourceName = id.Domain, SourceType = "PostgreSQL" },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int", Description = "Key" },
            new TableColumn { ColumnName = "name", DataType = "varchar", Description = "Display name" },
            new TableColumn { ColumnName = "salary_band", DataType = "varchar", Description = "Confidential salary band" }
        ]
    };

    private static ClaimsPrincipal User() =>
        new(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-MCP-USER")            ],
            "MCP"));

    private static SemanticMcpCompiler CreateCompiler(params Consent[] consents) => CreateCompiler(null, consents);

    private static SemanticMcpCompiler CreateCompiler(Autheris.Application.Policy.Pdp.IAccessDecisionPoint? decisionPoint, params Consent[] consents)
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(new List<TableMetadata> { Table(Hr), Table(Payroll) }));
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(repo);

        var consentRepo = Substitute.For<IConsentRepository>();
        consentRepo.GetAllActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(consents.ToList()));

        return new SemanticMcpCompiler(
            repo,
            NullLogger<SemanticMcpCompiler>.Instance,
            null,
            consentRepo,
            decisionPoint: decisionPoint ?? Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll());
    }

    [Fact]
    public async Task DeniedColumn_AppearsInNoResource()
    {
        var compiler = CreateCompiler(
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Allow},
            new Consent
            {
                TableIdentifier = Hr,
                Effect = ConsentEffect.Deny,
                ColumnRules = [new ConsentColumnRule { ColumnName = "salary_band", AccessLevel = ColumnAccessLevel.Deny }]
            });

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldNotBeEmpty();
        resources.ShouldAllBe(r => !r.Text.Contains("salary_band") && !r.Uri.Contains("salary_band"));
        resources.ShouldContain(r => r.Uri == "dbt://models/corp/public/employees/columns/name/docs");
    }

    [Fact]
    public async Task ColumnRestrictedAllow_ShowsOnlyGrantedColumns()
    {
        var compiler = CreateCompiler(
            new Consent
            {
                TableIdentifier = Hr,
                Effect = ConsentEffect.Allow,
                ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
            });

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldAllBe(r => !r.Text.Contains("`name`") && !r.Text.Contains("salary_band"));
    }

    [Fact]
    public async Task UnconditionalDeny_HidesTable()
    {
        var compiler = CreateCompiler(
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Allow},
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Deny},
            new Consent { TableIdentifier = Payroll, Effect = ConsentEffect.Allow});

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldAllBe(r => !r.Uri.Contains("employees"));
        resources.ShouldContain(r => r.Uri.Contains("payroll"));
    }

    [Fact]
    public async Task TableWithDenyMaskingRule_OmitsDeniedColumnFromGlossaryAndDocs()
    {
        var tableWithDeny = Table(Hr) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>
            {
                ["salary_band"] = new MaskingRule { RuleType = "DENY" }
            }
        };

        var repo = Substitute.For<ITableMetadataRepository>();
        repo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(new List<TableMetadata> { tableWithDeny }));
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(repo);

        var compiler = new SemanticMcpCompiler(repo, NullLogger<SemanticMcpCompiler>.Instance, options: Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions { Insecure = new Autheris.Domain.Options.InsecureGettingStartedOptions { danger_bypass_mcp_auth = true } }));
        var resources = await compiler.GetSemanticResourcesAsync("corp");

        var glossary = resources.FirstOrDefault(r => r.Uri.StartsWith("glossary://", StringComparison.Ordinal));
        glossary.ShouldNotBeNull();
        glossary.Text.ShouldContain("`name`");
        glossary.Text.ShouldNotContain("salary_band");

        // Column docs for salary_band should not be generated
        resources.ShouldNotContain(r => r.Uri.Contains("salary_band"));
    }

    [Fact]
    public async Task UserWithUnconstrainedAllowAndSpecificDenyColumnRule_OmitsDeniedColumnFromGlossaryAndDocs()
    {
        // SR15-52: Even if an unconstrained Allow exists, a user-specific consent with a Deny column rule
        // must exclude the denied column from generated glossary and docs resources.
        var compiler = CreateCompiler(
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Allow},
            new Consent
            {
                TableIdentifier = Hr,
                Effect = ConsentEffect.Allow,
                ColumnRules = [new ConsentColumnRule { ColumnName = "salary_band", AccessLevel = ColumnAccessLevel.Deny }]
            });

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldNotBeEmpty();
        resources.ShouldAllBe(r => !r.Text.Contains("salary_band") && !r.Uri.Contains("salary_band"));
    }

    [Fact]
    public async Task NullConsentRepo_WithoutBypass_FailsClosed()
    {
        // Fail-closed: when consent repository is null and auth is not bypassed, no tables/resources should be returned
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(new List<TableMetadata> { Table(Hr) }));
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(repo);

        var compiler = new SemanticMcpCompiler(repo, NullLogger<SemanticMcpCompiler>.Instance, null, null);
        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldBeEmpty();
    }

    [Fact]
    public async Task ColumnDeniedByTheDecision_AppearsInNoResource()
    {
        var compiler = CreateCompiler(
            new ColumnDecisionPoint(new Dictionary<string, ColumnAccessLevel>
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["name"] = ColumnAccessLevel.Clear,
                ["salary_band"] = ColumnAccessLevel.Deny
            }),
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Allow });

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldContain(r => r.Uri == "dbt://models/corp/public/employees/columns/name/docs");
        resources.ShouldAllBe(r => !r.Text.Contains("salary_band") && !r.Uri.Contains("salary_band"));
        (await compiler.ReadSemanticResourceAsync(User(), "dbt://models/corp/public/employees/columns/salary_band/docs")).ShouldBeNull();
    }

    [Fact]
    public async Task TableDeniedByTheDecision_ListsNoColumn()
    {
        var compiler = CreateCompiler(
            new ColumnDecisionPoint(null),
            new Consent { TableIdentifier = Hr, Effect = ConsentEffect.Allow });

        var resources = await compiler.GetSemanticResourcesAsync(principal: User());

        resources.ShouldAllBe(r => !r.Text.Contains("salary_band") && !r.Text.Contains("`name`") && !r.Uri.Contains("/columns/"));
    }

    private sealed class ColumnDecisionPoint(IReadOnlyDictionary<string, ColumnAccessLevel>? columns)
        : Autheris.Application.Policy.Pdp.IAccessDecisionPoint
    {
        private TableAccessDecision Decide(TableIdentifier id) => columns is null
            ? TableAccessDecision.Denied(id, "NO_GRANT")
            : TableAccessDecision.Allowed(id, columns);

        public ValueTask<Autheris.Application.Policy.Pdp.AccessExplanation> ExplainAsync(Autheris.Application.Policy.Pdp.AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<TableAccessDecision> DecideAsync(Autheris.Application.Policy.Pdp.AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(Decide(request.Object.Identifier));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            Autheris.Domain.Security.SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            Autheris.Application.Policy.Pdp.AccessOperation operation,
            Autheris.Application.Policy.Pdp.AccessTransport transport,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(o => Decide(o.Identifier)).ToList());
    }
}
