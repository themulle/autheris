namespace Autheris.Tests.Unit.Catalog;

using Autheris.Tests.Common;
using System.Collections;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Services;
using Autheris.Tests.Unit.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// #112 A1-13 (SEC-112-15, -22..-25): a semantic virtual table is visible only when it lives in the domain <c>t_&lt;hash&gt;</c> schema; a
/// virtual table under any other hash schema is dropped. The rule sits in the shared visibility engine, runs before consent evaluation and
/// is not re-admitted by consents.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogVirtualTableVisibilityTests
{
    private static readonly string ForeignSchema = SemanticVirtualTables.SchemaOf("foreign-domain");

    private static TableMetadata VirtualTable(string name = "orders", string? schema = null)
    {
        var id = new TableIdentifier(SemanticVirtualTables.Domain, schema ?? SemanticVirtualTables.DomainSchema(), name);
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = name,
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }, new TableColumn { ColumnName = "secret_col", DataType = "varchar" }]
        };
    }

    private static TableMetadata ForeignVirtualTable(string name = "orders") => VirtualTable(name, ForeignSchema);

    private static TableMetadata Malformed(string schema, string name = "m") =>
        VirtualTable(name) with { Identifier = new TableIdentifier("semantic", schema, name) };

    private static async Task<List<string>> VisibleAsync(ClaimsPrincipal user, IEnumerable<TableMetadata> tables, IConsentRepository consents)
    {
        var visible = await CatalogVisibility.VisibleTablesAsync(tables.ToList(), user, consents, contract: null);
        return visible.Select(t => t.Identifier.ToString()).Order().ToList();
    }

    private static string Id(TableMetadata t) => t.Identifier.ToString();

    [Fact]
    public async Task OwnVirtualTable_WithConsent_IsVisible_ForeignHashIsNot()
    {
        var own = VirtualTable();
        var foreign = ForeignVirtualTable();
        var consents = Wp0.Consents(Wp0.Allow(own.Identifier, "S-USER", "id"), Wp0.Allow(foreign.Identifier, "S-USER", "id"));

        var visible = await VisibleAsync(Wp0.User("S-USER"), [own, foreign], consents);

        visible.ShouldBe([Id(own)]);
    }

    [Fact]
    public async Task VirtualTable_ForeignHash_ConsentDoesNotReadmit()
    {
        var foreign = ForeignVirtualTable();
        // The consent row exists (a stray or hostile grant on a virtual table outside the domain schema).
        var consents = Wp0.Consents(Wp0.Allow(foreign.Identifier, "S-USER", "id"));

        (await VisibleAsync(Wp0.User("S-USER"), [foreign], consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task VirtualTable_ForeignHash_HiddenFromGovernanceAdmin()
    {
        var foreign = ForeignVirtualTable();
        var consents = Wp0.Consents(Wp0.Allow(foreign.Identifier, "S-OTHER", "id"));

        (await VisibleAsync(Wp0.User("S-ADM", ["GovernanceAdmin"]), [foreign], consents)).ShouldBeEmpty();
    }

    [Theory]
    [InlineData("t_xyz")]
    [InlineData("t_0123456789abcde")]
    [InlineData("T_0123456789ABCDEF")]
    [InlineData("semantic")]
    public async Task VirtualTable_MalformedSchema_Dropped(string schema)
    {
        var malformed = Malformed(schema);
        var consents = Wp0.Consents(Wp0.Allow(malformed.Identifier, "S-USER", "id"));

        (await VisibleAsync(Wp0.User("S-USER"), [malformed], consents)).ShouldBeEmpty();
    }

    [Fact]
    public async Task GatewayAdmin_SeesEveryVirtualTable()
    {
        var a = VirtualTable();
        var b = ForeignVirtualTable();

        (await VisibleAsync(Wp0.User("S-ROOT", ["GatewayAdmin"]), [a, b], Wp0.Consents())).ShouldBe(new[] { Id(a), Id(b) }.Order().ToList());
    }

    [Fact]
    public async Task UserSchemaNamedLikeDomainHash_IsAnOrdinaryTable()
    {
        // A real table of another domain whose schema looks like a domain hash is not a virtual table: normal consent rules apply.
        var lookalike = Wp0.Table("sales", "orders") with
        {
            Identifier = new TableIdentifier("sales", SemanticVirtualTables.DomainSchema(), "orders")
        };
        var consents = Wp0.Consents(Wp0.Allow(lookalike.Identifier, "S-USER", "id"));

        (await VisibleAsync(Wp0.User("S-USER"), [lookalike], consents)).ShouldBe([Id(lookalike)]);
    }

    [Fact]
    public async Task VirtualTable_DropRunsBeforeConsentEvaluation()
    {
        // A foreign virtual table whose masking rules throw when enumerated: consent evaluation of an allowed table enumerates them.
        var foreign = ForeignVirtualTable() with { ColumnMaskingRules = new ThrowingMaskingRules() };
        var consents = Wp0.Consents(Wp0.Allow(foreign.Identifier, "S-USER", "id"));

        (await VisibleAsync(Wp0.User("S-USER"), [foreign], consents)).ShouldBeEmpty();
    }

    [Fact]
    public void VirtualTableRule_AppliedInFilterForSubject()
    {
        var foreign = ForeignVirtualTable();
        var own = VirtualTable();
        var allConsents = new[] { Wp0.Allow(foreign.Identifier, "S-USER", "id"), Wp0.Allow(own.Identifier, "S-USER", "id") };

        var subject = CatalogVisibility.FilterForSubject([foreign, own], allConsents);

        subject.Select(Id).ShouldBe([Id(own)]);
    }

    private sealed class ThrowingMaskingRules : IReadOnlyDictionary<string, MaskingRule>
    {
        public MaskingRule this[string key] => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public IEnumerable<string> Keys => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public IEnumerable<MaskingRule> Values => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public int Count => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public bool ContainsKey(string key) => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public bool TryGetValue(string key, out MaskingRule value) => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        public IEnumerator<KeyValuePair<string, MaskingRule>> GetEnumerator() => throw new InvalidOperationException("consent evaluation reached a foreign virtual table");
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    // ---------------------------------------------------------------- information_schema and metadata listing

    [Fact]
    public async Task InformationSchema_Schemata_HidesForeignHashSchema()
    {
        var own = VirtualTable();
        var foreign = ForeignVirtualTable();
        var realTable = Wp0.Table("sales", "real_table");
        var repo = Wp0.Tables(own, foreign, realTable);
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(own, foreign, realTable);
        var consents = Wp0.Consents(
            Wp0.Allow(own.Identifier, "S-USER", "id"),
            Wp0.Allow(foreign.Identifier, "S-USER", "id"));
        var user = Wp0.User("S-USER");
        var options = Wp0.Options();

        foreach (var sql in new[]
        {
            "SELECT catalog_name, schema_name FROM information_schema.schemata",
            "SELECT table_catalog, table_schema, table_name, table_type FROM information_schema.tables",
            "SELECT table_schema, column_name FROM information_schema.columns",
            "SHOW SCHEMAS FROM semantic",
            "SHOW CATALOGS"
        })
        {
            var result = await TrinoMetadataQueryHandler.TryExecuteAsync(sql, user, repo, consents, options, null, visibility);

            result.ShouldNotBeNull(sql);
            var text = string.Join('|', result.Rows.SelectMany(r => r.Values.Select(v => v?.ToString())));
            text.ShouldNotContain(ForeignSchema, customMessage: sql);
        }

        var tables = await TrinoMetadataQueryHandler.TryExecuteAsync("SELECT table_schema, table_name, table_type FROM information_schema.tables", user, repo, consents, options, null, visibility);
        tables!.Rows.Select(r => (string?)r["table_schema"]).ShouldContain(SemanticVirtualTables.DomainSchema());
        tables.Rows.Single(r => (string?)r["table_schema"] == SemanticVirtualTables.DomainSchema())["table_type"].ShouldBe("VIEW");
    }

    [Fact]
    public async Task InformationSchema_TableType_ViewKeysOnTheSharedHelper_NotOnASchemaString()
    {
        var real = Wp0.Table("sales", "orders") with
        {
            Identifier = new TableIdentifier("sales", "semantic", "orders")
        };
        var repo = Wp0.Tables(real);
        var consents = Wp0.Consents(Wp0.Allow(real.Identifier, "S-USER", "id"));

        var result = await TrinoMetadataQueryHandler.TryExecuteAsync(
            "SELECT table_schema, table_name, table_type FROM information_schema.tables", Wp0.User("S-USER"), repo, consents, Wp0.Options(), null, TrinoMetadataVisibilityFakes.AllowAll(real));

        result!.Rows.Single()["table_type"].ShouldBe("BASE TABLE");
    }

    [Fact]
    public async Task DescribeForeignHashVirtualTable_SameErrorAsMissing()
    {
        var foreign = ForeignVirtualTable();
        var consents = Wp0.Consents(Wp0.Allow(foreign.Identifier, "S-USER", "id"));
        var repo = Wp0.Tables(foreign);
        var options = Wp0.Options();
        var service = CatalogVisibilityTestFactory.Create(repo, consents, options);
        var mcp = new McpDatasetCatalog(
            repo, consents, Substitute.For<IGatewayExecutionService>(), Substitute.For<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            options: Options.Create(options), visibilityService: service);
        var user = Wp0.User("S-USER");

        var foreignError = await Should.ThrowAsync<Exception>(() => mcp.DescribeDatasetAsync(user, foreign.Identifier.ToString()));
        var missingError = await Should.ThrowAsync<Exception>(() => mcp.DescribeDatasetAsync(user, "semantic." + ForeignSchema + ".nothing"));

        foreignError.GetType().ShouldBe(missingError.GetType());
        foreignError.Message.Replace("orders", "nothing").ShouldBe(missingError.Message);
        (await service.FindVisibleAsync(CatalogVisibilityTestFactory.Caller(user), foreign.Identifier)).ShouldBeNull();
    }

    // ---------------------------------------------------------------- parity across REST, MCP and GraphQL

    public enum Caller { Subject, GovernanceAdmin, GatewayAdmin }

    private static ClaimsPrincipal UserOf(Caller c) => c switch
    {
        Caller.Subject => Wp0.User("S-USER"),
        Caller.GovernanceAdmin => Wp0.User("S-USER", ["GovernanceAdmin"]),
        _ => Wp0.User("S-USER", ["GatewayAdmin"])
    };

    public static TheoryData<Caller> Callers() => new(Enum.GetValues<Caller>());

    [Theory]
    [MemberData(nameof(Callers))]
    public async Task CatalogVisibilityParity_VirtualTableRows_AllSurfaces(Caller caller)
    {
        var a = VirtualTable();
        var b = ForeignVirtualTable();
        var user = UserOf(caller);
        // Every caller holds an Allow consent on both virtual tables: only the schema rule can separate them.
        var consents = Wp0.Consents(Wp0.Allow(a.Identifier, "S-USER", "id"), Wp0.Allow(b.Identifier, "S-USER", "id"));
        var tables = Wp0.Tables(a, b);
        var options = Wp0.Options();
        var service = CatalogVisibilityTestFactory.Create(tables, consents, options);

        var rest = new CatalogDiscoveryService(tables, global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(Substitute.For<IAuditLogRepository>()), Options.Create(options), service);
        var restNames = (await rest.ListDatasetsAsync(Wp0.Context(user))).Select(s => $"{s.Domain}.{s.Schema}.{s.Table}").Order().ToList();
        var mcp = new McpDatasetCatalog(
            tables, consents, Substitute.For<IGatewayExecutionService>(), Substitute.For<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            options: Options.Create(options), visibilityService: service);
        var mcpNames = (await mcp.ListDatasetsAsync(user)).Datasets.Select(d => d.Id).Order().ToList();
        var accessor = Substitute.For<IHttpContextAccessor>();
        accessor.HttpContext.Returns(new DefaultHttpContext { User = user });
        var graphQl = (await new Query().GetCatalogAsync(null, null, null, null, null, tables, consents, null, null, accessor, Options.Create(options), service))
            .Select(t => $"{t.Domain}.{t.Schema}.{t.TableName}").Order().ToList();

        var expected = caller == Caller.GatewayAdmin ? new[] { Id(a), Id(b) }.Order().ToList() : [Id(a)];
        restNames.ShouldBe(expected, "REST");
        // #1762: MCP names a semantic model by its short name (semantic.<model>).
        mcpNames.ShouldBe(expected.Select(e => Autheris.Application.Catalog.CatalogObjectNames.ShortName(TableIdentifier.Parse(e)).ToLowerInvariant()).Order().ToList(), "MCP");
        graphQl.ShouldBe(expected, "GraphQL");
    }
}
