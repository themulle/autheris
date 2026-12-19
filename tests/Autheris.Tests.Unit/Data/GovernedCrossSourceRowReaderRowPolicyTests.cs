namespace Autheris.Tests.Unit.Data;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed class GovernedCrossSourceRowReaderRowPolicyTests
{
    private static readonly PolicyPredicateRenderer Renderer = new();

    private static TableMetadata Target(string sourceType = "PostgreSql") => new()
    {
        Identifier = new TableIdentifier("crm", "Sales", "Customers"),
        Table = new Table
        {
            SourceName = "crm",
            SchemaName = "Sales",
            TableName = "Customers",
            SourceType = sourceType,
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "CustomerId" },
            new TableColumn { ColumnName = "Name" },
            new TableColumn { ColumnName = "TenantId" }
        ]
    };

    private static PolicyPredicateRowPolicy TenantPolicy(TargetSqlDialect dialect, string tenantValue)
    {
        var namer = new PolicyParameterNamer("__gql_rls_");
        var param = namer.Add(new PolicyValue(tenantValue, SqlParameterType.String));
        var expr = new BinaryExpression(PolicyParameterNamer.Column("TenantId"), BinaryOperator.Equal, param);
        return new PolicyPredicateRowPolicy(PolicyPredicate.Create(expr, namer.Values), dialect, Renderer);
    }

    [Fact]
    public void BuildStatement_WithNullRowPolicy_ProducesUnchangedSql()
    {
        var request = new CrossSourceKeyReadRequest(
            Target("PostgreSql"),
            ["CustomerId"],
            ["Name"],
            [new CompositeKey(new object?[] { 7 })],
            "S-1-5-1") { RowPolicy = null };

        var (sql, parameters) = GovernedCrossSourceRowReader.BuildStatement(request);

        sql.ShouldBe("SELECT \"Name\", \"CustomerId\" FROM \"Sales\".\"Customers\" WHERE (\"CustomerId\" IN (@p0))");
        parameters.Count.ShouldBe(1);
        parameters[0].Name.ShouldBe("@p0");
        parameters[0].Value.ShouldBe(7);
    }

    [Fact]
    public void BuildStatement_PostgreSql_WithTypedRowPolicy_PushesDownPredicateWithDisjointParameters()
    {
        var policy = TenantPolicy(TargetSqlDialect.PostgreSql, "tenant-a");
        var request = new CrossSourceKeyReadRequest(
            Target("PostgreSql"),
            ["CustomerId"],
            ["Name"],
            [new CompositeKey(new object?[] { 42 })],
            "S-1-5-1") { RowPolicy = policy };

        var (sql, parameters) = GovernedCrossSourceRowReader.BuildStatement(request);

        sql.ShouldContain($"FROM \"Sales\".\"Customers\" \"{RowFilterAliases.Target}\" WHERE (\"CustomerId\" IN (@p0)) AND (");
        sql.ShouldContain("\"TenantId\"");
        sql.ShouldContain("@__cs_rls_0");
        sql.ShouldNotContain("tenant-a");
        sql.ShouldNotContain("@__gql_rls_0");
        parameters.ShouldContain(p => p.Name == "@p0" && Equals(p.Value, 42));
        parameters.ShouldContain(p => p.Name == "@__cs_rls_0" && Equals(p.Value, "tenant-a"));
    }

    [Fact]
    public void BuildStatement_SqlServer_WithTypedRowPolicy_PushesDownPredicateWithDisjointParameters()
    {
        var policy = TenantPolicy(TargetSqlDialect.SqlServer, "tenant-b");
        var request = new CrossSourceKeyReadRequest(
            Target("SqlServer"),
            ["CustomerId"],
            ["Name"],
            [new CompositeKey(new object?[] { 99 })],
            "S-1-5-1") { RowPolicy = policy };

        var (sql, parameters) = GovernedCrossSourceRowReader.BuildStatement(request);

        sql.ShouldContain($"FROM [Sales].[Customers] [{RowFilterAliases.Target}] WHERE ([CustomerId] IN (@p0)) AND (");
        sql.ShouldContain("TenantId");
        sql.ShouldContain("@__cs_rls_0");
        sql.ShouldNotContain("tenant-b");
        parameters.ShouldContain(p => p.Name == "@p0" && Equals(p.Value, 99));
        parameters.ShouldContain(p => p.Name == "@__cs_rls_0" && Equals(p.Value, "tenant-b"));
    }

    [Fact]
    public void BuildStatement_WithMismatchedDialectRowPolicy_SkipsPushdownSafely()
    {
        var sqlServerPolicy = TenantPolicy(TargetSqlDialect.SqlServer, "tenant-b");
        var request = new CrossSourceKeyReadRequest(
            Target("PostgreSql"),
            ["CustomerId"],
            ["Name"],
            [new CompositeKey(new object?[] { 7 })],
            "S-1-5-1") { RowPolicy = sqlServerPolicy };

        var (sql, parameters) = GovernedCrossSourceRowReader.BuildStatement(request);

        sql.ShouldBe("SELECT \"Name\", \"CustomerId\" FROM \"Sales\".\"Customers\" WHERE (\"CustomerId\" IN (@p0))");
        parameters.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Resolver_PassesTargetRowPolicyIntoRequest_AndRetainsInMemoryFiltering()
    {
        var targetMetadata = Target("PostgreSql");
        var policy = TenantPolicy(TargetSqlDialect.PostgreSql, "tenant-a");
        var decision = TableAccessDecision.Allowed(
                targetMetadata.Identifier,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                {
                    ["CustomerId"] = ColumnAccessLevel.Clear,
                    ["Name"] = ColumnAccessLevel.Clear,
                    ["TenantId"] = ColumnAccessLevel.Clear
                })
            .WithAdditionalRowPolicy(policy);

        CrossSourceKeyReadRequest? captured = null;
        var rowReader = Substitute.For<ICrossSourceRowReader>();
        rowReader.ReadRowsByKeysAsync(Arg.Do<CrossSourceKeyReadRequest>(r => captured = r), Arg.Any<CancellationToken>())
            .Returns([
                new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["CustomerId"] = 7,
                    ["Name"] = "AllowedRow",
                    ["TenantId"] = "tenant-a"
                },
                new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["CustomerId"] = 7,
                    ["Name"] = "FilteredRow",
                    ["TenantId"] = "tenant-other"
                }
            ]);

        var metadataRepo = Substitute.For<ITableMetadataRepository>();
        metadataRepo.GetTableMetadataAsync(targetMetadata.Identifier, Arg.Any<CancellationToken>())
            .Returns(targetMetadata);

        var pdp = Substitute.For<IAccessDecisionPoint>();
        pdp.DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>())
            .Returns(decision);

        var maskingProvider = Substitute.For<IColumnMaskingProvider>();
        var auditLog = Substitute.For<IAuditLogRepository>();

        var resolver = new CrossSourceRelationResolver(
            metadataRepo,
            pdp,
            rowReader,
            maskingProvider,
            auditLog,
            options: Options.Create(new CrossSourceRelationOptions { MaxBatchSize = 100, MaxNestedRows = 100 }));

        var parentId = new TableIdentifier("erp", "Sales", "Orders");
        metadataRepo.GetTableMetadataAsync(parentId, Arg.Any<CancellationToken>())
            .Returns(new TableMetadata
            {
                Identifier = parentId,
                Table = new Table
                {
                    SourceName = "erp",
                    SchemaName = "Sales",
                    TableName = "Orders",
                    SourceType = "PostgreSql",
                    DataSourceType = DataSourceType.Sql,
                    IsActive = true
                },
                Columns = [new TableColumn { ColumnName = "CustomerId" }]
            });
        var relation = new TableRelation
        {
            RelationName = "customer",
            ParentTableIdentifier = parentId,
            ChildTableIdentifier = targetMetadata.Identifier,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["CustomerId"],
            JoinKeysChild = ["CustomerId"],
            AllowCrossDataSource = true
        };

        var user = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "user-1"),
            new Claim("sub", "user-1"),
            new Claim("autheris:user_sid", "S-1-5-1")
        ], "test"));
        var parentRows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["CustomerId"] = 7 }
        };

        var result = await resolver.ResolveRelationAsync(
            new CrossSourceRelationRequest(relation, parentRows, user, SelectColumns: ["Name"]));

        captured.ShouldNotBeNull();
        captured.RowPolicy.ShouldNotBeNull();
        captured.RowPolicy!.Fingerprint.ShouldBe(policy.Fingerprint);

        // Defense-in-depth: in-memory filter still drops rows not matching the target policy.
        result.OneToManyByParentIndex.Count.ShouldBe(1);
        var matched = result.OneToManyByParentIndex[0];
        matched.Count.ShouldBe(1);
        matched[0]["Name"].ShouldBe("AllowedRow");
    }
}
