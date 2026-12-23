using Autheris.Tests.Common;

namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Spark stand-in for Databricks SELECT without an evaluation fence: the forms that stay allowed run on the rows behind a subquery policy.
/// The refusal of the other forms is covered by <see cref="AstCompilerDatabricksUnfencedRefusalTests"/>, which needs no Spark.
/// </summary>
[Trait("Category", "Spark")]
public sealed class AstCompilerDatabricksSparkUnfencedGuardTests : IClassFixture<SparkProxyFixture>
{
    private static readonly TableIdentity Orders = new("default", "orders", "spark_catalog");
    private static readonly TableIdentity Entitlements = new("default", "entitlements", "spark_catalog");

    private readonly SparkProxyFixture _spark;
    private readonly FastSqlEngine _engine = new();

    public AstCompilerDatabricksSparkUnfencedGuardTests(SparkProxyFixture spark) => _spark = spark;

    internal sealed class Policies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public Dictionary<TableIdentity, PolicyPredicate> Predicates { get; } = new();
        public bool ShouldApplyPolicy(TableIdentity table) => Predicates.ContainsKey(table);
        public PolicyPredicate GetPredicate(TableIdentity table) => Predicates.TryGetValue(table, out var p) ? p : PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => throw new InvalidOperationException();
    }

    private static ColumnReference Col(string name, params string[] qualifier) =>
        new(new SqlQualifiedName(qualifier.Select(q => new SqlIdentifier(q)).Append(new SqlIdentifier(name, true)).ToArray()));

    /// <summary>The visibility of an order follows its entitlement row (a subquery policy, which Spark plans as a semi join).</summary>
    private static PolicyPredicate EntitlementPolicy() => PolicyPredicate.Create(
        new ExistsExpression(new SelectStatement(null,
            new QuerySpecification(false,
                new SelectItem[] { new ColumnSelectItem(Col("id", "e"), null) },
                new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("spark_catalog", true), new SqlIdentifier("default", true), new SqlIdentifier("entitlements", true) }), new SqlIdentifier("e", true)),
                new BinaryExpression(Col("orderid", "e"), BinaryOperator.Equal, Col("id", "autheris_target")),
                null, null), null, null)),
        new Dictionary<string, PolicyValue>());

    internal static CompileRequest Request()
    {
        var policies = new Policies();
        policies.Predicates[Orders] = EntitlementPolicy();
        return new CompileRequest
        {
            TargetDialect = TargetSqlDialect.Databricks,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowExperimentalDialect = true,
            Policy = new GovernancePolicy
            {
                RowFilters = policies,
                Masks = policies,
                Catalog = new InMemoryTableCatalog(new[]
                {
                    new TableCatalogEntry(Orders, ImmutableArray.Create(
                        new CatalogColumn("id", "INT"), new CatalogColumn("tenantid", "STRING", "UTF8_BINARY"), new CatalogColumn("region", "STRING"),
                        new CatalogColumn("status", "STRING"), new CatalogColumn("amount", "DECIMAL(18,2)"), new CatalogColumn("email", "STRING")), 1),
                    new TableCatalogEntry(Entitlements, ImmutableArray.Create(
                        new CatalogColumn("id", "INT"), new CatalogColumn("tenantid", "STRING", "UTF8_BINARY"), new CatalogColumn("orderid", "INT")), 1)
                }, "default")
            }
        };
    }

    private async Task<List<int>> RunAsync(string sql, IReadOnlyDictionary<string, object?>? client = null)
    {
        if (!_spark.IsAvailable) throw new InvalidOperationException("The Spark proxy did not start: " + _spark.StartupError);
        var compiled = _engine.Compile(sql.AsMemory(), Request(), CancellationToken.None);
        var response = await _spark.SendAsync(new JsonObject
        {
            ["op"] = "query", ["sql"] = compiled.Sql,
            ["params"] = AstCompilerDatabricksSparkExecutionTests.Parameters(compiled, client ?? new Dictionary<string, object?>())
        });
        if (response?["ok"]?.GetValue<bool>() != true)
        {
            throw new InvalidOperationException("Spark rejected the statement: " + response?["error"] + " | SQL: " + compiled.Sql);
        }

        return response["rows"]!.AsArray().Select(r => r!.AsArray()[0]!.GetValue<int>()).OrderBy(x => x).ToList();
    }

    [SparkFact]
    public async Task AllowedForms_RunOnTheRowsBehindTheSubqueryPolicy()
    {
        // The entitlements make orders 1, 2, 3 and 6 visible.
        (await RunAsync("SELECT id FROM orders WHERE CASE WHEN amount > 15 THEN substr(email, 1, 2147483647) LIKE 'bob%' ELSE FALSE END"))
            .ShouldBe(new List<int> { 2 });
        (await RunAsync("SELECT id FROM orders WHERE email LIKE 'alice!%%' ESCAPE '!' OR email LIKE 'bob%' ESCAPE '!'"))
            .ShouldBe(new List<int> { 2 });
        (await RunAsync("SELECT id FROM orders WHERE email LIKE __param_p", new Dictionary<string, object?> { ["p"] = "upper%" }))
            .ShouldBe(new List<int> { 3 });
    }
}
