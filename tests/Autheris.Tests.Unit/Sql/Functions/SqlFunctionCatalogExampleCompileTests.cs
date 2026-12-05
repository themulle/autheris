namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Functions;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>Every catalog example is real: it compiles through the governed compiler on each dialect that lists the function.</summary>
public sealed class SqlFunctionCatalogExampleCompileTests
{
    private static readonly TableIdentity T = new("main", "t");

    private static FastSqlEngine Engine() => new()
    {
        ParseTimeout = TimeSpan.Zero,
        ParseConcurrencyLimiter = new SemaphoreSlim(1, 1),
    };

    private static CompileRequest Request(TargetSqlDialect dialect, IReadOnlySet<string> allowed)
    {
        var catalog = new InMemoryTableCatalog(
            [
                new TableCatalogEntry(
                    T,
                    [
                        new CatalogColumn("x", "INTEGER"), new CatalogColumn("name", "VARCHAR"), new CatalogColumn("amount", "DOUBLE"),
                        new CatalogColumn("created_at", "TIMESTAMP"),
                    ],
                    null,
                    1)
            ],
            "main");
        var policies = new NoOpPolicies();
        return new()
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            TranslateTrinoDateFunctions = true,
            TimeZoneConversionAvailable = true,
            AllowedFunctions = allowed,
            Policy = new GovernancePolicy
            {
                RowFilters = policies,
                Masks = policies,
                Catalog = catalog,
                Tenant = new TenantBinding("__autheris_tenant", "acme", SqlParameterType.String),
            },
        };
    }

    private static string? TryCompile(FastSqlEngine engine, TargetSqlDialect dialect, IReadOnlySet<string> allowed, string example)
    {
        try
        {
            engine.Compile($"SELECT {example} FROM t".AsMemory(), Request(dialect, allowed), CancellationToken.None);
            return null;
        }
        catch (Exception ex)
        {
            return ex.GetType().Name + ": " + ex.Message;
        }
    }

    [Fact]
    public void EveryExample_CompilesOnEveryListingDialect_AndOnDuckDbWhenFederated()
    {
        var engine = Engine();
        var failures = new List<string>();
        int checkedExamples = 0;

        foreach (var d in SqlFunctionCatalogConsistencyTests.Admitted)
        {
            var allowed = SqlFunctionAllowlists.EffectiveWebSql(d, null);
            var set = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.SingleSource(d), SqlFunctionCatalogConsistencyTests.Admitted, null, true);
            foreach (var f in set.Functions.Where(static f => f.Example is not null && f.Dialects.Length > 0))
            {
                checkedExamples++;
                var error = TryCompile(engine, d, allowed, f.Example!);
                if (error is not null) failures.Add($"{d} {f.Name}: {f.Example} => {error}");
            }
        }

        foreach (var f in SqlFunctionCatalog.Functions.Values.Where(static f => f.Example is not null && SqlFunctionAllowlists.Federated.Contains(f.Name)))
        {
            checkedExamples++;
            var error = TryCompile(engine, TargetSqlDialect.DuckDb, SqlFunctionAllowlists.Federated, f.Example!);
            if (error is not null) failures.Add($"DuckDb {f.Name}: {f.Example} => {error}");
        }

        checkedExamples.ShouldBeGreaterThan(200);
        failures.ShouldBeEmpty(string.Join("\n", failures));
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_GeneratorUnsupportedNames_AreRefusedByGenerator()
    {
        var engine = Engine();
        int pairs = 0;
        foreach (var d in SqlFunctionCatalogConsistencyTests.Admitted)
        {
            var accepted = SqlFunctionAllowlists.CompilerNames(d);
            foreach (var name in SqlFunctionAllowlists.GeneratorUnsupported(d))
            {
                pairs++;
                var example = SqlFunctionCatalog.Functions[name].Example!;
                TryCompile(engine, d, accepted, example).ShouldNotBeNull($"{name} on {d} compiles, so it must leave GeneratorUnsupported");
                SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.SingleSource(d), SqlFunctionCatalogConsistencyTests.Admitted, [name], true)
                    .Functions.ShouldNotContain(f => f.Name == name);
            }
        }

        pairs.ShouldBe(6);   // SQL Server: lpad, rpad, octet_length, nth_value; Oracle and Databricks: convert_timezone
    }

    private sealed class NoOpPolicies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;
        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}
