namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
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

    // Listed by the allowlist of the dialect, but the dialect generator refuses them (function-unsupported by design). They are open
    // findings for the function reference, pinned here so that a change on either side shows up.
    private static readonly string[] KnownUnsupported = ["SqlServer lpad", "SqlServer rpad", "SqlServer octet_length"];

    private static bool Supports(TargetSqlDialect dialect, string name) =>
        name != "convert_timezone" || DialectCapabilityTable.Default.Get(dialect).SupportsTimeZoneConversion;

    [Fact]
    public void EveryExample_CompilesOnEveryListingDialect_AndOnDuckDbWhenFederated()
    {
        var engine = Engine();
        var failures = new List<string>();
        int checkedExamples = 0;

        foreach (var d in SqlFunctionCatalogConsistencyTests.Admitted)
        {
            var allowed = SqlFunctionAllowlists.EffectiveWebSql(d, null);
            var set = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.SingleSource(d), SqlFunctionCatalogConsistencyTests.Admitted, null);
            foreach (var f in set.Functions.Where(static f => f.Example is not null && f.Dialects.Length > 0))
            {
                if (!Supports(d, f.Name)) continue;
                checkedExamples++;
                var error = TryCompile(engine, d, allowed, f.Example!);
                if (error is not null) failures.Add($"{d} {f.Name}: {f.Example} => {error}");
                else KnownUnsupported.ShouldNotContain($"{d} {f.Name}");
            }
        }

        foreach (var f in SqlFunctionCatalog.Functions.Values.Where(static f => f.Example is not null && SqlFunctionAllowlists.Federated.Contains(f.Name)))
        {
            checkedExamples++;
            var error = TryCompile(engine, TargetSqlDialect.DuckDb, SqlFunctionAllowlists.Federated, f.Example!);
            if (error is not null) failures.Add($"DuckDb {f.Name}: {f.Example} => {error}");
        }

        checkedExamples.ShouldBeGreaterThan(200);
        var unexpected = failures.Where(f => !KnownUnsupported.Any(k => f.StartsWith(k + ":", StringComparison.Ordinal))).ToList();
        unexpected.ShouldBeEmpty(string.Join("\n", unexpected));
        failures.Count.ShouldBe(KnownUnsupported.Length);
    }

    private sealed class NoOpPolicies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;
        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => false;
        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}
