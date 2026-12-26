#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using System.Collections.Immutable;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Catalog;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using NSubstitute;
using Shouldly;
using System.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Unit.Sql.Policy;

/// <summary>WP-X0l: the single assembled typed policy per statement, consumed by <c>ISqlEngine.Compile</c> (SEC-ADG-02, SEC-X1-04).</summary>
public sealed class GovernancePolicyFactoryTests
{
    private static readonly TableIdentifier OrdersId = new("d", "main", "orders");
    private static readonly TableIdentifier InvoicesId = new("d", "main", "invoices");
    private static readonly TableIdentity Orders = new("main", "orders");
    private static readonly TableIdentity Invoices = new("main", "invoices");
    private static readonly PolicyPredicateRenderer Renderer = new();
    private static readonly RowPolicyFactory RowPolicies = new(Renderer);
    private readonly FastSqlEngine _engine = new();

    private static TableCatalogEntry Entry(TableIdentity id) => new(id, ImmutableArray.Create(
        new CatalogColumn("id", "INTEGER"), new CatalogColumn("region", "TEXT"), new CatalogColumn("email", "TEXT")), 1);

    private static ITableCatalog Catalog(params TableCatalogEntry[] entries) => new InMemoryTableCatalog(entries, "main");

    private static GovernancePolicyFactory Factory(
        ITableCatalog catalog, out IGovernedCatalogProvider provider, GatewayOptions? options = null, Func<TableIdentifier, TableMetadata?>? metadata = null)
    {
        provider = Substitute.For<IGovernedCatalogProvider>();
        provider.GetCatalogAsync(Arg.Any<GovernedDataSource>(), Arg.Any<IReadOnlyCollection<TableIdentifier>>(), Arg.Any<CancellationToken>())
            .Returns(new ValueTask<ITableCatalog>(catalog));
        var tables = Substitute.For<ITableMetadataRepository>();
        tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(call => Task.FromResult(metadata is null ? DependentMetadata(call.Arg<TableIdentifier>()) : metadata(call.Arg<TableIdentifier>())));
        return new GovernancePolicyFactory(provider, tables, Microsoft.Extensions.Options.Options.Create(options ?? new GatewayOptions()));
    }

    private static TableMetadata DependentMetadata(TableIdentifier id, bool active = true, string sourceName = "ds") => new()
    {
        Table = new Table { SourceName = sourceName, SchemaName = id.Schema, TableName = id.TableName, IsActive = active },
        Identifier = id,
        Columns = [new TableColumn { ColumnName = "id" }]
    };

    private static IRowPolicy RegionPolicy(string region = "EU", TargetSqlDialect dialect = TargetSqlDialect.PostgreSql)
    {
        var namer = new PolicyParameterNamer("__gql_rls_");
        var parameter = namer.Add(new PolicyValue(region, SqlParameterType.String));
        var expression = new BinaryExpression(PolicyParameterNamer.Column("region"), BinaryOperator.Equal, parameter);
        return new PolicyPredicateRowPolicy(PolicyPredicate.Create(expression, namer.Values), dialect, Renderer);
    }

    private static TableAccessDecision Allowed(TableIdentifier table, IRowPolicy? rowPolicy = null, ColumnAccessLevel email = ColumnAccessLevel.Clear, IColumnMaskPolicy? masks = null)
    {
        var decision = TableAccessDecision.Allowed(table,
            new Dictionary<string, ColumnAccessLevel> { ["email"] = email }, hasUnconstrainedColumnAllow: true);
        if (rowPolicy != null)
        {
            decision = decision.WithAdditionalRowPolicy(rowPolicy);
        }

        return masks is null ? decision : decision with { ColumnMasks = masks };
    }

    private static ColumnMaskPolicy EmailMask() => new(new Dictionary<string, MaskSpec>
    {
        ["email"] = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(null, "email", DatabaseDialect.PostgreSql)
    });

    private static GovernedPolicyInput Input(
        IReadOnlyDictionary<TableIdentity, TableAccessDecision> decisions, IEnumerable<TableIdentity>? withoutRls = null) =>
        new("ds", decisions, (withoutRls ?? []).ToHashSet(), GovernedSubqueryStrategy.Correlated);

    private static CompileRequest Request(GovernancePolicy policy, bool dml = false) =>
        CompileRequestFactory.Create(policy, TargetSqlDialect.PostgreSql, new WebSqlOptions(), dml, 100, new HashSet<string>(StringComparer.OrdinalIgnoreCase));

    private async Task<CompileRequest> AssembleAsync(
        IReadOnlyDictionary<TableIdentity, TableAccessDecision> decisions, IEnumerable<TableIdentity>? withoutRls = null, params TableCatalogEntry[] entries)
    {
        var factory = Factory(Catalog(entries.Length == 0 ? [Entry(Orders), Entry(Invoices)] : entries), out _);
        return Request(await factory.CreateAsync(Input(decisions, withoutRls), CancellationToken.None));
    }

    [Fact]
    public async Task TypedRowPolicy_FiltersRows_AndIsBound()
    {
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy("EU")) });

        var compiled = _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None);

        compiled.Sql.ShouldNotContain("'EU'");
        compiled.Parameters.Select(p => p.Value).ShouldContain("EU");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Row_policies_of_two_joined_tables_keep_their_own_values()
    {
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = Allowed(OrdersId, RegionPolicy("EU")),
            [Invoices] = Allowed(InvoicesId, RegionPolicy("US"))
        });

        var compiled = _engine.Compile("SELECT o.id FROM orders o JOIN invoices i ON o.id = i.id".AsMemory(), request, CancellationToken.None);

        var bound = compiled.Parameters.Where(static p => p.Value is "EU" or "US").ToList();
        bound.Select(static p => p.Value).ShouldBe(["EU", "US"], ignoreOrder: true);
        bound.Select(static p => p.Name).Distinct().Count().ShouldBe(2);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT o.email, i.email AS other FROM orders o JOIN invoices i ON o.id = i.id")]
    [InlineData("SELECT o.email FROM orders o JOIN invoices i ON o.id = i.id")]
    public async Task Masks_of_equally_named_columns_of_two_joined_tables_keep_their_own_values(string sql)
    {
        static ColumnMaskPolicy Mask(string replacement) => new(new Dictionary<string, MaskSpec>
        {
            ["email"] = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(new MaskingRule { RuleType = "REDACT", Replacement = replacement }, "email", DatabaseDialect.PostgreSql)
        });
        var request = await AssembleAsync(
            new Dictionary<TableIdentity, TableAccessDecision>
            {
                [Orders] = Allowed(OrdersId, email: ColumnAccessLevel.Mask, masks: Mask("order-mask")),
                [Invoices] = Allowed(InvoicesId, email: ColumnAccessLevel.Mask, masks: Mask("invoice-mask"))
            },
            withoutRls: [Orders, Invoices]);

        var compiled = _engine.Compile(sql.AsMemory(), request, CancellationToken.None);

        var bound = compiled.Parameters.Where(static p => p.Value is "order-mask" or "invoice-mask").ToList();
        bound.ShouldContain(static p => (string)p.Value! == "order-mask");
        bound.GroupBy(static p => p.Name).ShouldAllBe(static g => g.Select(p => p.Value).Distinct().Count() == 1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Create_NeverSetsAWritePermit_UntilWriteGrantsAreWired()
    {
        // SEC-SIMPL-120: nothing derives a write permit from roles or decisions. The policy carries no permit, so every DML
        // statement is denied by the engine until WP-SIMPL-45 PR 4 and WP-SIMPL-46 wire the decision-point write decision.
        var factory = Factory(Catalog(Entry(Orders)), out _);
        var decisions = new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy()) };

        var policy = await factory.CreateAsync(Input(decisions), CancellationToken.None);

        policy.Write.ShouldBeNull();
        var request = Request(policy, dml: true);
        request.Policy.Write.ShouldBeNull();
        var ex = Should.Throw<SecurityException>(() =>
            _engine.Compile("DELETE FROM orders WHERE id = 1".AsMemory(), request, CancellationToken.None));
        ex.Message.ShouldBe("A write permit is required for DML operations.");
    }

    [Fact]
    public async Task MissingDecision_DeniesTable()
    {
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy()) });

        // invoices is in the catalog but has no decision: the compiler must not know it.
        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM invoices".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task DeniedDecision_DeniesTable()
    {
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = TableAccessDecision.Denied(OrdersId, "no")
        });

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task StringOnlyRowFilter_DeniesTable()
    {
        var legacy = TableAccessDecision.Allowed(OrdersId, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: "region = 'EU'", hasUnconstrainedColumnAllow: true);
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = legacy });

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task MaskedColumnWithoutTypedMask_DeniesTable()
    {
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = Allowed(OrdersId, RegionPolicy(), email: ColumnAccessLevel.Mask)
        });

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task CatalogSensitiveColumn_WithoutTypedMask_DeniesTable_WhenMetadataIsGiven()
    {
        var factory = Factory(Catalog(Entry(Orders)), out _);
        var metadata = new TableMetadata
        {
            Identifier = OrdersId,
            Columns = [new TableColumn { ColumnName = "email" }, new TableColumn { ColumnName = "id" }]
        }.WithPii("email");
        // No explicit level for email: only the catalog marks it sensitive, so it is masked unless a typed mask exists.
        var unlisted = TableAccessDecision.Allowed(OrdersId, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(RegionPolicy());
        var input = Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = unlisted }) with
        {
            Metadata = new Dictionary<TableIdentity, TableMetadata> { [Orders] = metadata }
        };

        var request = Request(await factory.CreateAsync(input, CancellationToken.None));

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task RowPolicy_DeclaredWithoutRls_IsContradiction_DeniesTable()
    {
        var request = await AssembleAsync(
            new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy()) }, withoutRls: [Orders]);

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task ForeignRowPolicy_DeniesTable()
    {
        var foreign = Substitute.For<IRowPolicy>();
        foreign.Project().Returns(new RowPolicyText("region = 'EU'", new Dictionary<string, object?>()));
        foreign.Fingerprint.Returns("x");
        foreign.DistinctFrom(default!).ReturnsForAnyArgs(foreign);
        var decision = TableAccessDecision.Allowed(OrdersId, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(foreign);
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = decision });

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task MandatoryPredicateText_ThatDiffersFromItsTypedPolicy_DeniesTable()
    {
        var vf = RegionPolicy("EU");
        var decision = TableAccessDecision.Allowed(OrdersId, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithMandatoryPredicate(vf, ["vf"]) with { MandatoryRowPredicateSql = "region = @__other" };
        var request = await AssembleAsync(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = decision });

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task Catalog_IsRequestedForEveryDecisionTable()
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out var provider);
        var decisions = new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = Allowed(OrdersId, RegionPolicy()),
            [Invoices] = Allowed(InvoicesId, RegionPolicy())
        };

        await factory.CreateAsync(Input(decisions), CancellationToken.None);

        await provider.Received(1).GetCatalogAsync("ds",
            Arg.Is<IReadOnlyCollection<TableIdentifier>>(t => t.Count == 2 && t.Contains(OrdersId) && t.Contains(InvoicesId)),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task TableOmittedByTheCatalogProvider_IsRejectedByTheCompiler()
    {
        var request = await AssembleAsync(
            new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy()) }, null, Entry(Invoices));

        Should.Throw<SecurityException>(() => _engine.Compile("SELECT id FROM orders".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    public async Task ConsentFilteredAndMaskedTables_AreListedForTheDmlGuards()
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _);
        var decisions = new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = Allowed(OrdersId, RegionPolicy(), email: ColumnAccessLevel.Mask, masks: EmailMask()),
            [Invoices] = Allowed(InvoicesId)
        };

        var policy = await factory.CreateAsync(Input(decisions, withoutRls: [Invoices]), CancellationToken.None);

        policy.TablesWithConsentRowFilter.ShouldBe(new[] { "main.orders" });
        policy.TablesWithMaskedColumns.ShouldBe(new[] { "main.orders" });
    }

    [Fact]
    public async Task MixedPolicyDialects_AreRefused()
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _);
        var decisions = new Dictionary<TableIdentity, TableAccessDecision>
        {
            [Orders] = Allowed(OrdersId, RegionPolicy(dialect: TargetSqlDialect.SqlServer)),
            [Invoices] = Allowed(InvoicesId, RegionPolicy(dialect: TargetSqlDialect.PostgreSql))
        };

        await Should.ThrowAsync<SecurityException>(async () => await factory.CreateAsync(Input(decisions), CancellationToken.None));
    }

    [Fact]
    public async Task SubqueryStrategy_IsCarriedOver()
    {
        var factory = Factory(Catalog(Entry(Orders)), out _);

        var policy = await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy()) }), CancellationToken.None);

        policy.SubqueryStrategy.ShouldBe(GovernedSubqueryStrategy.Correlated);
        policy.Dml.ShouldBe(DmlGuardOptions.Strict);
    }

    [Fact]
    public async Task PolicyDialect_DifferentFromTheRequestDialect_IsRefused()
    {
        var factory = Factory(Catalog(Entry(Orders)), out _);
        var policy = await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, RegionPolicy(dialect: TargetSqlDialect.SqlServer)) }),
            CancellationToken.None);

        Should.Throw<SecurityException>(() => CompileRequestFactory.Create(
            policy, TargetSqlDialect.PostgreSql, new WebSqlOptions(), false, 100, new HashSet<string>()));
    }

    // ---- X1: tables read by a policy subquery -----------------------------------------------------------------------------------

    /// <summary>EXISTS (SELECT 1 FROM main.invoices dep WHERE dep.id = autheris_target.id): the shape of a correlated consent filter.</summary>
    private static IRowPolicy CorrelatedPolicy(string? domain = null) => new PolicyPredicateRowPolicy(PolicyPredicate.Create(
        new ExistsExpression(new SelectStatement(null,
            new QuerySpecification(
                false,
                [new ColumnSelectItem(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("dep", true), new SqlIdentifier("id", true) })), null)],
                new NamedTableSource(
                    new SqlQualifiedName(domain is null
                        ? new[] { new SqlIdentifier("main", true), new SqlIdentifier("invoices", true) }
                        : new[] { new SqlIdentifier(domain, true), new SqlIdentifier("main", true), new SqlIdentifier("invoices", true) }),
                    new SqlIdentifier("dep", true)),
                new BinaryExpression(
                    new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("dep", true), new SqlIdentifier("id", true) })),
                    BinaryOperator.Equal,
                    PolicyParameterNamer.Column($"{RowFilterAliases.Target}.id")),
                null, null),
            null, null)),
        new Dictionary<string, PolicyValue>()), TargetSqlDialect.PostgreSql, Renderer);

    [Fact]
    public async Task PolicySubqueryTable_TheCatalogCannotVerify_DeniesTheTableOfThePolicy()
    {
        var factory = Factory(Catalog(Entry(Orders)), out _);   // invoices is not in the verified catalog
        var decisions = new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, CorrelatedPolicy()) };

        var policy = await factory.CreateAsync(Input(decisions), CancellationToken.None);

        // fail closed: a policy that cannot be enforced makes its own table unknown to the compiler (the rewriter answers SQL_POLICY_DENIED)
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldBeNull();
    }

    // ---- M-A1: dependent (policy-subquery) tables are governed like primary tables ---------------------------------------------

    private async Task<GovernancePolicy> AssembleDependentAsync(bool active = true)
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _, null,
            id => id.TableName == "invoices" ? DependentMetadata(id, active) : DependentMetadata(id));
        return await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, CorrelatedPolicy()) }), CancellationToken.None);
    }

    [Fact]
    public async Task DependentTable_ActiveRecord_IsAllowed()
    {
        var policy = await AssembleDependentAsync();
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldNotBeNull();
    }

    [Fact]
    public async Task DependentTable_Inactive_DeniesTheTableOfThePolicy()
    {
        var policy = await AssembleDependentAsync(active: false);
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldBeNull();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Trait("Category", "Security")]
    public async Task DependentTable_OfAScopePerCell_IsCheckedLikeTheOneOfARowPolicy(bool active)
    {
        var scope = ((PolicyPredicateRowPolicy)CorrelatedPolicy()).Predicate;
        var typed = new PerCellTablePolicy(
            [new PerCellSignatureSpec(scope, false), new PerCellSignatureSpec(PolicyPredicate.DenyAll, true)], new Dictionary<string, PerCellColumnRule>(), null);
        var cells = new Autheris.Application.Policy.RowScopes.PerCellColumnPolicy(typed, [], new HashSet<string>());
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _, null, id => DependentMetadata(id, id.TableName != "invoices" || active));

        var policy = await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId) with { PerCellColumns = cells } }), CancellationToken.None);

        (policy.Catalog.Resolve(Orders.ToQualifiedName()) is not null).ShouldBe(active);
    }

    [Fact]
    public async Task DependentTable_WithoutGovernanceRecord_DeniesTheTableOfThePolicy()
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _, null, id => id.TableName == "invoices" ? null : DependentMetadata(id));
        var policy = await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, CorrelatedPolicy()) }), CancellationToken.None);
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldBeNull();
    }

    // ---- L-1: the governance record that the catalog provider can admit decides, not the first homonymous one ---------------------

    private static TableMetadata HomonymMetadata(TableIdentifier id, bool admittedRecordActive)
    {
        // The provider only admits a record whose data source is the one of the statement ("ds"); the homonym of the other domain is
        // active, i.e. it would pass every check if it were the one that was looked at.
        var admitted = string.Equals(id.Domain, "ds", StringComparison.OrdinalIgnoreCase);
        return DependentMetadata(id, admitted ? admittedRecordActive : true, admitted ? "ds" : "elsewhere");
    }

    private async Task<GovernancePolicy> AssembleHomonymAsync(bool admittedActive)
    {
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out _, null,
            id => id.TableName == "invoices" ? HomonymMetadata(id, admittedActive) : DependentMetadata(id));
        return await factory.CreateAsync(
            Input(new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, CorrelatedPolicy("elsewhere")) }), CancellationToken.None);
    }

    [Fact]
    public async Task DependentTable_HomonymInAnotherDomain_InactiveAdmittedRecord_DeniesTheTableOfThePolicy()
    {
        var policy = await AssembleHomonymAsync(admittedActive: false);
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldBeNull();
    }

    [Fact]
    public async Task DependentTable_HomonymInAnotherDomain_UsableAdmittedRecord_IsAllowed()
    {
        var policy = await AssembleHomonymAsync(admittedActive: true);
        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldNotBeNull();
    }

    // ---- M-2: a correlated policy table is loaded once, not once per statement --------------------------------------------------

    [Theory]
    [InlineData(false)]   // no governance record under the legacy "default" domain
    [InlineData(true)]    // a homonymous record of another data source under the "default" domain
    public async Task CorrelatedPolicyTable_CompiledTwice_IsLoadedByTheCatalogProviderOnce(bool defaultDomainHomonym)
    {
        var governance = Substitute.For<IGovernanceRepository>();
        governance.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            var id = call.Arg<TableIdentifier>();
            var isDefault = string.Equals(id.Domain, "default", StringComparison.OrdinalIgnoreCase);
            if (isDefault && !defaultDomainHomonym)
            {
                return Task.FromResult<TableMetadata?>(null);
            }

            return Task.FromResult<TableMetadata?>(new TableMetadata
            {
                Table = new Table { SourceType = "PostgreSql", SourceName = isDefault ? "elsewhere" : "ds", SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
                Identifier = id,
                Columns = [new TableColumn { ColumnName = "id" }]
            });
        });
        var gateway = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = { ["ds"] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "x", DefaultSchema = "main" } }
            }
        };
        var provider = new Autheris.Infrastructure.Persistence.Catalog.GovernedCatalogProvider(
            governance, Microsoft.Extensions.Options.Options.Create(gateway), new Autheris.Application.Sql.Catalog.GovernedCatalogOptions());
        var factory = new GovernancePolicyFactory(provider, governance, Microsoft.Extensions.Options.Options.Create(gateway));
        var decisions = new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(new TableIdentifier("ds", "main", "orders"), CorrelatedPolicy()) };

        var first = await factory.CreateAsync(Input(decisions), CancellationToken.None);
        var second = await factory.CreateAsync(Input(decisions), CancellationToken.None);

        first.Catalog.Resolve(Orders.ToQualifiedName()).ShouldNotBeNull();   // the correlated policy is enforceable
        second.Catalog.Resolve(Orders.ToQualifiedName()).ShouldNotBeNull();
        second.Catalog.Resolve(Orders.ToQualifiedName()).ShouldBeSameAs(first.Catalog.Resolve(Orders.ToQualifiedName()));
        second.Catalog.Resolve(Invoices.ToQualifiedName()).ShouldBeSameAs(first.Catalog.Resolve(Invoices.ToQualifiedName()));
    }

    [Fact]
    public async Task CorrelatedPolicyTable_RegisteredOnlyUnderTheDefaultDomain_StaysResolvable()
    {
        // The legacy "default" domain still works: the record of the data source is found under it, and only under it.
        var factory = Factory(Catalog(Entry(Orders), Entry(Invoices)), out var provider, metadata: id =>
            string.Equals(id.Domain, "default", StringComparison.OrdinalIgnoreCase) || id.TableName == "orders" ? DependentMetadata(id) : null);
        var decisions = new Dictionary<TableIdentity, TableAccessDecision> { [Orders] = Allowed(OrdersId, CorrelatedPolicy()) };

        var policy = await factory.CreateAsync(Input(decisions), CancellationToken.None);

        policy.Catalog.Resolve(Orders.ToQualifiedName()).ShouldNotBeNull();
        await provider.Received().GetCatalogAsync("ds",
            Arg.Is<IReadOnlyCollection<TableIdentifier>>(t => t.Contains(new TableIdentifier("default", "main", "invoices")) && !t.Contains(new TableIdentifier("ds", "main", "invoices"))),
            Arg.Any<CancellationToken>());
    }
}
