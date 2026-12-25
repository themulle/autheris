namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Catalog;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Integration.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Dialect cells of the row-scope compiler: composite KeySet (row-value IN or VALUES join), Live EXISTS and the per-cell CASE with a flag
/// join, on SqlServer, PostgreSql, Oracle, Databricks, DuckDb and Ansi (the per-cell CASE has no Ansi case: the governed SQL compiler only
/// accepts the production dialects). The cells compile and render SQL only; they need no database, so
/// they carry no container skip.
/// </summary>
[Trait("Category", "Security")]
public sealed class RowScopeDialectTests
{
    private static readonly Sid UserSid = new("S-1-5-21-100-200");
    private static readonly TableIdentifier OrdersId = new("prod", "dbo", "orders");
    private static readonly TableIdentity OrdersIdentity = new("dbo", "orders");
    private static readonly TableIdentifier AclId = new("prod", "conf", "acl");
    private static readonly TableIdentity AclIdentity = new("conf", "acl");

    public static TheoryData<TargetSqlDialect, string> CompositeKeySetFragments => new()
    {
        { TargetSqlDialect.PostgreSql, "\"autheris_target\".\"tenant_code\", \"autheris_target\".\"client_id\") IN ((@" },
        { TargetSqlDialect.Oracle, "\"AUTHERIS_TARGET\".\"tenant_code\", \"AUTHERIS_TARGET\".\"client_id\") IN ((@" },
        { TargetSqlDialect.Databricks, "`autheris_target`.`tenant_code`, `autheris_target`.`client_id`) IN ((@" },
        { TargetSqlDialect.DuckDb, "\"autheris_target\".\"tenant_code\", \"autheris_target\".\"client_id\") IN ((@" },
        { TargetSqlDialect.SqlServer, "AS [v] (" },
        { TargetSqlDialect.Ansi, "AS \"v\" (" }
    };

    public static TheoryData<TargetSqlDialect> AllDialects => new()
    {
        TargetSqlDialect.SqlServer,
        TargetSqlDialect.PostgreSql,
        TargetSqlDialect.Oracle,
        TargetSqlDialect.Databricks,
        TargetSqlDialect.DuckDb,
        TargetSqlDialect.Ansi
    };

    // The governed SQL compiler only accepts the production dialects, so the per-cell cell has no Ansi case.
    public static TheoryData<TargetSqlDialect> PerCellDialects => new()
    {
        TargetSqlDialect.SqlServer,
        TargetSqlDialect.PostgreSql,
        TargetSqlDialect.Oracle,
        TargetSqlDialect.Databricks,
        TargetSqlDialect.DuckDb
    };

    [Theory]
    [MemberData(nameof(CompositeKeySetFragments))]
    public async Task Composite_keyset_renders_pairwise_comparison(TargetSqlDialect dialect, string expectedFragment)
    {
        var keySetPolicy = CompositePolicy("ks_composite", "ref_src", RowPolicyEvaluationMode.KeySet);
        var keySet = VirtualFilterKeySet.Create(
            [VirtualFilterKeyType.Text, VirtualFilterKeyType.IntegerNumber],
            new object?[][] { ["T1", 10L], ["T2", 20L] });
        var compiler = Compiler(new VirtualFilterSnapshot(1, [keySetPolicy], []), new FixedKeySetProvider(keySet));
        var grant = new RowScopeGrant("g1", ConsentGrantSource.ConsentRequest,
            [new GrantRowScopeEntry("ks_composite", new Dictionary<string, JsonElement>())]);

        var outcome = await compiler.CompileAsync(new RowScopeCompileRequest(
            UserSid, new HashSet<Sid>(), CompileTable(), [grant], TargetDialect: dialect));

        outcome.IsDenied.ShouldBeFalse();
        outcome.Predicate.ShouldNotBeNull();
        var sql = RenderSql(outcome.Predicate!, dialect);
        sql.ShouldContain(expectedFragment);
        sql.ShouldContain("tenant_code");
        sql.ShouldContain("client_id");
    }

    [Theory]
    [MemberData(nameof(AllDialects))]
    public async Task Live_policy_renders_correlated_exists_with_all_key_columns(TargetSqlDialect dialect)
    {
        var live = CompositePolicy("live_composite", "prod", RowPolicyEvaluationMode.Live);
        var compiler = Compiler(new VirtualFilterSnapshot(1, [live], []));
        var grant = new RowScopeGrant("g2", ConsentGrantSource.ConsentRequest,
            [new GrantRowScopeEntry("live_composite", new Dictionary<string, JsonElement>())]);

        var outcome = await compiler.CompileAsync(new RowScopeCompileRequest(
            UserSid, new HashSet<Sid>(), CompileTable(), [grant], TargetDialect: dialect));

        outcome.IsDenied.ShouldBeFalse();
        outcome.Predicate.ShouldNotBeNull();
        var sql = RenderSql(outcome.Predicate!, dialect);
        sql.ShouldContain("EXISTS (SELECT 1 FROM");
        sql.ShouldContain("tenant_code");
        sql.ShouldContain("client_id");
    }

    [Theory]
    [MemberData(nameof(PerCellDialects))]
    public async Task Per_cell_case_with_flag_join_for_two_signatures(TargetSqlDialect dialect)
    {
        var euClear = Consent("acl_clear", "EU", ColumnAccessLevel.Clear, ColumnAccessLevel.Mask);
        var vipMask = Consent("acl_mask", "US", ColumnAccessLevel.Mask, ColumnAccessLevel.Deny);

        var evalDialect = dialect is TargetSqlDialect.DuckDb or TargetSqlDialect.Ansi ? TargetSqlDialect.PostgreSql : dialect;
        var metadata = PerCellMetadata(evalDialect);
        var decision = await DecideAsync([euClear, vipMask], metadata, AclSnapshot());
        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.RowDependent);
        decision.PerCellColumns.ShouldNotBeNull();

        var compiled = await CompileSqlAsync(decision, dialect, "SELECT id, email, ssn FROM dbo.orders");
        compiled.Sql.ShouldContain("CASE WHEN", Case.Insensitive);
        compiled.Sql.ShouldContain("ELSE NULL END", Case.Insensitive);
        // One flag reference per signature, no UNION ALL.
        compiled.Sql.ShouldContain("__f_0", Case.Insensitive);
        compiled.Sql.ShouldContain("__f_1", Case.Insensitive);
        compiled.Sql.ShouldNotContain("__f_2", Case.Insensitive);
        compiled.Sql.ShouldNotContain("UNION ALL", Case.Insensitive);
    }

    /// <summary>Issue #2042: a clear rule that only recorded the unprotected column masks it in the rows of both grants; the other columns stay per cell.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.SqlServer)]
    public async Task Per_cell_case_keeps_a_recorded_clear_column_masked_in_every_row(TargetSqlDialect dialect)
    {
        var decision = await DecideAsync(
            [
                Consent("acl_clear", "EU", ColumnAccessLevel.Clear, ColumnAccessLevel.Mask, ColumnRuleOrigin.Snapshot),
                Consent("acl_mask", "US", ColumnAccessLevel.Mask, ColumnAccessLevel.Deny)
            ],
            PerCellMetadata(dialect), AclSnapshot());

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        decision.GetColumnAccess("ssn").ShouldBe(ColumnAccessLevel.RowDependent);
        (await CompileSqlAsync(decision, dialect, "SELECT id, email, ssn FROM dbo.orders")).Sql.ShouldContain("CASE WHEN", Case.Insensitive);
    }

    private static string RenderSql(PolicyPredicate predicate, TargetSqlDialect dialect) =>
        new PolicyPredicateRenderer().Render(predicate, dialect, RowFilterAliases.Target).Sql;

    private static RowScopeCompiler Compiler(VirtualFilterSnapshot snapshot, IVirtualFilterKeySetProvider? keySets = null) =>
        new(
            new FixedSnapshotProvider(snapshot),
            new StructuredFilterSqlBuilder(),
            keySets,
            new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default)));

    private static VirtualFilter CompositePolicy(string name, string source, RowPolicyEvaluationMode mode) => new()
    {
        Name = name,
        Source = source,
        EvaluationMode = mode,
        KeyColumns = ["acl.tenant_code", "acl.client_id"],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier(source, "auth", "acl"),
            FromAlias = "acl",
            Where = [new FilterCondition("acl.active", FilterConditionOperator.Eq, "Y")]
        }
    };

    private static TableMetadata CompileTable() => new()
    {
        Identifier = OrdersId,
        Table = new Table
        {
            SourceName = OrdersId.Domain,
            SchemaName = OrdersId.Schema,
            TableName = OrdersId.TableName,
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "bigint" },
            new TableColumn { ColumnName = "client_id", DataType = "integer" },
            new TableColumn { ColumnName = "tenant_code", DataType = "varchar" }
        ]
    };

    private static VirtualFilterSnapshot AclSnapshot() => new(1, [AclPolicy("acl_clear"), AclPolicy("acl_mask")], []);

    private static VirtualFilter AclPolicy(string name) => new()
    {
        Name = name,
        Source = "prod",
        EvaluationMode = RowPolicyEvaluationMode.Live,
        KeyColumns = ["acl.id"],
        Parameters = [new RowPolicyParameter("tag", RowPolicyParameterType.String)],
        Structured = new StructuredFilterDefinition
        {
            From = AclId,
            FromAlias = "acl",
            Where = [new FilterCondition("acl.tag", FilterConditionOperator.Eq, ":tag")]
        }
    };

    private static TableMetadata AclMetadata(TargetSqlDialect dialect) => new()
    {
        Identifier = AclId,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "conf", TableName = "acl", SourceType = SourceTypeFor(dialect), IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "INTEGER" },
            new TableColumn { ColumnName = "tenant_id", DataType = "VARCHAR(64)" },
            new TableColumn { ColumnName = "tag", DataType = "VARCHAR(32)" }
        ]
    };

    private static string SourceTypeFor(TargetSqlDialect dialect) => dialect switch
    {
        TargetSqlDialect.SqlServer => "SqlServer",
        TargetSqlDialect.Oracle => "Oracle",
        TargetSqlDialect.Databricks => "Databricks",
        _ => "PostgreSQL"
    };

    private static TableMetadata PerCellMetadata(TargetSqlDialect dialect) => new()
    {
        ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("email", "ssn"),
        Identifier = OrdersId,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "dbo", TableName = "orders", SourceType = SourceTypeFor(dialect), IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "INTEGER" },
            new TableColumn { ColumnName = "region", DataType = "VARCHAR(32)" },
            new TableColumn { ColumnName = "tier", DataType = "VARCHAR(32)" },
            new TableColumn { ColumnName = "email", DataType = "VARCHAR(128)" },
            new TableColumn { ColumnName = "ssn", DataType = "VARCHAR(64)" }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["email"] = new() { RuleType = "MASK_EMAIL" },
            ["ssn"] = new() { RuleType = "REDACT", Replacement = "[REDACTED]" }
        }
    };

    private static Consent Consent(string policyName, string tag, ColumnAccessLevel email, ColumnAccessLevel ssn, ColumnRuleOrigin origin = ColumnRuleOrigin.Release) => new()
    {
        TableIdentifier = OrdersId,
        GranteeType = GranteeType.User,
        GranteeSid = UserSid,
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1),
        RowScope = [new GrantRowScopeEntry(policyName, new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase) { ["tag"] = JsonSerializer.SerializeToElement(tag) })],
        ColumnRules =
        [
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "tier", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "email", AccessLevel = email, Origin = origin },
            new ConsentColumnRule { ColumnName = "ssn", AccessLevel = ssn }
        ]
    };

    private static async Task<TableAccessDecision> DecideAsync(IReadOnlyList<Consent> consents, TableMetadata metadata, VirtualFilterSnapshot snapshot)
    {
        var options = new GatewayOptions { DataMasking = new DataMaskingOptions() };
        var policy = new TableAccessPolicy(
            new CrossTransportParityHarness.InMemoryConsentRepo(consents),
            new ConsentResolutionService(),
            NullConsentCacheService.Instance,
            options,
            NullMandatoryRowFilterResolver.Instance,
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer()),
            maskPolicyFactory: new ColumnMaskPolicyFactory(new SqlDataMaskingProvider(Options.Create(options))),
            rowScopeCompiler: Compiler(snapshot));
        var query = new TableAccessQuery(UserSid, new HashSet<Sid>(), new HashSet<string>(), metadata, Claims: []);
        return await policy.DecideAsync(query, CancellationToken.None);
    }

    private static async Task<CompiledSql> CompileSqlAsync(TableAccessDecision decision, TargetSqlDialect dialect, string sql)
    {
        var metadata = PerCellMetadata(dialect is TargetSqlDialect.DuckDb or TargetSqlDialect.Ansi ? TargetSqlDialect.PostgreSql : dialect);
        var aclMeta = AclMetadata(dialect is TargetSqlDialect.DuckDb or TargetSqlDialect.Ansi ? TargetSqlDialect.PostgreSql : dialect);
        var catalog = new InMemoryTableCatalog(
            [
                new TableCatalogEntry(OrdersIdentity, metadata.Columns.Select(c => new CatalogColumn(c.ColumnName, c.DataType)).ToImmutableArray(), 1L),
                new TableCatalogEntry(AclIdentity, aclMeta.Columns.Select(c => new CatalogColumn(c.ColumnName, c.DataType)).ToImmutableArray(), 1L)
            ],
            "dbo");
        var options = new GatewayOptions { DataMasking = new DataMaskingOptions() };
        var factory = new GovernancePolicyFactory(
            new FixedCatalogProvider(catalog),
            new CrossTransportParityHarness.InMemoryTableRepo([metadata, aclMeta]),
            Options.Create(options));
        var policy = await factory.CreateAsync(new GovernedPolicyInput(
            "prod",
            new Dictionary<TableIdentity, TableAccessDecision> { [OrdersIdentity] = decision },
            new HashSet<TableIdentity>(),
            GovernedSubqueryStrategy.Correlated)
        {
            Metadata = new Dictionary<TableIdentity, TableMetadata> { [OrdersIdentity] = metadata, [AclIdentity] = aclMeta }
        }, CancellationToken.None);

        if (dialect is TargetSqlDialect.DuckDb or TargetSqlDialect.Ansi)
        {
            policy = policy with { RowFilters = new DialectPassThroughRowFilterProvider(policy.RowFilters) };
        }

        var request = CompileRequestFactory.Create(policy, dialect, new WebSqlOptions(), isDml: false, enforcedMaxRows: 100,
            allowedFunctions: new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        return new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);
    }

    private sealed class FixedSnapshotProvider(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }

    private sealed class FixedKeySetProvider(VirtualFilterKeySet keySet) : IVirtualFilterKeySetProvider
    {
        public ValueTask<VirtualFilterKeySet> GetAsync(
            VirtualFilter filter,
            IReadOnlyList<VirtualFilterKeyType> keyTypes,
            CancellationToken ct = default) => ValueTask.FromResult(keySet);
    }

    private sealed class FixedCatalogProvider(ITableCatalog catalog) : IGovernedCatalogProvider
    {
        public ValueTask<ITableCatalog> GetCatalogAsync(GovernedDataSource dataSource, IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct) =>
            ValueTask.FromResult(catalog);
    }

    private sealed class DialectPassThroughRowFilterProvider(IPolicyPredicateProvider inner) : IPolicyPredicateProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => inner.ShouldApplyPolicy(table);
        public PolicyPredicate GetPredicate(TableIdentity table) => inner.GetPredicate(table);
    }
}
