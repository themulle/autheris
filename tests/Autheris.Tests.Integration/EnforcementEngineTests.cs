using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Catalog;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Enforcement;
using Autheris.Tests.Integration.TestDoubles;
using DuckDB.NET.Data;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Integration;

/// <summary>
/// The enforcement cases without any container: the real access policy decides from the generated grants, then the same decision is enforced
/// once by the SQL engine on DuckDB and once by the in-memory applier. Both are compared with the oracle of the harness.
/// </summary>
[Trait("Category", "Security")]
public sealed class EnforcementEngineTests : IDisposable
{
    private const string Schema = "main";
    private static readonly Sid Caller = new("S-1-5-21-920-1");
    private static readonly TableIdentity Identity = new(Schema, Facts.Table);
    private static readonly IOptions<GatewayOptions> Options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions());

    /// <summary>Columns whose mask is a rule of the table itself; the other masks come from the classification store, which needs a database.</summary>
    private static readonly IReadOnlyDictionary<string, MaskingRule> Masks = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
    {
        ["secret"] = new() { RuleType = "REDACT" },
        ["secret_no"] = new() { RuleType = "REDACT" },
        ["gone"] = new() { RuleType = "NULLIFY" },
        ["iban"] = new() { RuleType = "PARTIAL_MASK", KeepPrefix = 0, KeepSuffix = 4 },
    };

    private static readonly IReadOnlyList<string> Columns = [.. Facts.Columns.Where(c => !c.Protected || Masks.ContainsKey(c.Name)).Select(c => c.Name)];

    private static readonly TableMetadata Metadata = new()
    {
        Identifier = new TableIdentifier("pg", Schema, Facts.Table),
        Table = new Table { TableName = Facts.Table, SchemaName = Schema, SourceName = "pg", SourceType = "PostgreSql" },
        Columns = [.. Columns.Select(c => new TableColumn { ColumnName = c, DataType = CatalogType(Facts.Column(c).Type) })],
        ColumnMaskingRules = Masks,
    };

    private readonly DuckDBConnection _connection = new("Data Source=:memory:");
    private readonly IReadOnlyList<FactRow> _rows = Facts.Rows(seed: 1);

    public EnforcementEngineTests()
    {
        _connection.Open();
        using var command = _connection.CreateCommand();
        command.CommandText = $"CREATE TABLE {Facts.Table} ({string.Join(", ", Columns.Select(c => $"\"{c}\" {CatalogType(Facts.Column(c).Type)}"))});" +
            string.Concat(_rows.Select(r => $"INSERT INTO {Facts.Table} VALUES ({string.Join(", ", Columns.Select(c => r[c] is { } v ? $"'{v}'" : "NULL"))});"));
        command.ExecuteNonQuery();
    }

    public void Dispose() => _connection.Dispose();

    public static TheoryData<string> Names() => [.. Cases().Select(c => c.Name)];

    private static IEnumerable<EnforcementCase> Cases() => EnforcementCases.Fixed.Concat(EnforcementCases.Random(20261225, 200))
        .Where(c => c.Policy.Hard == HardPolicy.None && c.Policy.Grants.Count > 0 && c.Policy.Grants.All(g => !g.Policy) && c.Request is { GroupBy: null, Table: Facts.Table })
        .Where(c => c.Request.Filter.Select(a => a.Column).Append(c.Request.OrderBy ?? "id").All(Columns.Contains))
        // DuckDB has no uuid type in the engine's dialect.
        .Where(c => c.Policy.Grants.SelectMany(g => g.Scope).Concat(c.Request.Filter).All(a => a.Column != "ref"))
        .Select(c => c with { Request = c.Request with { Columns = [.. (c.Request.Columns ?? Columns).Intersect(EnforcementOracle.VisibleColumns(c.Policy)).Intersect(Columns)] } });

    [Theory]
    [MemberData(nameof(Names))]
    public async Task Engine_and_memory_agree_with_the_oracle(string name)
    {
        var c = Cases().Single(x => x.Name == name);
        var expected = new EnforcementOracle(foldText: false).Expected(c, _rows, protectGroups: false);
        var decision = await DecideAsync(c.Policy);

        Unlisted(c, SourceKind.Sql, expected, await RunEngineAsync(decision, c)).ShouldBeEmpty($"engine, {c}");
        if (expected.Rows is not null && c.Request.Filter.Count == 0 && c.Request.Limit is null)
        {
            Unlisted(c, SourceKind.Plugin, expected, RunMemory(decision, c)).ShouldBeEmpty($"memory, {c}");
        }
    }

    /// <summary>The differences that <see cref="KnownDifferences"/> does not list for the channels which use the engine or the applier.</summary>
    private IEnumerable<string> Unlisted(EnforcementCase c, SourceKind kind, Observation expected, Observation actual) => EnforcementComparer.Compare(expected, actual, c)
        .Concat(EnforcementComparer.Leaks(expected, actual, c, _rows))
        .Select(d => new Difference(c, new FactSource("duckdb", kind, "pg", _rows), "engine", d.Aspect, d.Subject, d.Detail))
        .Where(d => KnownDifferences.Find(d) is null)
        .Select(d => d.ToString());

    private Observation RunMemory(TableAccessDecision decision, EnforcementCase c)
    {
        var rows = InMemoryDecisionApplier.FilterRows(
            [.. _rows.Select(r => (IReadOnlyDictionary<string, object?>)Columns.ToDictionary(column => column, column => EnforcementHost.Typed(Facts.Column(column), r[column])))], decision, Metadata);
        var masking = new ColumnMaskingProvider(Options);
        return new Observation([.. rows.Select(r => Canon.Row(InMemoryDecisionApplier.ApplyColumnPolicy(r, decision, Metadata, masking, [.. c.Request.Columns!])))]);
    }

    private async Task<Observation> RunEngineAsync(TableAccessDecision decision, EnforcementCase c)
    {
        var catalog = new InMemoryTableCatalog([new TableCatalogEntry(Identity, [.. Metadata.Columns.Select(x => new CatalogColumn(x.ColumnName, x.DataType))], 1L)], Schema);
        var factory = new GovernancePolicyFactory(new FixedCatalog(catalog), new GovernedPipelineHarness.SingleTableRepo(Metadata), Options);
        var unrestricted = decision.RowPolicy is null ? new HashSet<TableIdentity> { Identity } : [];
        var policy = await factory.CreateAsync(
            new GovernedPolicyInput("pg", new Dictionary<TableIdentity, TableAccessDecision> { [Identity] = decision }, unrestricted, GovernedSubqueryStrategy.Correlated)
            {
                Metadata = new Dictionary<TableIdentity, TableMetadata> { [Identity] = Metadata },
            },
            CancellationToken.None);
        // The policy is built for PostgreSQL and only rendered for DuckDB.
        policy = policy with { RowFilters = new AnyDialect(policy.RowFilters) };
        CompiledSql compiled;
        try
        {
            compiled = new FastSqlEngine().Compile(
                EnforcementChannels.Sql(c.Request, $"{Schema}.{Facts.Table}").AsMemory(),
                CompileRequestFactory.Create(policy, TargetSqlDialect.DuckDb, new WebSqlOptions(), isDml: false, enforcedMaxRows: 1000, allowedFunctions: new HashSet<string>()),
                CancellationToken.None);
        }
        catch (Exception ex) when (SqlCompilerErrorMapper.TryMap(ex, out _))
        {
            // The engine calls a hidden column masked; the gateway refuses it earlier. Here only the refusal itself is compared.
            SqlCompilerErrorMapper.TryMap(ex, out var mapping);
            return Refusals.From(mapping.Status, mapping.Status == 403 ? "ACCESS_DENIED" : $"{mapping.Code}: {ex.Message}");
        }

        await using var command = _connection.CreateCommand();
        CompiledSqlBinders.For(TargetSqlDialect.DuckDb).Bind(command, compiled, new Dictionary<string, object?>());
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<IReadOnlyDictionary<string, string?>>();
        while (await reader.ReadAsync())
        {
            rows.Add(Canon.Row(Enumerable.Range(0, reader.FieldCount).ToDictionary(reader.GetName, i => reader.IsDBNull(i) ? null : reader.GetValue(i))));
        }

        return new Observation(rows);
    }

    private static Task<TableAccessDecision> DecideAsync(FactPolicy policy)
    {
        var consents = policy.Grants.Select(g => Released(EnforcementRecords.Grant(Metadata, Caller, g))).ToList();
        if (policy.DeniedColumns.Count > 0)
        {
            consents.Add(EnforcementRecords.Deny(Metadata, Caller, policy.DeniedColumns));
        }

        var access = new TableAccessPolicy(
            new GovernedPipelineHarness.SingleConsentRepo(consents),
            new ConsentResolutionService(),
            NullConsentCacheService.Instance,
            Options.Value,
            NullMandatoryRowFilterResolver.Instance,
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer()),
            maskPolicyFactory: new ColumnMaskPolicyFactory(new SqlDataMaskingProvider(Options)),
            rowScopeCompiler: new Application.Policy.RowScopes.RowScopeCompiler(
                new NoFilters(), new StructuredFilterSqlBuilder(), rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default))));
        return access.DecideAsync(new TableAccessQuery(Caller, new HashSet<Sid>(), new HashSet<string>(), Metadata, Claims: []), CancellationToken.None);
    }

    /// <summary>What the store records for a stated level: a protected column in clear is a release.</summary>
    private static Consent Released(Consent consent)
    {
        consent.ColumnRules = [.. consent.ColumnRules.Where(r => Columns.Contains(r.ColumnName)).Select(r => new ConsentColumnRule
        {
            ColumnName = r.ColumnName,
            AccessLevel = r.AccessLevel,
            Origin = Masks.ContainsKey(r.ColumnName) ? ColumnRuleOrigin.Release : ColumnRuleOrigin.Snapshot,
        })];
        return consent;
    }

    private static string CatalogType(FactType type) => type switch
    {
        FactType.Whole => "integer",
        FactType.Text => "varchar",
        FactType.Number => "decimal(38,10)",
        FactType.Date => "date",
        FactType.Timestamp => "timestamp",
        _ => "uuid",
    };

    private sealed class FixedCatalog(ITableCatalog catalog) : IGovernedCatalogProvider
    {
        public ValueTask<ITableCatalog> GetCatalogAsync(GovernedDataSource dataSource, IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct) => ValueTask.FromResult(catalog);
    }

    private sealed class AnyDialect(IPolicyPredicateProvider inner) : IPolicyPredicateProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => inner.ShouldApplyPolicy(table);

        public PolicyPredicate GetPredicate(TableIdentity table) => inner.GetPredicate(table);
    }

    private sealed class NoFilters : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(VirtualFilterSnapshot.Empty);

        public void Invalidate() { }
    }
}
