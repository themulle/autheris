namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1900: a pending declaration is visible (logged once, its reason exposed to administrators), a write procedure needs no
/// outputs, and declared tables resolve through the dbt/WebSQL mappings of the procedure's own data source only.
/// </summary>
public sealed class ProcedurePendingVisibilityTests
{
    private const string ReadWithoutOutputs = """
        name: get_orders
        procedure: api.usp_GetOrders
        data_source: lake
        referenced_tables:
          - sales.orders
        """;

    private const string WriteWithoutOutputs = """
        name: post_status
        procedure: api.set_order_status
        data_source: lake
        mode: write
        schema: sales
        product_owner: S-1-5-21-1001
        parameters:
          - name: order_id
            type: bigint
        referenced_tables:
          - controlling.iud_write_test
        """;

    private const string ReadOnLake = """
        name: get_tests
        procedure: api.usp_GetTests
        data_source: lake
        result_table: controlling.iud_write_test
        referenced_tables:
          - controlling.iud_write_test
        outputs:
          - id
        """;

    [Fact]
    public async Task PendingReason_IsLoggedOnce_AndExposedToAdministrators()
    {
        var logger = new CapturingLogger<ProcedureRegistrationService>();
        var (svc, registry) = Harness(new FakeTables(Meta("lake", "sales", "orders", "order_id")), logger: logger);
        registry.Register(TestProcedureYaml.Definition(ReadWithoutOutputs));

        await svc.ValidateDueAsync(CancellationToken.None);
        await svc.ValidateDueAsync(CancellationToken.None);
        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_orders", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.ContractIncompleteCode);
        entry.ReasonDetail.ShouldBe("missing result_table, outputs");

        var warnings = logger.Entries.Where(e => e.Level == LogLevel.Warning).ToList();
        warnings.Count.ShouldBe(1, "a declaration pending for the same reason logs once, not every round");
        warnings[0].Message.ShouldContain("get_orders");
        warnings[0].Message.ShouldContain(ProcedureContractValidator.ContractIncompleteCode);
        warnings[0].Message.ShouldContain("missing result_table, outputs");

        var items = await ListAsync(registry, Principal("GovernanceAdmin"));
        var pending = items.ShouldHaveSingleItem();
        pending.GetProperty("name").GetString().ShouldBe("get_orders");
        pending.GetProperty("state").GetString().ShouldBe("PENDING");
        pending.GetProperty("reasonCode").GetString().ShouldBe(ProcedureContractValidator.ContractIncompleteCode);
        pending.GetProperty("reasonDetail").GetString().ShouldBe("missing result_table, outputs");
    }

    [Fact]
    public async Task PendingReason_LoggedAgain_WhenTheReasonChanges()
    {
        var logger = new CapturingLogger<ProcedureRegistrationService>();
        var tables = new FakeTables();
        var (svc, registry) = Harness(tables, logger: logger);
        registry.Register(TestProcedureYaml.Definition(ReadOnLake));

        await svc.ValidateDueAsync(CancellationToken.None);
        await svc.ValidateDueAsync(CancellationToken.None);
        logger.Entries.Count(e => e.Level == LogLevel.Warning).ShouldBe(1);

        // a newly registered declaration logs its reason again
        registry.Register(TestProcedureYaml.Definition(ReadOnLake.Replace("  - id", "  - id\n  - note", StringComparison.Ordinal)));
        await svc.ValidateDueAsync(CancellationToken.None);
        logger.Entries.Count(e => e.Level == LogLevel.Warning).ShouldBe(2);

        tables.Add(Meta("lake", "controlling", "iud_write_test", "id"));
        await svc.ValidateDueAsync(CancellationToken.None);
        registry.TryGet("get_tests", out var active).ShouldBeTrue();
        active!.State.ShouldBe(ProcedureState.Active);
        active.ReasonCode.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_NonAdmin_DoesNotSeePendingProcedures()
    {
        var (svc, registry) = Harness(new FakeTables());
        registry.Register(TestProcedureYaml.Definition(ReadWithoutOutputs));
        await svc.ValidateDueAsync(CancellationToken.None);

        (await ListAsync(registry, Principal("Consumer"))).ShouldBeEmpty();
        (await ListAsync(registry, Principal())).ShouldBeEmpty();
    }

    [Fact]
    public async Task WriteProcedureWithoutOutputs_BecomesActive()
    {
        var (svc, registry) = Harness(new FakeTables(Meta("lake", "controlling", "iud_write_test", "id")));
        registry.Register(TestProcedureYaml.Definition(WriteWithoutOutputs));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("post_status", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Active);
        entry.Validation!.ResultColumns.ShouldBeEmpty();
        entry.Validation.ReferencedTables.ShouldBe(["controlling.iud_write_test"]);
    }

    [Fact]
    public async Task WriteProcedureWithoutReferencedTables_StaysPending()
    {
        var (svc, registry) = Harness(new FakeTables(Meta("lake", "controlling", "iud_write_test", "id")));
        var yaml = WriteWithoutOutputs[..WriteWithoutOutputs.IndexOf("referenced_tables:", StringComparison.Ordinal)];
        registry.Register(TestProcedureYaml.Definition(yaml));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("post_status", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.ContractIncompleteCode);
        entry.ReasonDetail.ShouldBe("missing referenced_tables");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReadProcedureWithoutOutputs_StaysPendingWithReason()
    {
        var (svc, registry) = Harness(new FakeTables(Meta("lake", "sales", "orders", "order_id")));
        registry.Register(TestProcedureYaml.Definition(ReadWithoutOutputs + "\nresult_table: sales.orders\n"));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_orders", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.ContractIncompleteCode);
        entry.ReasonDetail.ShouldBe("missing outputs");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MappedDbtTable_Resolves_WithoutDuplicateCatalogEntry(bool viaDbtMapping)
    {
        var options = Options(o =>
        {
            if (viaDbtMapping)
            {
                o.Dbt.DatabaseMappings["lwe_dap_dev"] = "lake";
            }
            else
            {
                o.WebSql.DataSourceMappings["lwe_dap_dev"] = "lake";
            }
        });
        var (svc, registry) = Harness(new FakeTables(Meta("lwe_dap_dev", "controlling", "iud_write_test", "id")), options);
        registry.Register(TestProcedureYaml.Definition(ReadOnLake));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_tests", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Active);
        entry.Definition.TableSource.ShouldBe("lwe_dap_dev");
        entry.Definition.CatalogDomain.ShouldBe("lake", "the procedure keeps its own data source");
        entry.GovernedTables()!.ShouldBe([new TableIdentifier("lwe_dap_dev", "controlling", "iud_write_test")]);
        entry.Definition.ResultTableIdentifier.ShouldBe(new TableIdentifier("lwe_dap_dev", "controlling", "iud_write_test"));

        // the next round keeps the resolved declaration active
        await svc.ValidateDueAsync(CancellationToken.None);
        registry.TryGet("get_tests", out var again).ShouldBeTrue();
        again!.State.ShouldBe(ProcedureState.Active);
        again.Definition.TableSource.ShouldBe("lwe_dap_dev");
    }

    [Fact]
    public async Task OwnDataSource_IsPreferredOverMappedSource()
    {
        var options = Options(o => o.Dbt.DatabaseMappings["lwe_dap_dev"] = "lake");
        var (svc, registry) = Harness(
            new FakeTables(Meta("lake", "controlling", "iud_write_test", "id"), Meta("lwe_dap_dev", "controlling", "iud_write_test", "id")),
            options);
        registry.Register(TestProcedureYaml.Definition(ReadOnLake));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_tests", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Active);
        entry.Definition.TableSource.ShouldBeNull();
        entry.GovernedTables()!.ShouldBe([new TableIdentifier("lake", "controlling", "iud_write_test")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnmappedOtherSourceTable_StaysTableNotRegistered()
    {
        var (svc, registry) = Harness(new FakeTables(Meta("other_db", "controlling", "iud_write_test", "id")));
        registry.Register(TestProcedureYaml.Definition(ReadOnLake));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_tests", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.TableNotRegisteredCode);
        entry.ReasonDetail.ShouldBe("controlling.iud_write_test");
        entry.Definition.TableSource.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MappingToAnotherDataSource_DoesNotResolve()
    {
        // other_db maps to the warehouse connection, not to the procedure's own data source: its tables never count.
        var options = Options(o =>
        {
            o.Dbt.DatabaseMappings["other_db"] = "warehouse";
            o.WebSql.DataSourceMappings["other_db"] = "warehouse";
        });
        var (svc, registry) = Harness(new FakeTables(Meta("other_db", "controlling", "iud_write_test", "id")), options);
        registry.Register(TestProcedureYaml.Definition(ReadOnLake));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_tests", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.TableNotRegisteredCode);
        ProcedureContractValidator.TableSourceAliases(options.Value, "lake").ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TablesSplitAcrossSources_StayPending()
    {
        // every declared table must resolve under one catalog source name; a mix is never activated.
        const string yaml = """
            name: get_tests
            procedure: api.usp_GetTests
            data_source: lake
            result_table: controlling.iud_write_test
            referenced_tables:
              - controlling.iud_write_test
              - sales.orders
            outputs:
              - id
            """;
        var options = Options(o => o.Dbt.DatabaseMappings["lwe_dap_dev"] = "lake");
        var (svc, registry) = Harness(
            new FakeTables(Meta("lwe_dap_dev", "controlling", "iud_write_test", "id"), Meta("lake", "sales", "orders", "order_id")),
            options);
        registry.Register(TestProcedureYaml.Definition(yaml));

        await svc.ValidateDueAsync(CancellationToken.None);

        registry.TryGet("get_tests", out var entry).ShouldBeTrue();
        entry!.State.ShouldBe(ProcedureState.Pending);
        entry.ReasonCode.ShouldBe(ProcedureContractValidator.TableNotRegisteredCode);
    }

    [Fact]
    public void TableSourceAliases_ListOnlyMappingsOfTheDataSource()
    {
        var options = new GatewayOptions();
        options.Dbt.DatabaseMappings["lwe_dap_dev"] = "LAKE";
        options.Dbt.DatabaseMappings["lake"] = "lake";
        options.Dbt.DatabaseMappings["other_db"] = "warehouse";
        options.WebSql.DataSourceMappings["analytics"] = " lake ";
        options.WebSql.DataSourceMappings["lwe_dap_dev"] = "lake";

        ProcedureContractValidator.TableSourceAliases(options, "lake").ShouldBe(["analytics", "lwe_dap_dev"]);
        ProcedureContractValidator.TableSourceAliases(options, null).ShouldBeEmpty();
        ProcedureContractValidator.TableSourceAliases(null, "lake").ShouldBeEmpty();
    }

    [Fact]
    public void ReasonParts_SplitCodeAndDetail()
    {
        var def = TestProcedureYaml.Definition(ReadOnLake);
        new RegisteredProcedure(def, ProcedureState.Pending, null, null, "TABLE_NOT_REGISTERED: sales.orders").ReasonDetail.ShouldBe("sales.orders");
        new RegisteredProcedure(def, ProcedureState.Disabled, null, null, "ROW_SCOPE_REQUIRED").ReasonCode.ShouldBe("ROW_SCOPE_REQUIRED");
        new RegisteredProcedure(def, ProcedureState.Disabled, null, null, "ROW_SCOPE_REQUIRED").ReasonDetail.ShouldBeNull();
        new RegisteredProcedure(def, ProcedureState.Active, null, null, null).ReasonCode.ShouldBeNull();
    }

    private static async Task<List<JsonElement>> ListAsync(InMemoryProcedureRegistry registry, ClaimsPrincipal user)
    {
        var http = new DefaultHttpContext { User = user };
        var result = await ProcedureEndpointRoutes.HandleList(http, new ProcedureCatalog(registry, new NeverVisibleExecution()), registry);
        var items = result.ShouldBeOfType<Ok<List<object>>>().Value!;
        return [.. items.Select(i => JsonSerializer.SerializeToElement(i))];
    }

    private static ClaimsPrincipal Principal(params string[] roles)
    {
        var claims = new List<Claim> { new("sub", "user-1"), new("sid", "S-1-5-21-1") };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static IOptions<GatewayOptions> Options(Action<GatewayOptions>? configure = null)
    {
        var options = new GatewayOptions
        {
            DataSources = ProcedureTestData.SqlServerSources("lake", "warehouse"),
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    AllowedSchemas = ["api"],
                    AllowedDataSources = ["lake"],
                    RequireDdlHashForDeclared = false
                }
            }
        };
        configure?.Invoke(options);
        return Microsoft.Extensions.Options.Options.Create(options);
    }

    private static (ProcedureRegistrationService Service, InMemoryProcedureRegistry Registry) Harness(
        ITableMetadataRepository tables,
        IOptions<GatewayOptions>? options = null,
        ILogger<ProcedureRegistrationService>? logger = null)
    {
        options ??= Options();
        var registry = new InMemoryProcedureRegistry();
        var loader = new ProcedureDefinitionLoader(registry, options);
        var services = new ServiceCollection();
        services.AddSingleton(tables);
        var scopeFactory = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        return (new ProcedureRegistrationService(loader, registry, scopeFactory, options, logger), registry);
    }

    private static TableMetadata Meta(string domain, string schema, string table, params string[] columns) => new()
    {
        Identifier = new TableIdentifier(domain, schema, table),
        Table = new Table { SourceName = domain, SchemaName = schema, TableName = table },
        Columns = columns.Select(c => new TableColumn { ColumnName = c }).ToList()
    };

    private sealed class FakeTables : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = [];

        public FakeTables(params TableMetadata[] initial)
        {
            foreach (var t in initial)
            {
                _tables[t.Identifier] = t;
            }
        }

        public void Add(TableMetadata meta) => _tables[meta.Identifier] = meta;

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([.. _tables.Values]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => throw new NotSupportedException();
    }

    /// <summary>No procedure is visible through the consent path, so the list only shows what the administrator view adds.</summary>
    private sealed class NeverVisibleExecution : IProcedureExecutionService
    {
        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, CancellationToken ct = default) => Task.FromResult(false);

        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }
}
