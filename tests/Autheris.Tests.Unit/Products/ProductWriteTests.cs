using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>A write procedure exposed as a data product runs only with its own execute-write grant, on a wired transport, fully audited.</summary>
[Trait("Category", "Security")]
public sealed class ProductWriteTests
{
    private static readonly TableIdentifier ProductObject = ProductSource.ObjectOf("sales", "post_order");

    private const string Yaml = """
        name: post_order
        procedure: api.usp_PostOrder
        parameters:
          - name: customer_id
            type: int
            description: Customer number
          - name: note
            type: nvarchar(40)
            required: false
            description: Free text
        result_table: sales.orders
        outputs:
          - order_id
        """;

    private readonly InMemoryDataProductRepository _store = new();
    private readonly Autheris.Application.State.IDistributedClusterStateProvider _cluster = new Autheris.Application.State.InMemoryClusterStateProvider();
    private readonly ITableMetadataRepository _tables = Substitute.For<ITableMetadataRepository>();
    private readonly IConsentRepository _consents = Substitute.For<IConsentRepository>();
    private readonly IConsentResolutionService _resolution = Substitute.For<IConsentResolutionService>();
    private readonly IProcedureInvoker _invoker = Substitute.For<IProcedureInvoker>();
    private readonly IAuditLogRepository _audit = Substitute.For<IAuditLogRepository>();
    private readonly InMemoryProcedureRegistry _registry = new();
    private readonly List<string> _order = [];
    private readonly List<AuditLogEntry> _entries = [];
    private DataProduct _product = null!;

    private static ClaimsPrincipal Caller(bool readOnly = false)
    {
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1003")], "test");
        if (readOnly)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        return Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(identity));
    }

    private static Consent Grant(params WriteRule[] rules) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = ProductObject,
        GranteeType = GranteeType.User,
        GranteeSid = ProductHarness.Carol,
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        WriteRules = rules
    };

    private static WriteRule ExecuteWrite() => new(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.AllRows);

    private async Task<GovernedProcedureExecutionService> CreateAsync(
        IReadOnlyList<Consent> consents, bool readGrant = false, Func<AuditLogEntry, Task>? onAudit = null, bool noCluster = false, Autheris.Application.State.IDistributedClusterStateProvider? cluster = null,
        GatewayOptions? options = null, string? yaml = null)
    {
        var definition = Autheris.Tests.Unit.Procedures.TestProcedureYaml.Definition(yaml ?? Yaml) with { Mode = ProcedureMode.Write, ProductSchema = "sales" };
        _registry.Register(definition);
        _registry.MarkActive(definition.Name, new ProcedureValidationResult(true, [], definition.DeclaredOutputs, ["sales.orders"], new Dictionary<string, string>()));

        _product = new DataProduct(
            Guid.NewGuid(), "sales", "post_order", DataProductKind.Procedure, "api.api.usp_PostOrder", "hash-1",
            [new TableIdentifier("api", "api", "usp_PostOrder")], [], ProductHarness.Admin, ProductCreatorAuthority.DataProductAdmin,
            DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null, ProductHarness.Bob);
        await _store.CreateProductAsync(_product, new DataProductVersion(_product.Id, 1, "hash-1", _product.Definition, ProductHarness.Admin, _product.Authority, DateTimeOffset.UnixEpoch));

        _tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(call =>
            call.Arg<TableIdentifier>() == ProductObject
                ? new TableMetadata
                {
                    Identifier = ProductObject,
                    Table = new Table { Id = _product.Id, SourceName = ProductSource.Name, SchemaName = ProductObject.Schema, TableName = ProductObject.TableName, IsActive = true }
                }
                : null);
        _consents.GetActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns(consents.ToList());
        _resolution.ResolveAccess(Arg.Any<Sid>(), Arg.Any<IReadOnlySet<Sid>>(), Arg.Any<IReadOnlySet<string>>(), Arg.Any<TableIdentifier>(), Arg.Any<IReadOnlyList<Consent>>(), Arg.Any<DatabaseDialect>())
            .Returns(call => readGrant
                ? TableAccessDecision.Allowed(call.ArgAt<TableIdentifier>(3), new Dictionary<string, ColumnAccessLevel> { ["order_id"] = ColumnAccessLevel.Clear })
                : TableAccessDecision.Denied(call.ArgAt<TableIdentifier>(3), "no read grant"));
        _invoker.ExecuteWriteAsync(Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), Arg.Any<long?>(), Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                _order.Add("CALL");
                return Task.FromResult(new ProcedureWriteOutcome(3));
            });
        _audit.RecordAuditEventAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>()).Returns(async call =>
        {
            var entry = call.Arg<AuditLogEntry>();
            if (onAudit is not null)
            {
                await onAudit(entry);
            }

            _entries.Add(entry);
            _order.Add(entry.EventType);
        });

        return new GovernedProcedureExecutionService(
            _registry, _invoker, Options.Create(options ?? new GatewayOptions()), _audit, _tables, _consents, _resolution,
            concurrencyGate: Gate(), productRepository: _store,
            accessDecisionPoint: new Autheris.Application.Policy.Pdp.AccessDecisionPoint(
                Options.Create(options ?? new GatewayOptions()), _resolution, _consents, null, null, null,
                policyDependencyIndex: Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance, productRepository: _store),
            clusterState: noCluster ? null : cluster ?? _cluster);
    }

    private static ITableReadConcurrencyGate Gate()
    {
        return Autheris.Tests.Unit.TestDoubles.GrantAllReadConcurrencyGate.Instance;
    }

    private static Dictionary<string, object?> Inputs() => new() { ["customer_id"] = 7 };

    private Task<GovernedProcedureResult> RunAsync(GovernedProcedureExecutionService service, ProcedureCallTransport transport = ProcedureCallTransport.Rest, ClaimsPrincipal? user = null, Dictionary<string, object?>? inputs = null)
    {
        using var scope = ProcedureCallScope.Enter(transport);
        return service.ExecuteAsync("post_order", inputs ?? Inputs(), user ?? Caller());
    }

    /// <summary>The procedure connection is a Databricks data source (or SQL Server when <paramref name="provider"/> says so).</summary>
    private static GatewayOptions SourceOptions(string provider) => new()
    {
        DataSources = new SqlDataSourceOptions
        {
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["lake"] = provider == "Databricks"
                    ? new DataSourceConnectionOptions
                    {
                        Provider = provider,
                        Databricks = new DatabricksDataSourceOptions { Host = "adb-123.azuredatabricks.net", WarehouseId = "wh-1", Catalog = "main" }
                    }
                    : new DataSourceConnectionOptions { Provider = provider, ConnectionString = "Server=db;" }
            }
        },
        SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "lake" } }
    };

    private static WriteRule CappedExecuteWrite(long cap) => new(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.AllRows, MaxRowsPerStatement: cap);

    private Task NeverCalledAsync() => _invoker.DidNotReceiveWithAnyArgs().ExecuteWriteAsync(default!, default!, default!, default, default);

    [Fact]
    public async Task ExecuteWrite_requires_write_grant()
    {
        var denied = await CreateAsync([]);
        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(denied));
        await NeverCalledAsync();

        var granted = await CreateAsync([Grant(ExecuteWrite())]);
        var result = await RunAsync(granted);

        result.RowCount.ShouldBe(3);
        result.Rows.ShouldBeEmpty("a write procedure returns no result set");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExecuteWrite_is_refused_when_a_deny_with_a_row_filter_applies()
    {
        var deny = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = ProductObject,
            GranteeType = GranteeType.User,
            GranteeSid = ProductHarness.Carol,
            Effect = ConsentEffect.Deny,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueJson = "[\"EU\"]" }]
        };
        var service = await CreateAsync([Grant(ExecuteWrite()), deny]);

        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service));
        await NeverCalledAsync();
    }

    [Fact]
    public async Task ExecuteWrite_without_declared_outputs_runs_with_the_write_grant()
    {
        // a write procedure returns no rows, so its contract declares no result table and no outputs (#1900)
        var yaml = Yaml[..Yaml.IndexOf("result_table:", StringComparison.Ordinal)] + "referenced_tables:\n  - sales.orders\n";
        var denied = await CreateAsync([], yaml: yaml);
        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(denied));
        await NeverCalledAsync();

        var granted = await CreateAsync([Grant(ExecuteWrite())], yaml: yaml);
        var result = await RunAsync(granted);

        result.RowCount.ShouldBe(3);
        result.Columns.ShouldBeEmpty();
        result.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Execute_grant_never_runs_write()
    {
        // a read grant on the product (and a write rule of another kind) never opens the write procedure
        var service = await CreateAsync([Grant(new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["order_id"], WriteRowScope.AllRows))], readGrant: true);

        var ex = await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service));

        ex.Message.ShouldBe(GovernedProcedureExecutionService.NotFoundMessage);
        await NeverCalledAsync();
    }

    [Fact]
    public async Task ExecuteWrite_grant_never_opens_the_read_decision()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);
        var decision = await RunAsync(service);

        decision.ShouldNotBeNull();
        _resolution.ReceivedCalls().ShouldBeEmpty("the write decision never consults the read grant");
    }

    [Fact]
    public async Task Write_rejected_on_unwired_transport_and_readonly_token()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);

        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service, ProcedureCallTransport.Unspecified));
        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service, ProcedureCallTransport.Rest, Caller(readOnly: true)));
        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service, ProcedureCallTransport.Mcp, Caller(readOnly: true)));
        await NeverCalledAsync();

        (await RunAsync(service, ProcedureCallTransport.Mcp)).RowCount.ShouldBe(3);
    }

    [Fact]
    public async Task Write_intent_audited_before_call_and_outcome_after()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);

        await RunAsync(service, inputs: new Dictionary<string, object?> { ["customer_id"] = 7, ["note"] = "sensitive-note-value" });

        _order.ShouldBe(["PROCEDURE_WRITE_INTENT", "CALL", "PROCEDURE_WRITE_OUTCOME"]);
    }

    [Fact]
    public async Task Write_audit_carries_product_identity_and_never_values()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);

        await RunAsync(service, inputs: new Dictionary<string, object?> { ["customer_id"] = CustomerIdSentinel, ["note"] = NoteSentinel });

        var intent = _entries.Single(e => e.EventType == "PROCEDURE_WRITE_INTENT");
        intent.DetailsJson.ShouldContain(_product.Id.ToString());
        intent.DetailsJson.ShouldContain("hash-1");
        intent.DetailsJson.ShouldContain("customer_id");
        _entries.ShouldContain(e => e.EventType == "PROCEDURE_WRITE_OUTCOME");
        foreach (var entry in _entries)
        {
            // Distinctive sentinels: incidental numbers such as "durationMs" can never collide with them (#1993).
            entry.DetailsJson.ShouldNotContain(CustomerIdSentinel.ToString(CultureInfo.InvariantCulture), customMessage: $"{entry.EventType}: {entry.DetailsJson}");
            entry.DetailsJson.ShouldNotContain(NoteSentinel, customMessage: $"{entry.EventType}: {entry.DetailsJson}");
            using var details = JsonDocument.Parse(entry.DetailsJson);
            PropertyNames(details.RootElement).ShouldNotContain(
                name => name.Equals("customer_id", StringComparison.OrdinalIgnoreCase) || name.Equals("note", StringComparison.OrdinalIgnoreCase),
                $"{entry.EventType}: no property named after an input may carry a value: {entry.DetailsJson}");
        }
    }

    private const int CustomerIdSentinel = 731_947_221;
    private const string NoteSentinel = "sensitive-note-value-7c41e9";

    private static IEnumerable<string> PropertyNames(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.Object => element.EnumerateObject().SelectMany(p => PropertyNames(p.Value).Prepend(p.Name)),
        JsonValueKind.Array => element.EnumerateArray().SelectMany(PropertyNames),
        _ => []
    };

    [Fact]
    public async Task Write_audit_failure_aborts_call()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())],
            onAudit: entry => entry.EventType == "PROCEDURE_WRITE_INTENT" ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        await Should.ThrowAsync<InvalidOperationException>(() => RunAsync(service));

        await NeverCalledAsync();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_outcome_audit_failure_after_the_call_does_not_fail_the_completed_write()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())],
            onAudit: entry => entry.EventType == "PROCEDURE_WRITE_OUTCOME" ? throw new InvalidOperationException("audit store down") : Task.CompletedTask);

        var result = await RunAsync(service);

        result.ShouldNotBeNull();
        _order.ShouldContain("CALL");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_cancelled_during_the_call_records_an_unknown_outcome()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);
        using var cts = new CancellationTokenSource();
        _invoker.ExecuteWriteAsync(Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), Arg.Any<long?>(), Arg.Any<CancellationToken>())
            .Returns<Task<ProcedureWriteOutcome>>(_ =>
            {
                _order.Add("CALL");
                cts.Cancel();
                throw new OperationCanceledException(cts.Token);
            });

        await Should.ThrowAsync<OperationCanceledException>(() => RunAsync(service));

        _entries.Single(e => e.EventType == "PROCEDURE_WRITE_OUTCOME").DetailsJson.ShouldContain("unknown");
    }

    [Fact]
    public async Task Write_parameters_typed_and_bounded()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);

        await Should.ThrowAsync<ArgumentException>(() => RunAsync(service, inputs: new() { ["customer_id"] = 7, ["unknown"] = 1 }));
        await Should.ThrowAsync<ArgumentException>(() => RunAsync(service, inputs: new() { ["customer_id"] = "not-a-number" }));
        await Should.ThrowAsync<ArgumentException>(() => RunAsync(service, inputs: new() { ["customer_id"] = 7, ["note"] = new string('x', 5000) }));
        await NeverCalledAsync();
    }

    [Fact]
    public async Task Write_calls_are_rate_limited_per_product()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())]);

        for (var i = 0; i < ProductWriteRateLimiter.MaxCallsPerWindow; i++)
        {
            await RunAsync(service);
        }

        await Should.ThrowAsync<GatewayThrottledException>(() => RunAsync(service));
    }

    [Fact]
    public async Task WriteRateLimit_IsClusterWide_AndFailsClosed()
    {
        // two nodes (two service instances) share one cluster counter
        var shared = new Autheris.Application.State.InMemoryClusterStateProvider();
        var nodeA = await CreateAsync([Grant(ExecuteWrite())], cluster: shared);
        var nodeB = await CreateAsync([Grant(ExecuteWrite())], cluster: shared);
        for (var i = 0; i < ProductWriteRateLimiter.MaxCallsPerWindow; i++)
        {
            await RunAsync(i % 2 == 0 ? nodeA : nodeB);
        }

        await Should.ThrowAsync<GatewayThrottledException>(() => RunAsync(nodeA));
        await Should.ThrowAsync<GatewayThrottledException>(() => RunAsync(nodeB));

        // no reachable counter: nothing is written
        var callsBefore = _order.Count(o => o == "CALL");
        var unavailable = await CreateAsync([Grant(ExecuteWrite())], noCluster: true);
        await Should.ThrowAsync<ProcedureUnavailableException>(() => RunAsync(unavailable));
        _order.Count(o => o == "CALL").ShouldBe(callsBefore, "a write never runs without a reachable counter");
        callsBefore.ShouldBe(ProductWriteRateLimiter.MaxCallsPerWindow);
        (await ProductWriteRateLimiter.TryAcquireAsync(null, Guid.NewGuid(), DateTimeOffset.UtcNow)).ShouldBeNull();
    }

    [Fact]
    public async Task Definer_never_invokes_write_procedure()
    {
        await CreateAsync([]);
        var runner = new ScriptedRunner();
        var cluster = Substitute.For<Autheris.Application.State.IDistributedClusterStateProvider>();
        var loader = new ProductLoadService(_store, runner, new RecordingCacheStore(), new Autheris.Application.State.Caching.TableCache.TableCacheCatalog(), cluster,
            new RecordingAuditWriter());

        await Should.ThrowAsync<ProductLoadException>(() => loader.LoadAsync(_product));

        await NeverCalledAsync();
    }

    [Fact]
    public async Task A_write_product_is_never_routed_as_a_view_result()
    {
        await CreateAsync([]);
        var router = new ProductResultRouter(_store, null!, new Autheris.Application.State.Caching.TableCache.TableCacheCatalog());

        await Should.ThrowAsync<ProductLoadException>(() => router.RouteAsync(ProductObject, null));
    }
    [Fact]
    public async Task Databricks_WriteGrantWithRowCap_RefusedBeforeInvoke()
    {
        // Autheris cannot roll back a Databricks procedure, so a capped execute-write grant fails closed instead of running uncapped
        var service = await CreateAsync([Grant(CappedExecuteWrite(5))], options: SourceOptions("Databricks"));

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => RunAsync(service));

        ex.ErrorCode.ShouldBe(ProcedureWriteRowCap.UnenforceableCode);
        await NeverCalledAsync();
        _order.ShouldBe(["PROCEDURE_DENIED"], "the refusal is audited and no write intent is recorded");
        var denied = _entries.Single();
        denied.Decision.ShouldBe("DENY");
        denied.DetailsJson.ShouldContain(ProcedureWriteRowCap.UnenforceableReason);
        denied.DetailsJson.ShouldContain(_product.Id.ToString());
    }

    [Fact]
    public async Task Databricks_WriteWithoutCap_RunsWithIntentAndOutcomeAudit()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())], options: SourceOptions("Databricks"));

        var result = await RunAsync(service);

        result.RowCount.ShouldBe(3);
        _order.ShouldBe(["PROCEDURE_WRITE_INTENT", "CALL", "PROCEDURE_WRITE_OUTCOME"]);
    }

    [Fact]
    public async Task Databricks_WriteWithoutExecuteWriteGrant_NotFound()
    {
        // admitting the dialect never widens the decision: no execute-write grant (or only a read grant) is the uniform 404
        var service = await CreateAsync([Grant(new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["order_id"], WriteRowScope.AllRows))],
            readGrant: true, options: SourceOptions("Databricks"));

        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service));
        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service, ProcedureCallTransport.Rest, Caller(readOnly: true)));

        await NeverCalledAsync();
        _entries.ShouldNotContain(e => e.EventType == "PROCEDURE_WRITE_INTENT");
    }

    [Theory]
    [InlineData("SqlServer")]
    [InlineData("PostgreSql")]
    public async Task WriteGrantWithRowCap_HandsTheStrictestCapToTheInvoker(string provider)
    {
        var service = await CreateAsync([Grant(CappedExecuteWrite(9)), Grant(CappedExecuteWrite(5))], options: SourceOptions(provider));

        (await RunAsync(service)).RowCount.ShouldBe(3);

        _order.ShouldBe(["PROCEDURE_WRITE_INTENT", "CALL", "PROCEDURE_WRITE_OUTCOME"]);
        await _invoker.Received(1).ExecuteWriteAsync(
            Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), 5L, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task WriteGrantWithoutRowCap_HandsNoCapToTheInvoker()
    {
        var service = await CreateAsync([Grant(ExecuteWrite())], options: SourceOptions("SqlServer"));

        await RunAsync(service);

        await _invoker.Received(1).ExecuteWriteAsync(
            Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), null, Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData("SqlServer", 50L)]
    [InlineData("SqlServer", null)]
    [InlineData("PostgreSql", null)]
    public async Task WriteOverRowCap_RolledBack_AuditedAsDenied(string provider, long? reported)
    {
        var service = await CreateAsync([Grant(CappedExecuteWrite(5))], options: SourceOptions(provider));
        _invoker.ExecuteWriteAsync(Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), Arg.Any<long?>(), Arg.Any<CancellationToken>())
            .Returns<Task<ProcedureWriteOutcome>>(_ =>
            {
                _order.Add("CALL");
                throw new ProcedureWriteRowCapExceededException(reported, 5);
            });

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => RunAsync(service));

        ex.ErrorCode.ShouldBe(ProcedureWriteRowCap.ExceededCode);
        _order.ShouldBe(["PROCEDURE_WRITE_INTENT", "CALL", "PROCEDURE_WRITE_OUTCOME"]);
        var outcome = _entries.Single(e => e.EventType == "PROCEDURE_WRITE_OUTCOME");
        outcome.Decision.ShouldBe("DENY");
        outcome.DetailsJson.ShouldContain("rolled-back");
        outcome.DetailsJson.ShouldContain(ProcedureWriteRowCap.ExceededReason);
        outcome.DetailsJson.ShouldContain(_product.Id.ToString());
    }

    [Fact]
    public async Task ExecuteWriteRule_WithRowFilter_NeverAuthorizesTheCall()
    {
        // a procedure call cannot be limited to rows, so a row-restricted rule fails closed instead of running unrestricted
        var filtered = new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.OwnRows, RowFilter: [RowScopeEntry()]);
        var service = await CreateAsync([Grant(filtered)], options: SourceOptions("SqlServer"));

        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service));

        await NeverCalledAsync();
        _entries.ShouldNotContain(e => e.EventType == "PROCEDURE_WRITE_INTENT");
    }

    [Fact]
    public async Task OwnRowsExecuteWrite_OnGrantWithRowScope_NeverAuthorizesTheCall()
    {
        var ownRows = new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.OwnRows);
        var grant = Grant(ownRows);
        grant.RowScope = [RowScopeEntry()];
        var service = await CreateAsync([grant], options: SourceOptions("SqlServer"));

        await Should.ThrowAsync<KeyNotFoundException>(() => RunAsync(service));

        await NeverCalledAsync();
    }

    [Fact]
    public async Task ExecuteWrite_UnrestrictedRuleNextToARowRestrictedOne_Runs()
    {
        var filtered = new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.OwnRows, RowFilter: [RowScopeEntry()]);
        var ownRowsWithoutFilter = new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.OwnRows);
        var service = await CreateAsync([Grant(filtered), Grant(ownRowsWithoutFilter)], options: SourceOptions("SqlServer"));

        (await RunAsync(service)).RowCount.ShouldBe(3);
    }

    private static GrantRowScopeEntry RowScopeEntry() =>
        new("region", new Dictionary<string, JsonElement> { ["region"] = JsonSerializer.SerializeToElement("EU") });
}
