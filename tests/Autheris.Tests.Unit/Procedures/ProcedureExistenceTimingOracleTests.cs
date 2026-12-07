using System.Data.Common;
using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Procedures;

/// <summary>
/// #1705: a procedure name the caller may not learn about (unknown, another tenant's, a refused write, not Active) runs the visibility
/// stage against a never-visible placeholder, so it does the same metadata and decision work as an existing procedure the caller holds
/// no grant on (no existence timing oracle). Work is counted with hand-written fakes, never timed.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProcedureExistenceTimingOracleTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly TableIdentifier Orders = new("default", "sales", "orders");

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unknown_procedure_runs_the_visibility_evaluator_against_the_placeholder()
    {
        var env = new Env();

        var ex = await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync("nope", Inputs(), User(), Tenant));

        ex.Message.ShouldBe(GovernedProcedureExecutionService.NotFoundMessage);
        env.Tables.Reads.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        env.Invoker.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Missing_and_ungranted_procedures_do_the_same_visibility_work_and_answer_identically()
    {
        var ungranted = new Env();
        var missing = new Env();

        var ungrantedEx = await Should.ThrowAsync<KeyNotFoundException>(() => ungranted.Service.ExecuteAsync("get_orders", Inputs(), User(), Tenant));
        var missingEx = await Should.ThrowAsync<KeyNotFoundException>(() => missing.Service.ExecuteAsync("nope", Inputs(), User(), Tenant));

        missingEx.Message.ShouldBe(ungrantedEx.Message);
        missingEx.GetType().ShouldBe(ungrantedEx.GetType());
        missing.Tables.Reads.Count.ShouldBe(ungranted.Tables.Reads.Count);
        missing.Decisions.Decided.Count.ShouldBe(ungranted.Decisions.Decided.Count);
        missing.Decisions.Decided.Count.ShouldBe(1);
        missing.Audit.Entries.Count.ShouldBe(ungranted.Audit.Entries.Count);
        missing.Audit.Entries[0].EventType.ShouldBe(ungranted.Audit.Entries[0].EventType);
        missing.Audit.Entries[0].Decision.ShouldBe(ungranted.Audit.Entries[0].Decision);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Foreign_tenant_procedure_runs_the_visibility_evaluator_against_the_placeholder()
    {
        var env = new Env();
        env.Registry.Register(OrdersProcedure("tenant_b_orders") with { TenantId = "tenant-b" });

        await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync("tenant_b_orders", Inputs(), User(), Tenant));

        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        env.Invoker.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_guard_denial_runs_the_visibility_evaluator()
    {
        var env = new Env();
        var write = OrdersProcedure("approve_order") with { Mode = ProcedureMode.Write };
        env.Registry.Register(write);
        env.Registry.MarkActive(write.Name, Validation());

        var ex = await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync("approve_order", Inputs(), User(), Tenant));

        ex.Message.ShouldBe(GovernedProcedureExecutionService.NotFoundMessage);
        env.Tables.Reads.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        env.Invoker.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Placeholder_is_never_visible_even_when_the_pdp_and_the_catalog_allow()
    {
        // A catalog entry stored under the reserved name and an allow-all decision point still never make the placeholder visible.
        var env = new Env(allow: true, catalog: id => FullTable(id));
        var service = env.Service;

        await Should.ThrowAsync<KeyNotFoundException>(() => service.ExecuteAsync("nope", Inputs(), User(), Tenant));
        (await service.EvaluateTableAsync(
            GovernedProcedureExecutionService.PlaceholderTable, User(), new Sid("S-1-5-21-1001"), Tenant, consentBypassed: false, allowRowFilter: true, CancellationToken.None))
            .ShouldBeNull();
        (await service.EvaluateVisibilityAsync(GovernedProcedureExecutionService.UnknownProcedurePlaceholder, User(), Tenant, traceId: null, CancellationToken.None))
            .Visible.ShouldBeFalse();
        (await service.IsVisibleAsync(GovernedProcedureExecutionService.UnknownProcedurePlaceholder, User(), Tenant)).ShouldBeFalse();

        env.Decisions.Decided.ShouldAllBe(id => id.Equals(GovernedProcedureExecutionService.PlaceholderTable));
        env.Decisions.DecidedObjects.ShouldAllBe(meta => meta.Columns.Count == 1 && meta.Columns[0].ColumnName == "value");
        env.Invoker.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Placeholder_cannot_be_executed_by_its_name()
    {
        var env = new Env(allow: true, catalog: id => FullTable(id));
        var placeholder = GovernedProcedureExecutionService.UnknownProcedurePlaceholder;

        placeholder.State.ShouldBe(ProcedureState.Disabled);
        placeholder.Validation.ShouldBeNull();
        placeholder.Definition.RequiredRoles.ShouldBeEmpty();
        env.Registry.TryGet(Tenant, placeholder.Definition.Name, out _).ShouldBeFalse();

        foreach (var name in new[] { placeholder.Definition.Name, placeholder.Definition.ProcedureName, "unknown_procedure", "autheris-placeholder" })
        {
            var ex = await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync(name, Inputs(), User(), Tenant));
            ex.Message.ShouldBe(GovernedProcedureExecutionService.NotFoundMessage);
        }

        env.Invoker.Calls.ShouldBe(0);
        env.Audit.Entries.ShouldAllBe(e => e.Decision == "DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Placeholder_evaluation_failure_never_leaks_and_answers_not_found()
    {
        var env = new Env(catalog: id => id.Equals(GovernedProcedureExecutionService.PlaceholderTable)
            ? throw new InvalidOperationException("secret-placeholder-detail")
            : FullTable(id));

        var ex = await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync("nope", Inputs(), User(), Tenant));

        ex.Message.ShouldBe(GovernedProcedureExecutionService.NotFoundMessage);
        ex.InnerException.ShouldBeNull();
        env.Audit.Entries.ShouldAllBe(e => !e.DetailsJson.Contains("secret-placeholder-detail"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task No_audit_row_names_the_placeholder()
    {
        var env = new Env();

        await Should.ThrowAsync<KeyNotFoundException>(() => env.Service.ExecuteAsync("nope", Inputs(), User(), Tenant));

        var entry = env.Audit.Entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe("PROCEDURE_DENIED");
        entry.TargetTable.ShouldBe("nope");
        (entry.TargetTable + entry.DetailsJson).ShouldNotContain("unknown_procedure");
        (entry.TargetTable + entry.DetailsJson).ShouldNotContain("autheris-placeholder");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Inactive_procedure_visibility_check_runs_the_placeholder()
    {
        var env = new Env();
        var pending = new RegisteredProcedure(OrdersProcedure("pending_orders"), ProcedureState.Pending, null, null, null);

        (await env.Service.IsVisibleAsync(pending, User(), Tenant)).ShouldBeFalse();

        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Catalog_find_visible_runs_the_placeholder_on_a_registry_miss()
    {
        var ungranted = new Env();
        var missing = new Env();

        (await new ProcedureCatalog(ungranted.Registry, ungranted.Service).FindVisibleAsync("get_orders", User(), Tenant, CancellationToken.None)).ShouldBeNull();
        (await new ProcedureCatalog(missing.Registry, missing.Service).FindVisibleAsync("nope", User(), Tenant, CancellationToken.None)).ShouldBeNull();

        missing.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
        missing.Decisions.Decided.Count.ShouldBe(ungranted.Decisions.Decided.Count);
        missing.Tables.Reads.Count.ShouldBe(ungranted.Tables.Reads.Count);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Catalog_pre_filter_miss_and_name_filtered_listing_run_the_placeholder()
    {
        var env = new Env();
        var catalog = new ProcedureCatalog(env.Registry, env.Service);

        // get_orders exists but the mode filter excludes it: answered like an unknown name.
        (await catalog.FindVisibleAsync("get_orders", User(), Tenant, new ProcedureVisibilityQuery(Mode: ProcedureMode.Write), CancellationToken.None)).ShouldBeNull();
        (await catalog.ListVisibleAsync(User(), Tenant, new ProcedureVisibilityQuery(Name: "nope"), CancellationToken.None)).ShouldBeEmpty();

        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable, GovernedProcedureExecutionService.PlaceholderTable]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Catalog_snapshot_miss_runs_the_placeholder_without_a_repository_read()
    {
        // Snapshot mode serves real tables without a repository read; the placeholder does the same.
        var env = new Env();
        var known = new Dictionary<TableIdentifier, TableMetadata> { [Orders] = FullTable(Orders) };

        (await new ProcedureCatalog(env.Registry, env.Service).FindVisibleAsync("nope", User(), Tenant, new ProcedureVisibilityQuery(KnownTables: known), CancellationToken.None))
            .ShouldBeNull();

        env.Tables.Reads.ShouldBeEmpty();
        env.Decisions.Decided.ShouldBe([GovernedProcedureExecutionService.PlaceholderTable]);
    }

    // ---------- fixture ----------

    private static ClaimsPrincipal User() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1001"), DefaultTenantCaller.Claim], "test")));

    private static Dictionary<string, object?> Inputs() => new() { ["customer_id"] = 7 };

    private static ProcedureDefinition OrdersProcedure(string name = "get_orders") =>
        new(
            Name: name,
            Summary: "Lists orders",
            ProcedureName: "api.usp_" + name,
            Mode: ProcedureMode.Read,
            DataSource: null,
            Parameters: [new ProcedureParameter("customer_id", "int", typeof(int), IsRequired: true)],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "sales.orders",
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30);

    private static ProcedureValidationResult Validation() =>
        new(true, [], ["order_id"], ["sales.orders"], new Dictionary<string, string>());

    private static TableMetadata FullTable(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "order_id" }],
    };

    internal sealed class Env
    {
        public Env(bool allow = false, Func<TableIdentifier, TableMetadata?>? catalog = null)
        {
            var definition = OrdersProcedure();
            Registry.Register(definition);
            Registry.MarkActive(definition.Name, Validation());
            Tables = new CountingTableRepository(catalog ?? (id => id.Equals(Orders) ? FullTable(id) : null));
            Decisions = new CountingDecisionPoint(allow);
            Service = new GovernedProcedureExecutionService(
                Registry,
                Invoker,
                Options.Create(new GatewayOptions()),
                Audit,
                tableRepository: Tables,
                concurrencyGate: GrantAllReadConcurrencyGate.Instance,
                accessDecisionPoint: Decisions);
        }

        public InMemoryProcedureRegistry Registry { get; } = new();
        public CountingInvoker Invoker { get; } = new();
        public RecordingAudit Audit { get; } = new();
        public CountingTableRepository Tables { get; }
        public CountingDecisionPoint Decisions { get; }
        public GovernedProcedureExecutionService Service { get; }
    }

    internal sealed class CountingTableRepository(Func<TableIdentifier, TableMetadata?> resolve) : ITableMetadataRepository
    {
        public List<TableIdentifier> Reads { get; } = [];

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
        {
            Reads.Add(table);
            return Task.FromResult(resolve(table));
        }

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier tableId,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    internal sealed class CountingDecisionPoint(bool allow) : IAccessDecisionPoint
    {
        public List<TableIdentifier> Decided { get; } = [];

        public List<TableMetadata> DecidedObjects { get; } = [];

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Decided.Add(request.Object.Identifier);
            DecidedObjects.Add(request.Object);
            return ValueTask.FromResult(allow
                ? TableAccessDecision.Allowed(request.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
                : TableAccessDecision.Denied(request.Object.Identifier, "no grant"));
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    internal sealed class CountingInvoker : IProcedureInvoker
    {
        public int Calls { get; private set; }

        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition, IReadOnlyDictionary<string, object?> clientValues, ProcedureSecurityContext security, int rowBudget, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new RawProcedureResult(["order_id"], [new object?[] { 1 }], false));
        }

        public Task<ProcedureWriteOutcome> ExecuteWriteAsync(
            ProcedureDefinition definition, IReadOnlyDictionary<string, object?> clientValues, ProcedureSecurityContext security, CancellationToken ct)
        {
            Calls++;
            throw new NotSupportedException();
        }
    }

    internal sealed class RecordingAudit : IAuditLogRepository
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default) =>
            RecordAuditEventAsync(entry, ct);

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, TenantId? tenantId = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, TenantId? tenantId = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);
    }
}
