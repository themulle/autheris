namespace Autheris.Tests.Integration.Products;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Autheris.Tests.Integration.Governance;
using Autheris.Tests.Integration.Governance.Contract;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// PostgreSQL <c>CALL</c> write procedures as data products against a real PostgreSQL: sync admission through the catalog probe,
/// commit and rollback behaviour, lock timeout, grant enforcement and channel parity. Runs on GitHub Actions.
/// </summary>
[Collection(GovernancePostgresCollection.Name)]
[Trait("Category", "Security")]
public sealed class PostgreSqlWriteProcedureProductIntegrationTests(GovernancePostgresFixture fixture) : IAsyncLifetime
{
    private static readonly Sid SyncIdentity = new("S-1-5-21-9102");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-1101");
    private static readonly Sid CallerSid = new("S-1-5-21-2102");
    private const string DdlHash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string ProductName = "post_note";

    private string _emptyProcDir = string.Empty;
    private GovernanceTestStore Store { get; set; } = null!;

    public async Task InitializeAsync()
    {
        _emptyProcDir = Path.Combine(Path.GetTempPath(), "autheris-int-pgwrite-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_emptyProcDir);
        Store = await GovernanceTestStore.CreatePostgreSqlAsync(fixture, "pg_write_proc").ConfigureAwait(false);
        if (!Store.IsAvailable)
        {
            return;
        }

        await Store.ExecuteNonQueryAsync(
            "CREATE SCHEMA IF NOT EXISTS main; " +
            "CREATE TABLE main.notes (id serial PRIMARY KEY, note text NOT NULL); " +
            "CREATE PROCEDURE main.usp_post_note(p_note text) LANGUAGE sql AS $$ INSERT INTO main.notes(note) VALUES (p_note) $$;").ConfigureAwait(false);

        var notesId = new TableIdentifier("procedures", "main", "notes");
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = notesId,
            OwnerTenantId = Store.TenantA.Value,
            Table = new Table
            {
                SourceType = Store.Provider,
                SourceName = notesId.Domain,
                SchemaName = notesId.Schema,
                TableName = notesId.TableName,
                DisplayName = "notes",
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.Table
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "note", DataType = "varchar(200)" }
            ]
        }).ConfigureAwait(false);
    }

    public async Task DisposeAsync()
    {
        if (Store is not null)
        {
            await Store.DisposeAsync().ConfigureAwait(false);
        }

        if (!string.IsNullOrEmpty(_emptyProcDir) && Directory.Exists(_emptyProcDir))
        {
            try
            {
                Directory.Delete(_emptyProcDir, recursive: true);
            }
            catch
            {
                // Best-effort temp directory cleanup.
            }
        }
    }

    private static string ProcYaml(string name, string target, string mode = "write") =>
        $"name: {name}\n" +
        "schema: main\n" +
        $"owner_group_sid: {OwnerGroupSid.Value}\n" +
        "data_source: procedures\n" +
        $"procedure: {target}\n" +
        "kind: procedure\n" +
        $"mode: {mode}\n" +
        "rls: session-context\n" +
        "parameters:\n" +
        "  - name: p_note\n" +
        "    type: nvarchar(200)\n" +
        "    required: true\n" +
        "result_table: main.notes\n" +
        "referenced_tables:\n" +
        "  - main.notes\n" +
        "outputs:\n" +
        "  - name: id\n" +
        "    type: int\n" +
        "  - name: note\n" +
        "    type: nvarchar(200)\n" +
        "cleared_columns:\n" +
        "  - id\n" +
        "  - note\n" +
        "cleared_reason: Write procedure product approved for integration tests\n" +
        "error_codes:\n" +
        "  - sqlstate: P0001\n" +
        "    code: NOTE_REJECTED\n" +
        "    message: The note was rejected.\n" +
        "integrity:\n" +
        $"  ddl_hash: {DdlHash}\n";

    private sealed class Pipeline(
        ProductSyncService sync,
        InMemoryProcedureRegistry registry,
        IOptions<GatewayOptions> options,
        RecordingAuditWriter audit)
    {
        public ProductSyncService Sync { get; } = sync;
        public InMemoryProcedureRegistry Registry { get; } = registry;
        public IOptions<GatewayOptions> Options { get; } = options;
        public RecordingAuditWriter Audit { get; } = audit;
    }

    private Pipeline BuildPipeline(int lockTimeoutMs = 5000)
    {
        var gatewayOptions = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["procedures"] = new() { Provider = Store.Provider, ConnectionString = Store.ConnectionString, DefaultSchema = "main" }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    Directory = _emptyProcDir,
                    ConnectionName = "procedures",
                    AllowedSchemas = ["main"],
                    RequireDdlHashForDeclared = true,
                    MaxTimeoutSeconds = 60,
                    LockTimeoutMs = lockTimeoutMs
                }
            }
        };
        var options = Microsoft.Extensions.Options.Options.Create(gatewayOptions);
        var registry = new InMemoryProcedureRegistry();
        var virtualFilters = new EmptyVirtualFilterSnapshotProvider();
        var loader = new ProcedureDefinitionLoader(registry, options, null, null, virtualFilters);
        var provider = new ProcedureConnectionProvider(new SqlConnectionFactory(new DevelopmentEnvironment()), options);
        var probe = new PostgreSqlProcedureTargetProbe(provider);

        var catalogStore = new ProductCatalogStore(
            Store.Services.GetRequiredService<IProductCatalogObjectWriter>(),
            Store.Services.GetRequiredService<IClassificationRepository>(),
            TimeProvider.System,
            registry);
        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();
        var audit = new RecordingAuditWriter(Store.Services.GetRequiredService<IAuditWriter>());
        var productService = new DataProductService(
            productsRepo,
            Store.Services.GetRequiredService<ProductAuthorityService>(),
            Store.Services.GetRequiredService<IProductCatalogColumns>(),
            FastSqlEngine.Default,
            Store.Services.GetRequiredService<IContainerOwnership>(),
            audit,
            catalogStore: catalogStore,
            writeInvalidator: Store.Services.GetService<IGovernanceWriteInvalidator>());

        var sync = new ProductSyncService(
            productService,
            productsRepo,
            audit,
            registry,
            TimeProvider.System,
            loader,
            Store.ProcedureDefinitions,
            Store.TableMetadata,
            virtualFilters,
            Store.GovernanceDomains,
            Store.Services.GetService<IGovernanceWriteInvalidator>(),
            procedureTargetProbe: probe);

        return new Pipeline(sync, registry, options, audit);
    }

    private ProductCaller SyncCaller() => new(SyncIdentity, Store.TenantA, IsDataProductAdmin: false, ViaSyncPath: true);

    private ClaimsPrincipal CallerPrincipal(Sid sid)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid.Value),
            new Claim("tenant_id", Store.TenantA.Value)
        ], "Bearer"));
        principal.AddIdentity(new ClaimsIdentity(
            [GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)],
            "Bearer"));
        return principal;
    }

    private Task<ProductSyncResult> SyncAsync(Pipeline p, string name, string target, string commit = "0123456789abcdef", string mode = "write") =>
        p.Sync.ApplyAsync(new ProductSyncRequest(SyncCaller(), commit, [new ProductSyncFile($"main/{name}.proc.yaml", ProcYaml(name, target, mode))]));

    private async Task GrantExecuteWriteAsync(string name)
    {
        Store.InvalidateMetadataCache();
        var objectId = ProductSource.ObjectOf(Store.TenantA, "main", name);
        var meta = await Store.TableMetadata.GetTableMetadataAsync(objectId);
        meta.ShouldNotBeNull();
        var now = TimeProvider.System.GetUtcNow();
        await Store.Consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TenantId = Store.TenantA,
            TableId = meta!.Table.Id,
            TableIdentifier = objectId,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            ValidFrom = now.AddMinutes(-5),
            ValidTo = now.AddDays(7),
            ColumnRules = [],
            WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.AllRows)]
        });
    }

    private GovernedProcedureExecutionService Executor(Pipeline p)
    {
        var productsRepo = Store.Services.GetRequiredService<IDataProductRepository>();
        var pdp = new AccessDecisionPoint(
            p.Options,
            resolutionService: Store.Services.GetService<IConsentResolutionService>(),
            consentRepository: Store.Consents,
            cacheService: null,
            protectionProvider: Store.Services.GetRequiredService<IProtectionSnapshotProvider>(),
            accessPolicySettings: Store.Services.GetService<Autheris.Application.Governance.Policy.IAccessPolicySettingsProvider>(),
            productRepository: productsRepo);
        var invoker = new ProcedureInvoker(
            new ProcedureConnectionProvider(new SqlConnectionFactory(new DevelopmentEnvironment()), p.Options),
            p.Options);
        return new GovernedProcedureExecutionService(
            p.Registry,
            invoker,
            p.Options,
            Store.AuditLogs,
            tableRepository: Store.TableMetadata,
            consentRepository: Store.Consents,
            consentResolution: Store.Services.GetService<IConsentResolutionService>(),
            auditWriter: p.Audit,
            concurrencyGate: new Autheris.Application.Services.TableReadConcurrencyGate(),
            accessDecisionPoint: pdp,
            transportGate: Autheris.Tests.Integration.TestDoubles.GovernedPipelineHarness.AllowingTransportGate.Instance,
            productRepository: productsRepo);
    }

    private Task<GovernedProcedureResult> CallAsync(
        GovernedProcedureExecutionService executor, string name, string note, Sid? caller = null, ProcedureCallTransport transport = ProcedureCallTransport.Rest)
    {
        using var scope = ProcedureCallScope.Enter(transport);
        return executor.ExecuteAsync(
            name,
            new Dictionary<string, object?> { ["p_note"] = note },
            CallerPrincipal(caller ?? CallerSid),
            Store.TenantA);
    }

    private async Task<long> CountNotesAsync(string? note = null)
    {
        await using var conn = new NpgsqlConnection(Store.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(note is null ? "SELECT count(*) FROM main.notes" : "SELECT count(*) FROM main.notes WHERE note = @n", conn);
        if (note is not null)
        {
            cmd.Parameters.AddWithValue("n", note);
        }

        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task<(Pipeline Pipeline, GovernedProcedureExecutionService Executor)> SyncedWriteProductAsync(string target = "main.usp_post_note", int lockTimeoutMs = 5000)
    {
        var p = BuildPipeline(lockTimeoutMs);
        (await SyncAsync(p, ProductName, target)).Applied.ShouldBeTrue();
        await GrantExecuteWriteAsync(ProductName);
        return (p, Executor(p));
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_Syncs_Commits_And_ReportsNoAffectedRows()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync();

        var result = await CallAsync(executor, ProductName, "committed-note");

        result.Rows.ShouldBeEmpty();
        (await CountNotesAsync("committed-note")).ShouldBe(1);
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_MixedCaseDeclaredName_ResolvesLowerCaseProcedure()
    {
        if (!Store.IsAvailable) return;
        var p = BuildPipeline();

        (await SyncAsync(p, ProductName, "Main.Usp_Post_Note")).Applied.ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_InternalCommit_Rejected_NothingPersisted()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE PROCEDURE main.usp_commit_note(p_note text) LANGUAGE plpgsql AS $$ BEGIN INSERT INTO main.notes(note) VALUES (p_note); COMMIT; END $$;");
        var (_, executor) = await SyncedWriteProductAsync("main.usp_commit_note");

        var ex = await Should.ThrowAsync<ProcedureBusinessException>(() => CallAsync(executor, ProductName, "commit-note"));

        ex.SqlState.ShouldBe("2D000");
        ex.MappedCode.ShouldBeNull();
        (await CountNotesAsync()).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_BusinessRaise_P0001_MappedCode_RolledBack()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE PROCEDURE main.usp_raise_note(p_note text) LANGUAGE plpgsql AS $$ BEGIN INSERT INTO main.notes(note) VALUES (p_note); RAISE EXCEPTION 'secret detail %', p_note; END $$;");
        var (p, executor) = await SyncedWriteProductAsync("main.usp_raise_note");

        var ex = await Should.ThrowAsync<ProcedureBusinessException>(() => CallAsync(executor, ProductName, "raise-note"));

        ex.MappedCode.ShouldBe("NOTE_REJECTED");
        ex.Message.ShouldNotContain("secret detail");
        (await CountNotesAsync()).ShouldBe(0);
        p.Audit.Entries.Single(e => e.EventType == "PROCEDURE_WRITE_OUTCOME").DetailsJson.ShouldContain("P0001");
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_LockWait_FailsAtConfiguredLockTimeout()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync(lockTimeoutMs: 300);
        await using var blocker = new NpgsqlConnection(Store.ConnectionString);
        await blocker.OpenAsync();
        await using var tx = await blocker.BeginTransactionAsync();
        await using (var lockCmd = new NpgsqlCommand("LOCK TABLE main.notes IN ACCESS EXCLUSIVE MODE", blocker, tx))
        {
            await lockCmd.ExecuteNonQueryAsync();
        }

        var clock = Stopwatch.StartNew();
        var ex = await Should.ThrowAsync<DbException>(() => CallAsync(executor, ProductName, "locked-note"));
        clock.Stop();

        ex.ShouldNotBeAssignableTo<ProcedureBusinessException>();
        clock.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(4), "the 300 ms lock timeout, not the 5 s default, ended the wait");
        await tx.RollbackAsync();
        (await CountNotesAsync()).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_Timeout_RolledBack_ConnectionReusableWithDefaultLockTimeout()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync(lockTimeoutMs: 300);
        await using (var blocker = new NpgsqlConnection(Store.ConnectionString))
        {
            await blocker.OpenAsync();
            await using var tx = await blocker.BeginTransactionAsync();
            await using (var lockCmd = new NpgsqlCommand("LOCK TABLE main.notes IN ACCESS EXCLUSIVE MODE", blocker, tx))
            {
                await lockCmd.ExecuteNonQueryAsync();
            }

            await Should.ThrowAsync<DbException>(() => CallAsync(executor, ProductName, "timeout-note"));
            await tx.RollbackAsync();
        }

        // a pooled connection afterwards shows the server default again: the setting was transaction-local.
        await using var conn = new NpgsqlConnection(Store.ConnectionString);
        await conn.OpenAsync();
        await using var show = new NpgsqlCommand("SHOW lock_timeout", conn);
        Convert.ToString(await show.ExecuteScalarAsync()).ShouldBe("0");
        (await CountNotesAsync()).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_SecurityDefinerWithoutSearchPath_Rejected()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE PROCEDURE main.usp_definer_note(p_note text) LANGUAGE sql SECURITY DEFINER AS $$ INSERT INTO main.notes(note) VALUES (p_note) $$;");

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() => SyncAsync(BuildPipeline(), ProductName, "main.usp_definer_note"));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_SecurityDefinerPinned_Admitted()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE PROCEDURE main.usp_pinned_note(p_note text) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, main AS $$ INSERT INTO main.notes(note) VALUES (p_note) $$;");

        (await SyncAsync(BuildPipeline(), ProductName, "main.usp_pinned_note")).Applied.ShouldBeTrue();
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_FunctionAsProcedure_Rejected()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE FUNCTION main.fn_note(p_note text) RETURNS void LANGUAGE sql AS $$ INSERT INTO main.notes(note) VALUES (p_note) $$;");

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() => SyncAsync(BuildPipeline(), ProductName, "main.fn_note"));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [RequiresContainerRuntimeFact]
    public async Task Sync_OutParameter_Rejected()
    {
        if (!Store.IsAvailable) return;
        await Store.ExecuteNonQueryAsync(
            "CREATE PROCEDURE main.usp_out_note(p_note text, INOUT p_result int DEFAULT 0) LANGUAGE plpgsql AS $$ BEGIN INSERT INTO main.notes(note) VALUES (p_note); END $$;");

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() => SyncAsync(BuildPipeline(), ProductName, "main.usp_out_note"));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [RequiresContainerRuntimeFact]
    public async Task Read_Mode_PostgreSql_Procedure_Rejected_At_Sync()
    {
        if (!Store.IsAvailable) return;

        var ex = await Should.ThrowAsync<ProductSyncRejectedException>(() => SyncAsync(BuildPipeline(), ProductName, "main.usp_post_note", mode: "read"));

        ex.Reason.ShouldBe(ProductSyncReasons.ProcedurePolicyRejected);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_TargetReplacedByFunctionAfterSync_FailsGenericNoLeak()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync();
        await Store.ExecuteNonQueryAsync(
            "DROP PROCEDURE main.usp_post_note(text); " +
            "CREATE FUNCTION main.usp_post_note(p_note text) RETURNS void LANGUAGE sql AS $$ INSERT INTO main.notes(note) VALUES (p_note) $$;");

        var ex = await Should.ThrowAsync<Exception>(() => CallAsync(executor, ProductName, "replaced-note"));

        ex.ShouldNotBeAssignableTo<ProcedureBusinessException>();
        ex.Message.ShouldNotContain("usp_post_note");
        (await CountNotesAsync()).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_WithoutExecuteWriteGrant_Forbidden_NothingPersisted()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync();

        await Should.ThrowAsync<KeyNotFoundException>(() => CallAsync(executor, ProductName, "denied-note", new Sid("S-1-5-21-9999")));

        (await CountNotesAsync()).ShouldBe(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_RestAndMcp_SameOutcomeAndAudit()
    {
        if (!Store.IsAvailable) return;
        var (p, executor) = await SyncedWriteProductAsync();

        var rest = await CallAsync(executor, ProductName, "channel-note", transport: ProcedureCallTransport.Rest);
        var restEvents = p.Audit.Entries.Where(e => e.EventType.StartsWith("PROCEDURE_WRITE", StringComparison.Ordinal)).Select(e => e.EventType + ":" + e.Decision).ToList();
        p.Audit.Entries.Clear();
        var mcp = await CallAsync(executor, ProductName, "channel-note", transport: ProcedureCallTransport.Mcp);
        var mcpEvents = p.Audit.Entries.Where(e => e.EventType.StartsWith("PROCEDURE_WRITE", StringComparison.Ordinal)).Select(e => e.EventType + ":" + e.Decision).ToList();

        mcp.RowCount.ShouldBe(rest.RowCount);
        mcp.Columns.ShouldBe(rest.Columns);
        mcpEvents.ShouldBe(restEvents);
        restEvents.ShouldNotBeEmpty();
        (await CountNotesAsync("channel-note")).ShouldBe(2);
    }

    [RequiresContainerRuntimeFact]
    public async Task Write_SqlInjectionInStringArg_StoredLiterally()
    {
        if (!Store.IsAvailable) return;
        var (_, executor) = await SyncedWriteProductAsync();
        const string injection = "x'); DROP TABLE main.notes; --";

        await CallAsync(executor, ProductName, injection);

        (await CountNotesAsync(injection)).ShouldBe(1);
    }

    private sealed class RecordingAuditWriter(IAuditWriter inner) : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return inner.RecordRequiredAsync(entry, ct);
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return inner.RecordBestEffortAsync(entry, ct);
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return inner.RecordAsync(entry, ct);
        }
    }

    private sealed class EmptyVirtualFilterSnapshotProvider : IVirtualFilterSnapshotProvider
    {
        private static readonly VirtualFilterSnapshot Empty = new(0, [], []);
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(Empty);
        public void Invalidate() { }
    }
}
