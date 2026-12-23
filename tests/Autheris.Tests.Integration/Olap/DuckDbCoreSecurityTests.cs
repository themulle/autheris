namespace Autheris.Tests.Integration.Olap;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.DataSources;
using Autheris.Application.Federation;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Olap;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Options.TableCache;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Caching.TableCache;
using Autheris.Infrastructure.Connectors;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

[Trait("Category", "Security")]
public sealed class DuckDbCoreSecurityTests
{
    private const string UserA = "S-1-5-21-A";
    private const string UserB = "S-1-5-21-B";
    private static readonly TableIdentifier OrdersTable = new("sales", "public", "orders");

    private static readonly TableMetadata OrdersMeta = new()
    {
        Identifier = OrdersTable,
        Table = new Table
        {
            TableName = "orders",
            SchemaName = "public",
            SourceName = "sales",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "owner_sid", DataType = "varchar" },
            new TableColumn { ColumnName = "note", DataType = "varchar" }
        ]
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task Olap_and_table_cache_are_row_filtered_and_parameterized()
    {
        var tempCacheDir = Path.Combine(Path.GetTempPath(), "autheris_duckdb_core_sec_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempCacheDir);

        try
        {
            var olapOptions = new DuckDbOlapOptions
            {
                Enabled = true,
                MaxMemory = "256MB",
                MaxStagedRowsPerTable = 100,
                QueryTimeoutSeconds = 10,
                MaxThreads = 1
            };
            using var engine = new DuckDbOlapEngine(olapOptions, NullLogger<DuckDbOlapEngine>.Instance);

            var connectorRows = new List<IReadOnlyDictionary<string, object?>>
            {
                new Dictionary<string, object?> { ["id"] = 1, ["owner_sid"] = UserA, ["note"] = "USER_A_SECRET" },
                new Dictionary<string, object?> { ["id"] = 2, ["owner_sid"] = UserA, ["note"] = "a' OR 1=1 --" },
                new Dictionary<string, object?> { ["id"] = 3, ["owner_sid"] = UserB, ["note"] = "USER_B_ROW" }
            };

            var registry = new InMemoryConnectorRegistry();
            registry.RegisterConnector("sales", new InMemoryTestConnector("sales", connectorRows));

            var gatewayOptions = Options.Create(new GatewayOptions
            {
                DataSources = new SqlDataSourceOptions { Allowlist = ["sales"] },
                WebSql = new WebSqlOptions
                {
                    Enabled = true
                },
                DuckDbOlap = olapOptions
            });

            var auditWriter = new RecordingAuditWriter();
            var stagingService = new OlapStagingService(
                engine,
                new SingleTableMetadataRepository(OrdersMeta),
                registry,
                new OwnerScopedAccessResolver(),
                new ColumnMaskingProvider(),
                gatewayOptions,
                auditWriter,
                NullLogger<OlapStagingService>.Instance,
                new FederationGate(gatewayOptions),
                FastSqlEngine.Default,
                new OlapRequestLimiter(gatewayOptions),
                Autheris.Tests.Common.Fakes.NoFederatedStaging.Instance,
                transportGate: AllowOlapTransportGate.Instance, usageRecorder: new Autheris.Tests.Common.Fakes.RecordingUsageRecorder());

            // 1. User A stages and queries its own rows through OlapStagingService + DuckDbOlapEngine.
            var userA = CreatePrincipal(UserA);
            var callerA = CreateCaller(UserA);
            var outcomeA = await stagingService.ExecuteAsync(
                userA,
                callerA,
                new OlapQueryCommand("SELECT id, note FROM orders ORDER BY id", ["sales.public.orders"], null),
                isDevelopment: false,
                traceId: "trace-user-a",
                CancellationToken.None);

            outcomeA.StatusCode.ShouldBe(StatusCodes.Status200OK);
            outcomeA.Result.ShouldNotBeNull();
            outcomeA.Result.Rows.Count.ShouldBe(2);
            outcomeA.Result.Rows[0][1]?.ToString().ShouldBe("USER_A_SECRET");

            // 2. User B sees only its own row (cannot read user A's staged session), and user C is denied (403).
            var userB = CreatePrincipal(UserB);
            var callerB = CreateCaller(UserB);
            var outcomeB = await stagingService.ExecuteAsync(
                userB,
                callerB,
                new OlapQueryCommand("SELECT id, note FROM orders", ["sales.public.orders"], null),
                isDevelopment: false,
                traceId: "trace-user-b",
                CancellationToken.None);

            outcomeB.StatusCode.ShouldBe(StatusCodes.Status200OK);
            outcomeB.Result.ShouldNotBeNull();
            outcomeB.Result.Rows.Count.ShouldBe(1);
            outcomeB.Result.Rows[0][1]?.ToString().ShouldBe("USER_B_ROW");

            var userC = CreatePrincipal("S-1-5-21-C");
            var callerC = CreateCaller("S-1-5-21-C");
            var outcomeC = await stagingService.ExecuteAsync(
                userC,
                callerC,
                new OlapQueryCommand("SELECT id, note FROM orders", ["sales.public.orders"], null),
                isDevelopment: false,
                traceId: "trace-user-c",
                CancellationToken.None);

            outcomeC.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
            outcomeC.Result.ShouldBeNull();

            // 3. Parameterized execution on DuckDbOlapEngine treats injection payloads strictly as bound data values.
            var stagedForParamCheck = new OlapTableSource(
                OrdersTable,
                connectorRows.GetRange(0, 2),
                OrdersMeta,
                StagingTableName: "s0");
            var boundQuery = new GeneratedOlapQuery(
                "SELECT \"id\" FROM \"s0\" WHERE \"note\" = $1",
                [new BoundParameter("$1", "1", 0, "a' OR 1=1 --", SqlParameterType.String, ParameterOrigin.QueryLiteral)]);

            var paramResult = await engine.ExecuteGeneratedAsync(boundQuery, [stagedForParamCheck]);
            paramResult.Rows.Count.ShouldBe(1);
            Convert.ToInt32(paramResult.Rows[0][0]).ShouldBe(2);

            // 4. DuckDbPersistentTableCacheStore stages encrypted rows via parameterized batch inserts and filters by owner on reader connections.
            var cacheOptions = new TableCacheOptions
            {
                Enabled = true,
                PersistentDirectory = tempCacheDir,
                DefaultMemoryLimitMb = 128,
                DefaultDiskLimitMb = 50,
                Encryption = new TableCacheEncryptionOptions
                {
                    Enabled = true,
                    KeyVaultKeyName = "test-kek"
                }
            };
            var masterKey = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
            using var cacheStore = new DuckDbPersistentTableCacheStore(Options.Create(cacheOptions), customEncryptionKey: masterKey);

            async IAsyncEnumerable<IReadOnlyList<object?>> CacheRows()
            {
                yield return new object?[] { "1", UserA, "USER_A_SECRET" };
                yield return new object?[] { "2", UserA, "a' OR 1=1 --" };
                await Task.CompletedTask;
            }

            var shadow = await cacheStore.StageShadowGenerationAsync(OrdersTable, 1L, ["id", "owner_sid", "note"], CacheRows());
            var cacheMeta = await cacheStore.SwapActiveGenerationAsync(OrdersTable, 1L, shadow, rowCount: 2, sizeInBytes: 512, expiresAt: null);

            var readerConn = await cacheStore.LeaseReaderConnectionAsync(OrdersTable);
            try
            {
                using var userBCmd = readerConn.CreateCommand();
                userBCmd.CommandText = $"SELECT COUNT(*) FROM \"{cacheMeta.ActiveViewName}\" WHERE \"owner_sid\" = $owner AND \"note\" = $payload;";
                var pOwner = userBCmd.CreateParameter();
                pOwner.ParameterName = "owner";
                pOwner.Value = UserB;
                userBCmd.Parameters.Add(pOwner);

                var pPayload = userBCmd.CreateParameter();
                pPayload.ParameterName = "payload";
                pPayload.Value = "a' OR 1=1 --";
                userBCmd.Parameters.Add(pPayload);

                var userBCount = Convert.ToInt64(await userBCmd.ExecuteScalarAsync());
                userBCount.ShouldBe(0L);

                using var userACmd = readerConn.CreateCommand();
                userACmd.CommandText = $"SELECT \"id\" FROM \"{cacheMeta.ActiveViewName}\" WHERE \"owner_sid\" = $owner AND \"note\" = $payload;";
                var pOwnerA = userACmd.CreateParameter();
                pOwnerA.ParameterName = "owner";
                pOwnerA.Value = UserA;
                userACmd.Parameters.Add(pOwnerA);

                var pPayloadA = userACmd.CreateParameter();
                pPayloadA.ParameterName = "payload";
                pPayloadA.Value = "a' OR 1=1 --";
                userACmd.Parameters.Add(pPayloadA);

                var matchedId = (await userACmd.ExecuteScalarAsync())?.ToString();
                matchedId.ShouldBe("2");
            }
            finally
            {
                cacheStore.ReturnReaderConnection(OrdersTable, readerConn);
            }
        }
        finally
        {
            if (Directory.Exists(tempCacheDir))
            {
                try { Directory.Delete(tempCacheDir, recursive: true); } catch { }
            }
        }
    }

    private static ClaimsPrincipal CreatePrincipal(string userSid) =>
        new(new ClaimsIdentity(
        [
            new Claim("user_sid", userSid)
        ], "Bearer"));

    private static SecurityPrincipalContext CreateCaller(string userSid) => new()
    {
        UserSid = new Sid(userSid),
        GroupSids = new HashSet<Sid>(),
        Roles = new HashSet<string>(),
        AuthenticationScheme = "Bearer"
    };

    private sealed class SingleTableMetadataRepository(TableMetadata metadata) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(table.Equals(metadata.Identifier) ? metadata : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([metadata]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata updated, CancellationToken ct = default) =>
            Task.FromResult(updated);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    /// <summary>Row-level security of the test: a known caller reads only the rows it owns; any other caller is denied.</summary>
    private sealed class OwnerScopedAccessResolver : ICrossDomainAccessResolver
    {
        public Task<TableAccessDecision> ResolveAccessAsync(
            ClaimsPrincipal principal,
            TableIdentifier table,
            TableMetadata metadata,
            CancellationToken ct = default)
        {
            var sid = principal.FindFirst("user_sid")?.Value;
            if (string.IsNullOrWhiteSpace(sid))
            {
                return Task.FromResult(TableAccessDecision.Denied(table, "Missing caller."));
            }

            if (sid is not (UserA or UserB))
            {
                return Task.FromResult(TableAccessDecision.Denied(table, "Caller not authorized."));
            }

            return Task.FromResult(TableAccessDecision.Allowed(
                table,
                new Dictionary<string, ColumnAccessLevel>(),
                rowFilterSql: $"owner_sid = '{sid}'",
                hasUnconstrainedColumnAllow: true));
        }
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    private sealed class AllowOlapTransportGate : IDataSourceTransportGate
    {
        public static AllowOlapTransportGate Instance { get; } = new();

        public DataSourceTransportFlags Ingress => DataSourceTransportFlags.Rest;

        public IReadOnlyList<string> CheckedSources => [];

        public Task EnsureAsync(string? dataSourceName, CancellationToken ct = default) => Task.CompletedTask;

        public Task EnsureAllAsync(IEnumerable<string?> dataSourceNames, CancellationToken ct = default) => Task.CompletedTask;

        public Task EnsureCatalogSourcesAsync(IEnumerable<string?> catalogSourceNames, CancellationToken ct = default) => Task.CompletedTask;

        public Task EnsureCatalogSourceAsync(string? catalogSourceName, CancellationToken ct = default) => Task.CompletedTask;

        public bool IsAllowed(string? dataSourceName) => true;
    }

    private sealed class InMemoryTestConnector(
        string connectorId,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IAutherisConnector, IConnectorMetadata, IConnectorSplitManager, IConnectorRecordSource
    {
        public string ConnectorId => connectorId;
        public string ConnectorType => "PostgreSql";
        public ConnectorCapabilities Capabilities { get; } = new(ConnectorFeatures.None);
        public IConnectorMetadata Metadata => this;
        public IConnectorSplitManager SplitManager => this;
        public IConnectorRecordSource RecordSource => this;

        public Task<IReadOnlyList<string>> ListSchemasAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(["public"]);

        public Task<IReadOnlyList<TableIdentifier>> ListTablesAsync(string? schema = null, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableIdentifier>>([OrdersTable]);

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(OrdersMeta);

        public Task<IReadOnlyList<ConnectorSplit>> GetSplitsAsync(TableMetadata table, ConnectorSessionContext session, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConnectorSplit>>([new ConnectorSplit("split-1", new Dictionary<string, object?>())]);

        public async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> ReadSplitAsync(
            ConnectorSplit split,
            ConnectorSessionContext session,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
        {
            foreach (var row in rows)
            {
                ct.ThrowIfCancellationRequested();
                yield return row;
            }
            await Task.CompletedTask;
        }

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ReadBatchAsync(
            ConnectorSplit split,
            ConnectorSessionContext session,
            CancellationToken ct = default) =>
            Task.FromResult(rows);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
