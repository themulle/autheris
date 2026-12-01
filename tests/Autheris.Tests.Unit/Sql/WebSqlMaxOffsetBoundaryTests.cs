namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql.ResultCache;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Boundary tests for WebSQL offset paging at <c>nextOffset == MaxOffset</c> (including <c>page.size == MaxOffset == 10,000</c>).
/// </summary>
public sealed class WebSqlMaxOffsetBoundaryTests
{
    private const string SqlDateDescNullsLast =
        "SELECT id, created_at, name FROM dbo.items ORDER BY created_at DESC NULLS LAST, id";

    private const string SqlTextOrder =
        "SELECT id, created_at, name FROM dbo.items ORDER BY name, id";

    private const string SqlPkOrder =
        "SELECT id, created_at, name FROM dbo.items ORDER BY id";

    private static ClaimsPrincipal CreateUser(string sid = "user-1", string tenant = "tenant-1") =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("sub", sid),
            new Claim("tenant_id", tenant),
        ], "TestAuth")));

    private static TableMetadata ItemsTable(IReadOnlyList<string>? primaryKey = null, string schema = "dbo", string source = "erp") => new()
    {
        Identifier = new TableIdentifier(source, schema, "items"),
        Table = new Table
        {
            TableName = "items",
            SchemaName = schema,
            SourceName = source,
            SourceType = "SqlServer",
            IsActive = true,
            DataSourceType = DataSourceType.Sql,
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "created_at", DataType = "datetime2" },
            new TableColumn { ColumnName = "name", DataType = "nvarchar" },
        ],
        PrimaryKeyColumns = primaryKey ?? [],
    };

    private static (GovernedSqlExecutionService Service, GatewayOptions Options, WebSqlPageTokenCodec Codec, List<(string Sql, object?[] Values)> Commands) CreateSqlServerPipeline(
        int sourceRows = 25_000,
        long maxOffset = 10_000,
        long maxAllowedRows = 10_000,
        bool enableResultCache = false,
        int resultCacheMaxRowsPerEntry = 10_000,
        IReadOnlyList<string>? primaryKey = null)
    {
        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "erp",
                DefaultMaxRows = 1_000,
                MaxAllowedRows = maxAllowedRows,
                Paging = new WebSqlPagingOptions
                {
                    MaxOffset = maxOffset,
                    TokenLifetimeMinutes = 15,
                },
                ResultCacheMaxMegabytes = enableResultCache ? 64 : 0,
                ResultCacheMaxEntryMegabytes = 16,
                ResultCacheMaxUserMegabytes = 64,
                ResultCacheMaxRowsPerEntry = resultCacheMaxRowsPerEntry,
                ResultCacheMaxEntriesPerUser = 100,
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections =
                {
                    ["erp"] = new DataSourceConnectionOptions
                    {
                        Provider = "SqlServer",
                        ConnectionString = "Server=localhost;Database=erp;User Id=sa;Password=Password1!;",
                        ResultCacheTtlSeconds = enableResultCache ? 300 : 0,
                    },
                },
            },
        };

        var commands = new List<(string Sql, object?[] Values)>();
        var repo = new InMemoryTableMetadataRepository(ItemsTable(primaryKey, "dbo", "erp"));
        var consents = new InMemoryConsentRepository();
        IHostEnvironment env = new TestHostEnvironment("Development");
        var wrappedOptions = Microsoft.Extensions.Options.Options.Create(options);
        var digester = new CompiledSqlAuditDigester(wrappedOptions, null, env);
        var codec = new WebSqlPageTokenCodec(digester);

        var connFactory = new DelegatingFactory(() => new FakeDbConnection(() =>
        {
            var cmd = new FakeDbCommand();
            cmd.OnExecuteReader = (_, _) =>
            {
                if (cmd.CommandText.Contains("items", StringComparison.OrdinalIgnoreCase))
                {
                    var bound = cmd.BoundValues.ToArray();
                    lock (commands)
                    {
                        commands.Add((cmd.CommandText, bound));
                    }

                    // For keyset seek pages (no OFFSET clause), return remaining rows after the bound seek id.
                    if (!cmd.CommandText.Contains("OFFSET", StringComparison.OrdinalIgnoreCase))
                    {
                        int? seekAfter = bound
                            .Select(v => v is int i ? (int?)i : v is long l ? (int?)l : null)
                            .LastOrDefault(v => v.HasValue);
                        if (seekAfter is { } after)
                        {
                            int remaining = Math.Max(0, sourceRows - after);
                            return Task.FromResult<DbDataReader>(new SyntheticRowsReader(remaining, startId: after + 1));
                        }
                    }

                    long offset = bound
                        .Select(v => v is long l ? (long?)l : v is int i ? (long?)i : null)
                        .FirstOrDefault(v => v.HasValue) ?? 0L;
                    int remainingFromOffset = (int)Math.Max(0, sourceRows - offset);
                    return Task.FromResult<DbDataReader>(new SyntheticRowsReader(remainingFromOffset, startId: (int)offset + 1));
                }

                return Task.FromResult<DbDataReader>(new SyntheticRowsReader(sourceRows));
            };
            return cmd;
        }));

        IWebSqlResultCache? resultCache = null;
        if (enableResultCache)
        {
            var monitor = new StaticOptionsMonitor<GatewayOptions>(options);
            var time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
            var store = new MutableEpochStore();
            var gov = new GovernanceEpochProvider(store, Microsoft.Extensions.Options.Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
            var epochs = new FakeEpochService();
            resultCache = new WebSqlResultCache(monitor, gov, epochs, time);
        }

        var service = GovernedSqlExecutionServiceFactory.Create(
            wrappedOptions,
            NullAuditLogRepository.Instance,
            executionGuard: GovernedTestSupport.Guard,
            consentResolution: new AllowAllConsentResolution(),
            tableRepository: repo,
            connectionFactory: connFactory,
            policyFactory: GovernedTestSupport.PolicyFactory(repo, wrappedOptions),
            typedPolicies: GovernedTestSupport.TypedPolicies(wrappedOptions),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            auditDigester: digester,
            auditWriter: new NoOpAuditWriter(),
            environment: env,
            pageTokenCodec: codec,
            resultCache: resultCache);

        return (service, options, codec, commands);
    }

    private static async Task<(int StatusCode, JsonDocument Json)> PostWebSqlAsync(
        IGovernedSqlExecutionService service,
        GatewayOptions options,
        object body,
        ClaimsPrincipal user)
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        context.Request.Path = "/api/v1/sql";
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.User = user;
        context.Response.Body = new MemoryStream();

        await WebSqlEndpoints.HandleWebSqlRequest(
            context,
            service,
            Microsoft.Extensions.Options.Options.Create(options),
            NullLoggerFactory.Instance);

        var responseBytes = ((MemoryStream)context.Response.Body).ToArray();
        return (context.Response.StatusCode, JsonDocument.Parse(responseBytes));
    }

    [Theory]
    [InlineData(SqlDateDescNullsLast, false, 10_000)]
    [InlineData(SqlTextOrder, false, 10_000)]
    [InlineData(SqlDateDescNullsLast, true, 10_000)]
    [InlineData(SqlDateDescNullsLast, true, 25_000)]
    public async Task PageSizeEqualToMaxOffset_Page2WithNextToken_ServesOffset10000(
        string sql,
        bool enableResultCache,
        int resultCacheMaxRowsPerEntry)
    {
        var (service, options, _, _) = CreateSqlServerPipeline(
            sourceRows: 25_000,
            maxOffset: 10_000,
            maxAllowedRows: 10_000,
            enableResultCache: enableResultCache,
            resultCacheMaxRowsPerEntry: resultCacheMaxRowsPerEntry);
        var user = CreateUser();

        var (status1, doc1) = await PostWebSqlAsync(service, options, new
        {
            sql,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
        }, user);

        status1.ShouldBe(StatusCodes.Status200OK);
        doc1.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(10_000);
        doc1.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        doc1.RootElement.TryGetProperty("pagingUnavailable", out _).ShouldBeFalse();
        string? nextToken = doc1.RootElement.TryGetProperty("next", out var nextProp) ? nextProp.GetString() : null;
        nextToken.ShouldNotBeNullOrEmpty();

        var (status2, doc2) = await PostWebSqlAsync(service, options, new
        {
            sql,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
            next = nextToken,
        }, user);

        status2.ShouldBe(StatusCodes.Status200OK, doc2.RootElement.GetRawText());
        doc2.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(10_000);
        doc2.RootElement.GetProperty("page").GetProperty("number").GetInt32().ShouldBe(2);
        doc2.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(10_000);
        doc2.RootElement.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(10_000);
        doc2.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
        doc2.RootElement.GetProperty("pagingUnavailable").GetString().ShouldBe("offset_limit");
    }

    [Fact]
    public async Task PageSizeEqualToMaxOffset_Page2WithoutRepeatingPage_ServesOffset10000()
    {
        var (service, options, _, _) = CreateSqlServerPipeline(sourceRows: 25_000, maxOffset: 10_000, maxAllowedRows: 10_000);
        var user = CreateUser();

        var (status1, doc1) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
        }, user);

        status1.ShouldBe(StatusCodes.Status200OK);
        string nextToken = doc1.RootElement.GetProperty("next").GetString()!;

        var (status2, doc2) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            next = nextToken,
        }, user);

        status2.ShouldBe(StatusCodes.Status200OK, doc2.RootElement.GetRawText());
        doc2.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(10_000);
        doc2.RootElement.GetProperty("page").GetProperty("number").GetInt32().ShouldBe(2);
        doc2.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(10_000);
        doc2.RootElement.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(10_000);
        doc2.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
        doc2.RootElement.GetProperty("pagingUnavailable").GetString().ShouldBe("offset_limit");
    }

    [Fact]
    public async Task PageSizeHalfOfMaxOffset_ServesPage3AtExactMaxOffset_ThenOffsetLimit()
    {
        var (service, options, _, _) = CreateSqlServerPipeline(sourceRows: 20_000, maxOffset: 10_000, maxAllowedRows: 10_000);
        var user = CreateUser();

        var (status1, doc1) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 5_000 },
        }, user);
        status1.ShouldBe(StatusCodes.Status200OK);
        string next1 = doc1.RootElement.GetProperty("next").GetString()!;

        var (status2, doc2) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 5_000 },
            next = next1,
        }, user);
        status2.ShouldBe(StatusCodes.Status200OK);
        doc2.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(5_000);
        string next2 = doc2.RootElement.GetProperty("next").GetString()!;

        var (status3, doc3) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 5_000 },
            next = next2,
        }, user);
        status3.ShouldBe(StatusCodes.Status200OK);
        doc3.RootElement.GetProperty("page").GetProperty("number").GetInt32().ShouldBe(3);
        doc3.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(10_000);
        doc3.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
        doc3.RootElement.GetProperty("pagingUnavailable").GetString().ShouldBe("offset_limit");
    }

    [Fact]
    public async Task PageSizeAboveMaxOffset_Page1SetsOffsetLimitAndNoNext()
    {
        var (service, options, _, _) = CreateSqlServerPipeline(sourceRows: 25_000, maxOffset: 5_000, maxAllowedRows: 10_000);
        var user = CreateUser();

        var (status1, doc1) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
        }, user);

        status1.ShouldBe(StatusCodes.Status200OK);
        doc1.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(10_000);
        doc1.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        doc1.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
        doc1.RootElement.GetProperty("pagingUnavailable").GetString().ShouldBe("offset_limit");
    }

    [Fact]
    public async Task PrimaryKeyTable_PageSizeEqualToMaxOffset_TransitionsToKeysetAfterOffset10000()
    {
        var (service, options, _, _) = CreateSqlServerPipeline(
            sourceRows: 25_000,
            maxOffset: 10_000,
            maxAllowedRows: 10_000,
            primaryKey: ["id"]);
        var user = CreateUser();

        var (status1, doc1) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlPkOrder,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
        }, user);
        status1.ShouldBe(StatusCodes.Status200OK);
        string next1 = doc1.RootElement.GetProperty("next").GetString()!;

        var (status2, doc2) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlPkOrder,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
            next = next1,
        }, user);
        status2.ShouldBe(StatusCodes.Status200OK, doc2.RootElement.GetRawText());
        doc2.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(10_000);
        string next2 = doc2.RootElement.GetProperty("next").GetString()!;

        var (status3, doc3) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlPkOrder,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
            next = next2,
        }, user);
        status3.ShouldBe(StatusCodes.Status200OK, doc3.RootElement.GetRawText());
        doc3.RootElement.GetProperty("page").GetProperty("number").GetInt32().ShouldBe(3);
        doc3.RootElement.GetProperty("page").GetProperty("offset").GetInt64().ShouldBe(20_000);
        doc3.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(5_000);
        doc3.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
        doc3.RootElement.TryGetProperty("pagingUnavailable", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Codec_OffsetAtMaxOffset_AcceptedForV1_RejectedAboveMaxOffset()
    {
        var (_, _, codec, _) = CreateSqlServerPipeline(maxOffset: 10_000);
        var user = CreateUser();
        var tenant = new TenantId("tenant-1");

        // Exact boundary: offset == MaxOffset with page.size == MaxOffset (page 2)
        string atMaxFullPage = codec.EncodeToken(SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_000, 10_000, 2, TimeSpan.FromMinutes(15));
        var decodedFull = codec.DecodeToken(atMaxFullPage, SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_000);
        decodedFull.Offset.ShouldBe(10_000);
        decodedFull.Size.ShouldBe(10_000);
        decodedFull.PageNumber.ShouldBe(2);
        decodedFull.Keyset.ShouldBeNull();

        // Exact boundary: offset == MaxOffset with smaller page.size (page 3)
        string atMaxHalfPage = codec.EncodeToken(SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_000, 5_000, 3, TimeSpan.FromMinutes(15));
        var decodedHalf = codec.DecodeToken(atMaxHalfPage, SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_000);
        decodedHalf.Offset.ShouldBe(10_000);
        decodedHalf.Size.ShouldBe(5_000);
        decodedHalf.PageNumber.ShouldBe(3);

        // One past MaxOffset must fail closed for v1 offset tokens
        string aboveMax = codec.EncodeToken(SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_001, 10_000, 2, TimeSpan.FromMinutes(15));
        Should.Throw<SqlPagingTokenInvalidException>(() =>
            codec.DecodeToken(aboveMax, SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 10_000));

        // Zero MaxOffset boundary: offset 0 accepted, offset 1 rejected
        string zeroOffset = codec.EncodeToken(SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 0, 100, 1, TimeSpan.FromMinutes(15));
        codec.DecodeToken(zeroOffset, SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 0).Offset.ShouldBe(0);

        string oneOffset = codec.EncodeToken(SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 1, 100, 1, TimeSpan.FromMinutes(15));
        Should.Throw<SqlPagingTokenInvalidException>(() =>
            codec.DecodeToken(oneOffset, SqlDateDescNullsLast, null, user, tenant, "erp", "WebSql", 0));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ForgedV1TokenAboveMaxOffset_RejectedWithSqlPagingTokenInvalid_NeverExecutesQuery()
    {
        var (service, options, codec, commands) = CreateSqlServerPipeline(sourceRows: 25_000, maxOffset: 10_000, maxAllowedRows: 10_000);
        var user = CreateUser();
        var tenant = new TenantId("tenant-1");

        string aboveMaxToken = codec.EncodeToken(
            SqlDateDescNullsLast,
            new Dictionary<string, object?>(),
            user,
            tenant,
            "erp",
            "WebSql",
            offset: 20_000,
            size: 10_000,
            pageNumber: 3,
            TimeSpan.FromMinutes(15));

        var (status, doc) = await PostWebSqlAsync(service, options, new
        {
            sql = SqlDateDescNullsLast,
            parameters = new Dictionary<string, object?>(),
            page = new { size = 10_000 },
            next = aboveMaxToken,
        }, user);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.PagingTokenInvalid);
        commands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task KeysetContinuation_BindsTokenBoundParameters_IncludingGatewayParameters()
    {
        var (service, _, _, _) = CreateSqlServerPipeline(
            sourceRows: 25,
            maxOffset: 10,
            maxAllowedRows: 10,
            primaryKey: ["id"]);
        var user = CreateUser();
        var tenant = new TenantId("tenant-1");
        var paramName = Autheris.Application.Sql.Tree.TreeFilterClauseBuilder.ParameterPrefix + "0";
        var gatewayParams = new Dictionary<string, object?> { [paramName] = "active" };

        // Page 1 (offset 0, size 10) -> v1 offset token for offset 10 (== MaxOffset)
        var page1 = await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(SqlPkOrder, Page: new SqlPageWindow(0, 10, 1))
            {
                StructuredViewRead = true,
                GatewayParameters = gatewayParams,
            },
            user,
            tenant);
        page1.Next.ShouldNotBeNullOrEmpty();

        // Page 2 (offset 10 == MaxOffset, size 10) -> v2 keyset token for offset 20 (> MaxOffset)
        var page2 = await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(SqlPkOrder, NextToken: page1.Next)
            {
                StructuredViewRead = true,
                GatewayParameters = gatewayParams,
            },
            user,
            tenant);
        page2.Page.ShouldNotBeNull();
        page2.Page!.Offset.ShouldBe(10);
        page2.Next.ShouldNotBeNullOrEmpty();

        // Page 3 (offset 20, keyset) must succeed with the same GatewayParameters...
        var page3 = await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(SqlPkOrder, NextToken: page2.Next)
            {
                StructuredViewRead = true,
                GatewayParameters = gatewayParams,
            },
            user,
            tenant);
        page3.Page.ShouldNotBeNull();
        page3.Page!.Offset.ShouldBe(20);

        // ...and fail closed with SQL_PAGING_TOKEN_INVALID if GatewayParameters change.
        await Should.ThrowAsync<SqlPagingTokenInvalidException>(async () =>
            await service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(SqlPkOrder, NextToken: page2.Next)
                {
                    StructuredViewRead = true,
                    GatewayParameters = new Dictionary<string, object?> { [paramName] = "archived" },
                },
                user,
                tenant));
    }

    private sealed class SyntheticRowsReader(int totalRows, int startId = 1) : DbDataReader
    {
        private int _index;

        public override int FieldCount => 3;
        public override bool HasRows => totalRows > 0;
        public override bool Read() => ++_index <= totalRows;
        public override Task<bool> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(Read());
        public override string GetName(int ordinal) => ordinal switch { 0 => "id", 1 => "created_at", _ => "name" };
        public override object GetValue(int ordinal) => ordinal switch
        {
            0 => startId + _index - 1,
            1 => new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(startId + _index - 1),
            _ => $"item_{startId + _index - 1}",
        };
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));
        public override int GetOrdinal(string name) => name.ToLowerInvariant() switch { "id" => 0, "created_at" => 1, _ => 2 };
        public override bool IsDBNull(int ordinal) => false;
        public override Type GetFieldType(int ordinal) => ordinal switch { 0 => typeof(int), 1 => typeof(DateTime), _ => typeof(string) };
        public override string GetDataTypeName(int ordinal) => ordinal switch { 0 => "int", 1 => "datetime2", _ => "nvarchar" };
        public override int Depth => 0;
        public override bool IsClosed => false;
        public override int RecordsAffected => -1;
        public override bool NextResult() => false;
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override bool GetBoolean(int ordinal) => false;
        public override byte GetByte(int ordinal) => 0;
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
        public override char GetChar(int ordinal) => ' ';
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
        public override DateTime GetDateTime(int ordinal) => (DateTime)GetValue(ordinal);
        public override decimal GetDecimal(int ordinal) => 0;
        public override double GetDouble(int ordinal) => 0;
        public override float GetFloat(int ordinal) => 0;
        public override Guid GetGuid(int ordinal) => Guid.Empty;
        public override short GetInt16(int ordinal) => 0;
        public override int GetInt32(int ordinal) => startId + _index - 1;
        public override long GetInt64(int ordinal) => startId + _index - 1;
        public override string GetString(int ordinal) => $"item_{startId + _index - 1}";
        public override int GetValues(object[] values)
        {
            int count = Math.Min(values.Length, FieldCount);
            for (int i = 0; i < count; i++)
            {
                values[i] = GetValue(i);
            }

            return count;
        }
    }

    private sealed class NoOpAuditWriter : IAuditWriter
    {
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class AllowAllConsentResolution : IConsentResolutionService
    {
        public TableAccessDecision ResolveAccess(
            Sid subject,
            IReadOnlySet<Sid> groups,
            IReadOnlySet<string> scopes,
            TableIdentifier table,
            IReadOnlyList<Consent> activeConsents,
            DatabaseDialect dialect = DatabaseDialect.PostgreSql,
            IReadOnlySet<Sid>? deniedGroups = null,
            IReadOnlySet<string>? deniedScopes = null) =>
            TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);
    }

    private sealed class DelegatingFactory(Func<DbConnection> open) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
            Task.FromResult(open());
    }
}
