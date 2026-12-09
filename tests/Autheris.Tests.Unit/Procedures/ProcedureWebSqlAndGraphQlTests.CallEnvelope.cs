namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class ProcedureWebSqlAndGraphQlTests
{
    private static ClaimsPrincipal PipelineUser(string sid = "S-1-5-21-1001")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new("sub", sid),
            new("tid", TestTenant.Value)
        };
        return PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")));
    }

    [Fact]
    public async Task WebSqlCall_IncompatibleOptions_RejectedFailClosed()
    {
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never execute."));

        var withOffset = JsonSerializer.Serialize(new { sql = "CALL get_orders()", page = new { size = 10, offset = 0 } });
        var (offsetStatus, _, _) = await InvokeWebSqlAsync(withOffset, fakeSql, fakeProc, catalog: null);
        offsetStatus.ShouldBe(StatusCodes.Status400BadRequest);

        var withNext = JsonSerializer.Serialize(new { sql = "CALL get_orders()", next = "opaque-token" });
        var (nextStatus, _, _) = await InvokeWebSqlAsync(withNext, fakeSql, fakeProc, catalog: null);
        nextStatus.ShouldBe(StatusCodes.Status400BadRequest);

        var withView = JsonSerializer.Serialize(new { sql = "CALL get_orders()", view = new { orderBy = new[] { new { column = "order_id" } } } });
        var (viewStatus, _, _) = await InvokeWebSqlAsync(withView, fakeSql, fakeProc, catalog: null);
        viewStatus.ShouldBe(StatusCodes.Status400BadRequest);

        var withMaterialize = JsonSerializer.Serialize(new { sql = "CALL get_orders()", materialize = true });
        var (matStatus, _, _) = await InvokeWebSqlAsync(withMaterialize, fakeSql, fakeProc, catalog: null);
        matStatus.ShouldBe(StatusCodes.Status400BadRequest);

        var withWaitTimeout = JsonSerializer.Serialize(new { sql = "CALL get_orders()" });
        var (waitStatus, _, _) = await InvokeWebSqlAsync(withWaitTimeout, fakeSql, fakeProc, catalog: null, queryString: "?wait_timeout=5s");
        waitStatus.ShouldBe(StatusCodes.Status400BadRequest);

        foreach (var badSize in new[] { 0, -1, 101 })
        {
            var badPage = JsonSerializer.Serialize(new { sql = "CALL get_orders()", page = new { size = badSize } });
            var (sizeStatus, _, _) = await InvokeWebSqlAsync(badPage, fakeSql, fakeProc, catalog: null, maxAllowedRows: 100);
            sizeStatus.ShouldBe(StatusCodes.Status400BadRequest);
        }
    }

    [Fact]
    public async Task WebSqlCall_PageSize_CapsSinglePage_EmitsPagingUnavailableProcedureWithoutNext_InObjectsAndArrays()
    {
        var def = MakeReadProcedure();
        var reg = new RegisteredProcedure(def, ProcedureState.Active, ValidResult(def), DateTimeOffset.UnixEpoch, null);
        var fakeSql = new FakeSqlExecutionService();
        var fakeCatalog = new FakeProcedureCatalog([reg]);

        var allRows = Enumerable.Range(1, 5)
            .Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>
            {
                ["order_id"] = i,
                ["amount"] = i * 10m,
                ["customer_name"] = $"Customer-{i}",
                ["is_paid"] = i % 2 == 0
            })
            .ToList();

        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: ["order_id", "amount", "customer_name", "is_paid"],
                Rows: allRows,
                RowCount: allRows.Count,
                Truncated: false,
                ElapsedMilliseconds: 4)));

        var body = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders(@p1)",
            parameters = new Dictionary<string, object?> { ["p1"] = 7 },
            page = new { size = 2 }
        });

        var (status, responseBody, headers) = await InvokeWebSqlAsync(body, fakeSql, fakeProc, fakeCatalog);

        status.ShouldBe(StatusCodes.Status200OK);
        headers["X-Autheris-Truncated"].ToString().ShouldBe("true");
        fakeProc.LastInputs!["limit"].ShouldBe(2);

        using var doc = JsonDocument.Parse(responseBody);
        var root = doc.RootElement;
        root.GetProperty("rowCount").GetInt32().ShouldBe(2);
        root.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        root.GetProperty("rows").GetArrayLength().ShouldBe(2);
        root.GetProperty("rows")[0].GetProperty("order_id").GetInt32().ShouldBe(1);
        root.GetProperty("rows")[1].GetProperty("order_id").GetInt32().ShouldBe(2);
        root.GetProperty("page").GetProperty("number").GetInt32().ShouldBe(1);
        root.GetProperty("page").GetProperty("offset").GetInt32().ShouldBe(0);
        root.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(2);
        root.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        root.TryGetProperty("next", out _).ShouldBeFalse();

        // ?format=arrays parity
        var (arrStatus, arrBody, arrHeaders) = await InvokeWebSqlAsync(body, fakeSql, fakeProc, fakeCatalog, queryString: "?format=arrays");
        arrStatus.ShouldBe(StatusCodes.Status200OK);
        arrHeaders["X-Autheris-Truncated"].ToString().ShouldBe("true");
        using var arrDoc = JsonDocument.Parse(arrBody);
        var arrRoot = arrDoc.RootElement;
        arrRoot.GetProperty("rowCount").GetInt32().ShouldBe(2);
        arrRoot.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        arrRoot.GetProperty("rows").GetArrayLength().ShouldBe(2);
        arrRoot.GetProperty("rows")[0].ValueKind.ShouldBe(JsonValueKind.Array);
        arrRoot.GetProperty("rows")[0][0].GetInt32().ShouldBe(1);
        arrRoot.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        arrRoot.TryGetProperty("next", out _).ShouldBeFalse();

        // Larger page size than rows: not truncated, still pagingUnavailable: "procedure", no next
        var largePageBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders(@p1)",
            parameters = new Dictionary<string, object?> { ["p1"] = 7 },
            page = new { size = 10 }
        });
        var (largeStatus, largeBody, largeHeaders) = await InvokeWebSqlAsync(largePageBody, fakeSql, fakeProc, fakeCatalog);
        largeStatus.ShouldBe(StatusCodes.Status200OK);
        largeHeaders.ContainsKey("X-Autheris-Truncated").ShouldBeFalse();
        using var largeDoc = JsonDocument.Parse(largeBody);
        largeDoc.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(5);
        largeDoc.RootElement.GetProperty("truncated").GetBoolean().ShouldBeFalse();
        largeDoc.RootElement.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(10);
        largeDoc.RootElement.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        largeDoc.RootElement.TryGetProperty("next", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task WebSqlCall_ColumnTypes_FollowReaderClrType_OrDeclaredOutputType()
    {
        var def = new ProcedureDefinition(
            Name: "get_typed_metrics",
            Summary: "Typed procedure outputs",
            ProcedureName: "api.usp_GetTypedMetrics",
            Mode: ProcedureMode.Read,
            DataSource: "salesdb",
            Parameters: [],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "sales.orders",
            ClearedResultColumns: ["id", "seq", "amount", "ratio", "active", "created_date", "updated_at", "event_tz", "ext_id", "label"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["id", "seq", "amount", "ratio", "active", "created_date", "updated_at", "event_tz", "ext_id", "label"])
        {
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = "int",
                ["seq"] = "bigint",
                ["amount"] = "decimal(12,2)",
                ["ratio"] = "numeric(10,4)",
                ["active"] = "bit",
                ["created_date"] = "date",
                ["updated_at"] = "datetime",
                ["event_tz"] = "datetimeoffset",
                ["ext_id"] = "uniqueidentifier",
                ["label"] = "nvarchar(100)"
            },
            ReferencedTables = ["sales.orders"]
        };

        var reg = new RegisteredProcedure(def, ProcedureState.Active, ValidResult(def), DateTimeOffset.UnixEpoch, null);
        var fakeSql = new FakeSqlExecutionService();
        var fakeCatalog = new FakeProcedureCatalog([reg]);

        // 1. Reader provides no ColumnDescriptions -> declared output types must be mapped (not varchar).
        var row = new Dictionary<string, object?>
        {
            ["id"] = 42,
            ["seq"] = 9000000001L,
            ["amount"] = 19.95m,
            ["ratio"] = 0.1250m,
            ["active"] = true,
            ["created_date"] = new DateOnly(2026, 6, 15),
            ["updated_at"] = new DateTime(2026, 6, 15, 12, 30, 0, DateTimeKind.Utc),
            ["event_tz"] = new DateTimeOffset(2026, 6, 15, 12, 30, 0, TimeSpan.Zero),
            ["ext_id"] = Guid.Parse("11111111-2222-3333-4444-555555555555"),
            ["label"] = "ok"
        };
        var fakeDeclaredOnly = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: def.DeclaredOutputs,
                Rows: [row],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 2)));

        var body = JsonSerializer.Serialize(new { sql = "CALL get_typed_metrics()" });
        var (status, responseBody, _) = await InvokeWebSqlAsync(body, fakeSql, fakeDeclaredOnly, fakeCatalog);

        status.ShouldBe(StatusCodes.Status200OK);
        using var doc = JsonDocument.Parse(responseBody);
        var typesByCol = doc.RootElement.GetProperty("columns").EnumerateArray()
            .ToDictionary(c => c.GetProperty("name").GetString()!, c => c.GetProperty("type").GetString()!);

        typesByCol["id"].ShouldBe("integer");
        typesByCol["seq"].ShouldBe("bigint");
        typesByCol["amount"].ShouldBe("decimal(12,2)");
        typesByCol["ratio"].ShouldBe("decimal(10,4)");
        typesByCol["active"].ShouldBe("boolean");
        typesByCol["created_date"].ShouldBe("date");
        typesByCol["updated_at"].ShouldBe("timestamp(3)");
        typesByCol["event_tz"].ShouldBe("timestamp(3) with time zone");
        typesByCol["ext_id"].ShouldBe("uuid");
        typesByCol["label"].ShouldBe("varchar");

        // 2. Reader provides actual CLR types via ColumnDescriptions -> reader CLR types take precedence.
        var readerDescriptions = new List<SqlResultColumn>
        {
            new("id", typeof(long), AllowDbNull: false),
            new("created_date", typeof(DateTime), DataTypeName: "date", AllowDbNull: false)
        };
        var fakeWithReader = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: ["id", "created_date"],
                Rows: [new Dictionary<string, object?> { ["id"] = 42L, ["created_date"] = new DateTime(2026, 6, 15) }],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 2,
                ColumnDescriptions: readerDescriptions)));

        var (_, readerBody, _) = await InvokeWebSqlAsync(body, fakeSql, fakeWithReader, fakeCatalog);
        using var readerDoc = JsonDocument.Parse(readerBody);
        var readerCols = readerDoc.RootElement.GetProperty("columns").EnumerateArray().ToList();
        readerCols[0].GetProperty("type").GetString().ShouldBe("bigint");
        readerCols[0].GetProperty("nullable").GetBoolean().ShouldBeFalse();
        readerCols[1].GetProperty("type").GetString().ShouldBe("date");
        readerCols[1].GetProperty("nullable").GetBoolean().ShouldBeFalse();
    }

    [Fact]
    public async Task WebSqlCall_GovernedExecution_MaskedNumericAndDateOutputs_ReportMaskedTrue_InObjectsAndArrays()
    {
        var def = new ProcedureDefinition(
            Name: "get_employee_pay",
            Summary: "Employee pay",
            ProcedureName: "api.usp_GetEmployeePay",
            Mode: ProcedureMode.Read,
            DataSource: "salesdb",
            Parameters: [new ProcedureParameter("dept_id", "int", typeof(int), IsRequired: true)],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "hr.employees",
            ClearedResultColumns: ["emp_id", "hire_date"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["emp_id", "salary", "hire_date"])
        {
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["emp_id"] = "int",
                ["salary"] = "decimal(12,2)",
                ["hire_date"] = "date"
            },
            ReferencedTables = ["hr.employees"]
        };

        var reg = new RegisteredProcedure(def, ProcedureState.Active, ValidResult(def), DateTimeOffset.UnixEpoch, null);
        var registry = new InMemoryProcedureRegistry();
        registry.Register(def);
        registry.MarkActive(def.Name, ValidResult(def));

        var tableId = new TableIdentifier("salesdb", "hr", "employees");
        var meta = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table { SourceName = "salesdb", SchemaName = "hr", TableName = "employees", IsActive = true },
            Columns =
            [
                new TableColumn { ColumnName = "emp_id" },
                new TableColumn { ColumnName = "salary" },
                new TableColumn { ColumnName = "hire_date" }
            ]
        };

        var decision = TableAccessDecision.Allowed(
            tableId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["emp_id"] = ColumnAccessLevel.Clear,
                ["salary"] = ColumnAccessLevel.Mask,
                ["hire_date"] = ColumnAccessLevel.Clear
            });

        var invoker = new StubProcedureInvoker((_, _, budget, _) =>
        {
            var rawCols = new[] { "emp_id", "salary", "hire_date" };
            var descs = new[]
            {
                new SqlResultColumn("emp_id", typeof(int), AllowDbNull: false),
                new SqlResultColumn("salary", typeof(decimal), 12, 2, "decimal", AllowDbNull: false),
                new SqlResultColumn("hire_date", typeof(DateOnly), DataTypeName: "date", AllowDbNull: false)
            };
            var all = new[]
            {
                new object?[] { 10, 85000.00m, new DateOnly(2020, 1, 15) },
                new object?[] { 11, 92000.00m, new DateOnly(2021, 5, 1) },
                new object?[] { 12, 78000.00m, new DateOnly(2022, 8, 20) }
            };
            var kept = all.Take(budget).ToList();
            return Task.FromResult(new RawProcedureResult(rawCols, kept, all.Length > budget, descs));
        });

        var service = new GovernedProcedureExecutionService(
            registry,
            invoker,
            Options.Create(new GatewayOptions()),
            new NullAuditLogRepository(),
            new StubTableMetadataRepository(meta),
            new Autheris.Tests.Common.Fakes.InMemoryConsentRepository(),
            new StubConsentResolutionService(decision),
            new RedactMaskingProvider(),
            concurrencyGate: GrantAllReadConcurrencyGate.Instance);

        var body = JsonSerializer.Serialize(new
        {
            sql = "CALL get_employee_pay(@dept)",
            parameters = new Dictionary<string, object?> { ["dept"] = 3 },
            page = new { size = 2 }
        });

        var fakeSql = new FakeSqlExecutionService();
        var fakeCatalog = new FakeProcedureCatalog([reg]);
        var user = PipelineUser();

        var (status, responseBody, headers) = await InvokeWebSqlAsync(body, fakeSql, service, fakeCatalog, user);
        status.ShouldBe(StatusCodes.Status200OK);
        headers["X-Autheris-Truncated"].ToString().ShouldBe("true");

        using var doc = JsonDocument.Parse(responseBody);
        var root = doc.RootElement;
        root.GetProperty("rowCount").GetInt32().ShouldBe(2);
        root.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        root.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        var cols = root.GetProperty("columns").EnumerateArray().ToDictionary(c => c.GetProperty("name").GetString()!);

        cols["emp_id"].GetProperty("masked").GetBoolean().ShouldBeFalse();
        cols["emp_id"].GetProperty("type").GetString().ShouldBe("integer");
        cols["salary"].GetProperty("masked").GetBoolean().ShouldBeTrue();
        cols["salary"].GetProperty("nullable").GetBoolean().ShouldBeTrue();
        cols["salary"].GetProperty("type").GetString().ShouldBe("varchar");
        cols["hire_date"].GetProperty("masked").GetBoolean().ShouldBeFalse();
        cols["hire_date"].GetProperty("type").GetString().ShouldBe("date");
        root.GetProperty("rows")[0].GetProperty("salary").GetString().ShouldBe("***");

        // ?format=arrays parity for masked flag and column metadata
        var (arrStatus, arrBody, _) = await InvokeWebSqlAsync(body, fakeSql, service, fakeCatalog, user, queryString: "?format=arrays");
        arrStatus.ShouldBe(StatusCodes.Status200OK);
        using var arrDoc = JsonDocument.Parse(arrBody);
        var arrCols = arrDoc.RootElement.GetProperty("columns").EnumerateArray().ToDictionary(c => c.GetProperty("name").GetString()!);
        arrCols["salary"].GetProperty("masked").GetBoolean().ShouldBeTrue();
        arrCols["emp_id"].GetProperty("masked").GetBoolean().ShouldBeFalse();
        arrDoc.RootElement.GetProperty("rows")[0][1].GetString().ShouldBe("***");
    }

    [Fact]
    public async Task WebSqlCall_DatasetFactsTrue_NamesProcedureProductAndRowFilterApplied()
    {
        // 1. Procedure product with catalog tags -> datasetFacts includes product id and tags.
        var productDef = MakeReadProcedure("get_orders_product") with { ProductSchema = "sales" };
        var productReg = new RegisteredProcedure(productDef, ProcedureState.Active, ValidResult(productDef), DateTimeOffset.UnixEpoch, null);
        var productRegistry = new InMemoryProcedureRegistry();
        productRegistry.Register(productDef);
        productRegistry.MarkActive(productDef.Name, ValidResult(productDef));

        var productObjectId = ProductSource.ObjectOf(TestTenant, "sales", "get_orders_product");
        var productId = Guid.NewGuid();
        var productStore = new InMemoryDataProductRepository();
        var product = new DataProduct(
            productId,
            TestTenant,
            "sales",
            "get_orders_product",
            DataProductKind.Procedure,
            "api.usp_GetOrders",
            "hash-1",
            [new TableIdentifier("api", "api", "usp_GetOrders")],
            [],
            new Sid("owner-group"),
            ProductCreatorAuthority.DataProductAdmin,
            DataProductStatus.Active,
            null,
            LoadSettings.Default,
            ProductLimits.Default,
            null,
            new Sid("owner-user"));
        await productStore.CreateProductAsync(
            product,
            new DataProductVersion(productId, 1, "hash-1", product.Definition, new Sid("owner-group"), product.Authority, DateTimeOffset.UnixEpoch));

        var productMeta = new TableMetadata
        {
            Identifier = productObjectId,
            OwnerTenantId = TestTenant.Value,
            CatalogTags = ["reviewed", "finance"],
            Table = new Table
            {
                Id = productId,
                SourceName = ProductSource.Name,
                SchemaName = productObjectId.Schema,
                TableName = productObjectId.TableName,
                IsActive = true
            }
        };

        var productDecision = TableAccessDecision.Allowed(
            productObjectId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = ColumnAccessLevel.Clear,
                ["amount"] = ColumnAccessLevel.Clear,
                ["customer_name"] = ColumnAccessLevel.Clear,
                ["is_paid"] = ColumnAccessLevel.Clear
            });

        var productInvoker = new StubProcedureInvoker((_, _, _, _) => Task.FromResult(new RawProcedureResult(
            ["order_id", "amount", "customer_name", "is_paid"],
            [new object?[] { 1, 10m, "Alice", true }],
            false)));

        var productService = new GovernedProcedureExecutionService(
            productRegistry,
            productInvoker,
            Options.Create(new GatewayOptions()),
            new NullAuditLogRepository(),
            new StubTableMetadataRepository(productMeta),
            new Autheris.Tests.Common.Fakes.InMemoryConsentRepository(),
            new StubConsentResolutionService(productDecision),
            new RedactMaskingProvider(),
            concurrencyGate: GrantAllReadConcurrencyGate.Instance,
            productRepository: productStore);

        var productVisibility = new StubCatalogVisibilityService(productMeta);
        var fakeSql = new FakeSqlExecutionService();
        var user = PipelineUser();

        var withFactsBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders_product(@cid)",
            parameters = new Dictionary<string, object?> { ["cid"] = 7 },
            datasetFacts = true
        });
        var (prodStatus, prodBody, _) = await InvokeWebSqlAsync(
            withFactsBody,
            fakeSql,
            productService,
            new FakeProcedureCatalog([productReg]),
            user,
            visibility: productVisibility);

        prodStatus.ShouldBe(StatusCodes.Status200OK);
        using (var doc = JsonDocument.Parse(prodBody))
        {
            var facts = doc.RootElement.GetProperty("datasetFacts");
            facts.GetProperty("truncated").GetBoolean().ShouldBeFalse();
            var entry = facts.GetProperty("tables")[0];
            // #1762: the fact names the product by its short name, never with the tenant schema.
            entry.GetProperty("dataset").GetString().ShouldBe(
                Autheris.Application.Catalog.CatalogObjectNames.ShortName(productObjectId).ToLowerInvariant());
            entry.GetProperty("tags").EnumerateArray().Select(t => t.GetString()).ShouldBe(["reviewed", "finance"]);
            entry.GetProperty("rowFilterApplied").GetBoolean().ShouldBeFalse();
            entry.GetProperty("rowFilters").GetArrayLength().ShouldBe(0);
        }

        // Absent or false datasetFacts must not emit datasetFacts.
        var withoutFactsBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders_product(@cid)",
            parameters = new Dictionary<string, object?> { ["cid"] = 7 },
            datasetFacts = false
        });
        var (_, noFactsBody, _) = await InvokeWebSqlAsync(
            withoutFactsBody,
            fakeSql,
            productService,
            new FakeProcedureCatalog([productReg]),
            user,
            visibility: productVisibility);
        using (var doc = JsonDocument.Parse(noFactsBody))
        {
            doc.RootElement.TryGetProperty("datasetFacts", out _).ShouldBeFalse();
        }

        // 2. Table-governed procedure with RowScopeKey + consent row filter -> rowFilterApplied: true.
        var scopedDef = MakeReadProcedure("get_orders_scoped") with { RowScopeKey = ["order_id"] };
        var scopedReg = new RegisteredProcedure(scopedDef, ProcedureState.Active, ValidResult(scopedDef), DateTimeOffset.UnixEpoch, null);
        var scopedRegistry = new InMemoryProcedureRegistry();
        scopedRegistry.Register(scopedDef);
        scopedRegistry.MarkActive(scopedDef.Name, ValidResult(scopedDef));

        var ordersId = new TableIdentifier("salesdb", "sales", "orders");
        var ordersMeta = new TableMetadata
        {
            Identifier = ordersId,
            CatalogTags = ["reviewed"],
            Table = new Table { SourceName = "salesdb", SchemaName = "sales", TableName = "orders", IsActive = true },
            Columns =
            [
                new TableColumn { ColumnName = "order_id" },
                new TableColumn { ColumnName = "amount" },
                new TableColumn { ColumnName = "customer_name" },
                new TableColumn { ColumnName = "is_paid" }
            ]
        };

        var scopedDecision = TableAccessDecision.Allowed(
            ordersId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = ColumnAccessLevel.Clear,
                ["amount"] = ColumnAccessLevel.Clear,
                ["customer_name"] = ColumnAccessLevel.Clear,
                ["is_paid"] = ColumnAccessLevel.Clear
            },
            rowFilterSql: "region = 'EU'");

        var scopedInvoker = new StubProcedureInvoker((_, _, _, _) => Task.FromResult(new RawProcedureResult(
            ["order_id", "amount", "customer_name", "is_paid"],
            [new object?[] { 101, 50m, "Alice", true }, new object?[] { 102, 75m, "Bob", false }],
            false)));

        var rowScope = new StubProcedureRowScopeResolver(new HashSet<string>([RowScopeKeys.Normalize([101])!], StringComparer.Ordinal));
        var scopedService = new GovernedProcedureExecutionService(
            scopedRegistry,
            scopedInvoker,
            Options.Create(new GatewayOptions()),
            new NullAuditLogRepository(),
            new StubTableMetadataRepository(ordersMeta),
            new Autheris.Tests.Common.Fakes.InMemoryConsentRepository(),
            new StubConsentResolutionService(scopedDecision),
            new RedactMaskingProvider(),
            rowScope: rowScope,
            concurrencyGate: GrantAllReadConcurrencyGate.Instance);

        var scopedBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders_scoped(@cid)",
            parameters = new Dictionary<string, object?> { ["cid"] = 7 },
            datasetFacts = true
        });
        var (scopedStatus, scopedResponse, _) = await InvokeWebSqlAsync(
            scopedBody,
            fakeSql,
            scopedService,
            new FakeProcedureCatalog([scopedReg]),
            user,
            visibility: new StubCatalogVisibilityService(ordersMeta));

        scopedStatus.ShouldBe(StatusCodes.Status200OK);
        using var scopedDoc = JsonDocument.Parse(scopedResponse);
        scopedDoc.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(1);
        var scopedTable = scopedDoc.RootElement.GetProperty("datasetFacts").GetProperty("tables")[0];
        scopedTable.GetProperty("dataset").GetString().ShouldBe("salesdb.sales.orders");
        scopedTable.GetProperty("tags").EnumerateArray().Select(t => t.GetString()).ShouldBe(["reviewed"]);
        scopedTable.GetProperty("rowFilterApplied").GetBoolean().ShouldBeTrue();
        scopedTable.GetProperty("rowFilters").GetArrayLength().ShouldBeGreaterThan(0);
    }

    // ---------- Hand-Rolled Fakes for Governed Procedure Envelope Tests ----------

    private sealed class StubProcedureInvoker(
        Func<ProcedureDefinition, IReadOnlyDictionary<string, object?>, int, CancellationToken, Task<RawProcedureResult>> handler)
        : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition,
            IReadOnlyDictionary<string, object?> clientValues,
            ProcedureSecurityContext security,
            int rowBudget,
            CancellationToken ct) => handler(definition, clientValues, rowBudget, ct);
    }

    private sealed class StubTableMetadataRepository(params TableMetadata[] tables) : ITableMetadataRepository
    {
        public Task<IReadOnlyList<TableMetadata>> GetAllActiveTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>(tables);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>(tables);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier identifier, IReadOnlyList<string> primaryKeyColumns, IReadOnlyList<TableIndexDefinition> indexes, IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) => Task.FromResult(tables.FirstOrDefault(t => t.Identifier.Equals(identifier)));
        public Task<TableMetadata?> GetTableMetadataByIdAsync(Guid tableId, CancellationToken ct = default) => Task.FromResult(tables.FirstOrDefault(t => t.Table.Id == tableId));
        public Task<IReadOnlyList<TableMetadata>> SearchTablesAsync(string? query, int limit = 50, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) => throw new NotSupportedException();
        public Task DeleteTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<TableMetadata>> GetTablesByDomainAsync(string domain, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([]);
        public Task<IReadOnlyList<TableMetadata>> GetTablesBySourceNameAsync(string sourceName, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([]);
        public Task<IReadOnlyList<TableMetadata>> GetTablesByIdsAsync(IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<TableMetadata>>([]);
        public Task<IReadOnlyDictionary<TableIdentifier, TableMetadata>> GetTableMetadataBatchAsync(IReadOnlyCollection<TableIdentifier> identifiers, CancellationToken ct = default) => Task.FromResult<IReadOnlyDictionary<TableIdentifier, TableMetadata>>(new Dictionary<TableIdentifier, TableMetadata>());
        public Task SetTableActiveAsync(TableIdentifier identifier, bool isActive, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Autheris.Application.Catalog.CatalogTablePage> GetTablesPageAsync(Autheris.Application.Catalog.CatalogTableQuery query, CancellationToken ct = default) => Task.FromResult(new Autheris.Application.Catalog.CatalogTablePage([], null));
        public Task<Autheris.Application.Catalog.CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => Task.FromResult(new Autheris.Application.Catalog.CatalogVersion(1, 1));
    }

    private sealed class StubConsentResolutionService(TableAccessDecision decision) : IConsentResolutionService
    {
        public TableAccessDecision ResolveAccess(
            Sid userSid,
            IReadOnlySet<Sid> subjectGroupSids,
            IReadOnlySet<string> userRoles,
            TableIdentifier table,
            IReadOnlyList<Consent> activeConsents,
            DatabaseDialect dialect = DatabaseDialect.SqlServer,
            IReadOnlySet<Sid>? allUserSids = null,
            IReadOnlySet<string>? callerScopes = null) => decision;
    }

    private sealed class RedactMaskingProvider : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => "***";
    }

    private sealed class StubProcedureRowScopeResolver(IReadOnlySet<string> allowedKeys) : IProcedureRowScopeResolver
    {
        public Task<IReadOnlySet<string>> GetAllowedKeysAsync(
            ProcedureDefinition definition,
            TableMetadata table,
            TableAccessDecision decision,
            IReadOnlyList<string> keyColumns,
            IReadOnlyList<object?[]> candidateKeys,
            ProcedureSecurityContext security,
            CancellationToken ct) => Task.FromResult(allowedKeys);
    }

    private sealed class StubCatalogVisibilityService(params TableMetadata[] visible) : ICatalogVisibilityService
    {
        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default)
        {
            var hit = visible.FirstOrDefault(t => t.Identifier.Equals(table));
            return ValueTask.FromResult<CatalogVisibleRow?>(hit is null ? null : new CatalogVisibleRow(hit, CatalogOutputShape.Full));
        }

        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
