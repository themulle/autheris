namespace Autheris.Tests.Integration;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Npgsql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>One PostgreSQL database with the fixture schema; ICU nondeterministic collations are optional.</summary>
public sealed class AstCompilerPostgreSqlFixture : IAsyncLifetime
{
    private PostgreSqlTestDatabase? _db;

    public string ConnectionString => _db?.ConnectionString ?? string.Empty;
    public bool IcuCollationAvailable { get; private set; }

    public async Task InitializeAsync()
    {
        _db = await PostgreSqlTestDatabase.CreateAsync();
        if (!_db.IsAvailable)
        {
            throw new InvalidOperationException("The PostgreSQL test database is not available (Docker missing?).");
        }

        await using var conn = new NpgsqlConnection(ConnectionString);
        await conn.OpenAsync();

        await Exec(conn, """
            CREATE EXTENSION IF NOT EXISTS pgcrypto;
            CREATE EXTENSION IF NOT EXISTS citext;
            CREATE TABLE public.orders (
                id integer PRIMARY KEY,
                tenantid citext NOT NULL,
                region text NOT NULL,
                status text NOT NULL,
                amount numeric(18,2) NOT NULL,
                email text);
            CREATE TABLE public.entitlements (id integer PRIMARY KEY, tenantid citext NOT NULL, orderid integer NOT NULL);
            INSERT INTO public.orders VALUES
                (1, 'acme',  'EU', 'open',   10.50, 'alice.smith@acme.example'),
                (2, 'acme',  'US', 'open',   20.00, 'bob.jones@acme.example'),
                (3, 'ACME',  'EU', 'open',   30.00, 'upper.case@ACME.example'),
                (4, 'ACME',  'US', 'closed', 40.00, 'upper.us@ACME.example'),
                (5, 'other', 'EU', 'open',   50.00, 'carol@other.example'),
                (6, 'acme',  'EU', 'closed', 60.00, NULL);
            CREATE TABLE public.events (id integer PRIMARY KEY, tenantid citext NOT NULL, created_at timestamp NOT NULL, amount numeric(18,2) NOT NULL);
            INSERT INTO public.events VALUES
                (1, 'acme', '2019-06-01 10:00:00', 1.50), (2, 'acme', '2024-03-15 00:00:00', 2.50), (3, 'other', '2019-01-01 00:00:00', 3.50);
            INSERT INTO public.entitlements VALUES (1, 'acme', 1), (2, 'other', 2), (3, 'acme', 6), (4, 'ACME', 3);
            CREATE TABLE public.org (id integer PRIMARY KEY, tenantid citext NOT NULL, parentid integer);
            INSERT INTO public.org VALUES (1, 'acme', NULL), (2, 'acme', 1), (3, 'acme', 1), (4, 'acme', 2), (5, 'other', NULL), (6, 'other', 5);
            CREATE SCHEMA evil;
            CREATE TABLE evil.orders (id integer PRIMARY KEY, tenantid text, region text, status text, amount numeric(18,2), email text);
            INSERT INTO evil.orders VALUES (99, 'acme', 'EU', 'decoy', 1, 'decoy@evil.example');
            """);

        try
        {
            await Exec(conn, """
                CREATE COLLATION public.ci_icu (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
                CREATE TABLE public.orders_icu (id integer PRIMARY KEY, tenantid text COLLATE public.ci_icu NOT NULL);
                INSERT INTO public.orders_icu VALUES (1, 'acme'), (2, 'ACME'), (3, 'other');
                """);
            IcuCollationAvailable = true;
        }
        catch (PostgresException)
        {
            IcuCollationAvailable = false;
        }
    }

    private static async Task Exec(NpgsqlConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task DisposeAsync()
    {
        if (_db is not null)
        {
            await _db.DisposeAsync();
        }
    }
}

/// <summary>
/// Executes the governed compiler's PostgreSQL output on a real PostgreSQL: RLS visibility, byte-exact tenant comparison
/// (citext and a non-deterministic ICU collation), search_path independence, masks (pgcrypto HMAC) and hostile values.
/// </summary>
[Collection(SerialIntegrationCollection.Name)]
public sealed class AstCompilerPostgreSqlExecutionTests : IClassFixture<AstCompilerPostgreSqlFixture>
{
    private static readonly TableIdentity Orders = new("public", "orders");
    private static readonly TableIdentity Entitlements = new("public", "entitlements");
    private static readonly TableIdentity OrdersIcu = new("public", "orders_icu");
    private static readonly TableIdentity Org = new("public", "org");

    private readonly AstCompilerPostgreSqlFixture _fx;
    private readonly FastSqlEngine _engine = new();
    private readonly PostgreSqlCompiledSqlBinder _binder = new();
    private readonly Policies _policies = new();

    public AstCompilerPostgreSqlExecutionTests(AstCompilerPostgreSqlFixture fixture)
    {
        _fx = fixture;
    }

    private static InMemoryTableCatalog Catalog() => new(new[]
    {
        new TableCatalogEntry(Orders, ImmutableArray.Create(
            new CatalogColumn("id", "integer"), new CatalogColumn("tenantid", "citext"), new CatalogColumn("region", "text"),
            new CatalogColumn("status", "text"), new CatalogColumn("amount", "numeric(18,2)"), new CatalogColumn("email", "text")),
            "tenantid", 1),
        new TableCatalogEntry(Entitlements, ImmutableArray.Create(
            new CatalogColumn("id", "integer"), new CatalogColumn("tenantid", "citext"), new CatalogColumn("orderid", "integer")),
            "tenantid", 1),
        new TableCatalogEntry(new TableIdentity("public", "events"), ImmutableArray.Create(
            new CatalogColumn("id", "integer"), new CatalogColumn("tenantid", "citext"), new CatalogColumn("created_at", "timestamp"),
            new CatalogColumn("amount", "numeric(18,2)")), "tenantid", 1),
        new TableCatalogEntry(OrdersIcu, ImmutableArray.Create(new CatalogColumn("id", "integer"), new CatalogColumn("tenantid", "text")), "tenantid", 1),
        new TableCatalogEntry(Org, ImmutableArray.Create(
            new CatalogColumn("id", "integer"), new CatalogColumn("tenantid", "citext"), new CatalogColumn("parentid", "integer")), "tenantid", 1)
    }, "public");

    private sealed class Policies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public Dictionary<TableIdentity, PolicyPredicate> Predicates { get; } = new();
        public Dictionary<(TableIdentity, string), MaskSpec> Masks { get; } = new();
        public bool ShouldApplyPolicy(TableIdentity table) => Predicates.ContainsKey(table);
        public PolicyPredicate GetPredicate(TableIdentity table) => Predicates.TryGetValue(table, out var p) ? p : PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => Masks.ContainsKey((table, column.ToLowerInvariant()));
        public MaskSpec GetMask(TableIdentity table, string column) => Masks[(table, column.ToLowerInvariant())];
    }

    private static ColumnReference Col(string name, string? qualifier = null) => new(new SqlQualifiedName(
        qualifier is null ? new[] { new SqlIdentifier(name, true) } : new[] { new SqlIdentifier(qualifier), new SqlIdentifier(name, true) }));

    private static PolicyPredicate RegionPolicy(string region) => PolicyPredicate.Create(
        new BinaryExpression(Col("region"), BinaryOperator.Equal, new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
        new Dictionary<string, PolicyValue> { ["__pol_region"] = new(region, SqlParameterType.String) });

    private CompileRequest Request(string tenant) => new()
    {
        TargetDialect = TargetSqlDialect.PostgreSql,
        AllowRecursiveCte = true,   // issue #277: the recursive CTE execution tests opt in; the default request rejects WITH RECURSIVE
        TokenGuards = SqlTokenSecurityOptions.Strict,
        Policy = new GovernancePolicy
        {
            RowFilters = _policies,
            Masks = _policies,
            Catalog = Catalog(),
            Tenant = new TenantBinding("__autheris_tenant", tenant, SqlParameterType.String)
        }
    };

    private async Task<List<object?[]>> RunAsync(string sql, string tenant, IReadOnlyDictionary<string, object?>? client = null,
        Func<NpgsqlConnection, Task>? prepare = null, bool translateDates = false, int? commandTimeoutSeconds = null, ClientNullShapes? nulls = null)
    {
        var compiled = _engine.Compile(sql.AsMemory(), Request(tenant) with { TranslateTrinoDateFunctions = translateDates, ClientNulls = nulls ?? ClientNullShapes.Empty }, CancellationToken.None);
        await using var conn = new NpgsqlConnection(_fx.ConnectionString);
        await conn.OpenAsync();
        if (prepare != null) await prepare(conn);
        await using var cmd = conn.CreateCommand();
        if (commandTimeoutSeconds is { } timeout) cmd.CommandTimeout = timeout;
        _binder.Bind(cmd, compiled, client ?? new Dictionary<string, object?>());
        var rows = new List<object?[]>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            var row = new object?[reader.FieldCount];
            for (int i = 0; i < row.Length; i++)
            {
                if (await reader.IsDBNullAsync(i)) continue;
                try
                {
                    row[i] = reader.GetValue(i);
                }
                catch (InvalidCastException)
                {
                    row[i] = reader.GetFieldValue<string>(i);   // extension types such as citext have no Npgsql mapping
                }
            }

            rows.Add(row);
        }

        return rows;
    }

    private static List<int> Ids(List<object?[]> rows) => rows.Select(r => Convert.ToInt32(r[0])).OrderBy(x => x).ToList();

    /// <summary>The ids in the order the database returned them (<see cref="Ids"/> sorts, which would hide an ORDER BY).</summary>
    private static List<int> OrderedIds(List<object?[]> rows) => rows.Select(r => Convert.ToInt32(r[0])).ToList();

    [Fact]
    public async Task Tenant_SeesOnlyItsOwnRows()
    {
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
        Ids(await RunAsync("SELECT id FROM orders", "other")).ShouldBe(new List<int> { 5 });
    }

    [Fact]
    public async Task TenantCaseCollision_IsIsolated_OnACitextColumn()
    {
        // citext compares case-insensitively: a plain equality would also return the ACME rows 3 and 4.
        await using (var conn = new NpgsqlConnection(_fx.ConnectionString))
        {
            await conn.OpenAsync();
            await using var probe = new NpgsqlCommand("SELECT count(*) FROM public.orders WHERE tenantid = 'acme'", conn);
            Convert.ToInt32(await probe.ExecuteScalarAsync()).ShouldBe(5);
        }

        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
        Ids(await RunAsync("SELECT id FROM orders", "ACME")).ShouldBe(new List<int> { 3, 4 });
    }

    [Fact]
    public async Task TenantCaseCollision_IsIsolated_OnANondeterministicIcuCollation()
    {
        if (!_fx.IcuCollationAvailable) return;   // the image has no ICU collation support
        await using (var conn = new NpgsqlConnection(_fx.ConnectionString))
        {
            await conn.OpenAsync();
            await using var probe = new NpgsqlCommand("SELECT count(*) FROM public.orders_icu WHERE tenantid = 'acme'", conn);
            Convert.ToInt32(await probe.ExecuteScalarAsync()).ShouldBe(2);
        }

        Ids(await RunAsync("SELECT id FROM orders_icu", "acme")).ShouldBe(new List<int> { 1 });
        Ids(await RunAsync("SELECT id FROM orders_icu", "ACME")).ShouldBe(new List<int> { 2 });
    }

    private static PolicyPredicate GreatestLeastPolicy(string function) => PolicyPredicate.Create(
        new BinaryExpression(
            new FunctionCallExpression(new SqlQualifiedName(function),
                new Expression[] { new FunctionCallExpression(new SqlQualifiedName("length"), new Expression[] { Col("email") }), Col("id") }),
            BinaryOperator.LessThanOrEqual, new PolicyParameterExpression("__pol_max", SqlParameterType.Int32)),
        new Dictionary<string, PolicyValue> { ["__pol_max"] = new(100, SqlParameterType.Int32) });

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSql_Greatest_NullArgument_ReturnsNull()
    {
        var rows = await RunAsync("SELECT id, greatest(length(email), id), least(length(email), id) FROM orders WHERE id IN (1, 6) ORDER BY id", "acme");
        rows.Count.ShouldBe(2);
        Convert.ToInt32(rows[0][1]).ShouldBe(24);
        Convert.ToInt32(rows[0][2]).ShouldBe(1);
        rows[1][1].ShouldBeNull();   // Trino semantics: a NULL argument yields NULL (row 6 has no email)
        rows[1][2].ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilter_GreatestWithNullArgument_ExcludesRow()
    {
        // Counter-assertion: without the policy, tenant acme sees rows 1, 2 and 6 (rows 3 and 4 belong to tenant ACME).
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });

        // Row 6 has a NULL email, so greatest(length(email), id) is NULL and NULL propagation excludes it.
        _policies.Predicates[Orders] = GreatestLeastPolicy("greatest");
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2 });
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilter_LeastWithNullArgument_ExcludesRow()
    {
        // Counter-assertion: without the policy, tenant acme sees rows 1, 2 and 6 (rows 3 and 4 belong to tenant ACME).
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });

        // Row 6 has a NULL email, so least(length(email), id) is NULL and NULL propagation excludes it.
        _policies.Predicates[Orders] = GreatestLeastPolicy("least");
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2 });
    }

    [Fact]
    public async Task ConsentFilter_IsAppliedOnTopOfTheTenant()
    {
        _policies.Predicates[Orders] = RegionPolicy("EU");
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 6 });
    }

    [Fact]
    public async Task DenyAll_ReturnsNoRows_EvenWithATautologyInTheUserQuery()
    {
        _policies.Predicates[Orders] = PolicyPredicate.DenyAll;
        (await RunAsync("SELECT id FROM orders WHERE 1 = 1 OR status = 'open'", "acme")).ShouldBeEmpty();
    }

    [Fact]
    public async Task PolicySubquery_ForeignTenantRowsNeverDecideVisibility()
    {
        var correlated = new ExistsExpression(new SelectStatement(null,
            new QuerySpecification(false,
                new SelectItem[] { new ColumnSelectItem(Col("id", "e"), null) },
                new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("public", true), new SqlIdentifier("entitlements", true) }), new SqlIdentifier("e", true)),
                new BinaryExpression(Col("orderid", "e"), BinaryOperator.Equal, new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("autheris_target"), new SqlIdentifier("id", true) }))),
                null, null), null, null));
        _policies.Predicates[Orders] = PolicyPredicate.Create(correlated, new Dictionary<string, PolicyValue>());

        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 6 });
    }

    // ---- SEC-ADG-07: search_path independence ----

    [Fact]
    public async Task SearchPathAndTempTables_CannotRedirectTheSecuredTable()
    {
        Func<NpgsqlConnection, Task> hostile = async conn =>
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                SET search_path TO evil, public;
                CREATE TEMP TABLE orders (id integer, tenantid text, region text, status text, amount numeric, email text);
                INSERT INTO pg_temp.orders VALUES (77, 'acme', 'EU', 'temp-decoy', 1, 'temp@evil.example');
                """;
            await cmd.ExecuteNonQueryAsync();
        };

        // Sanity: an unqualified reference on that connection reads the decoys.
        await using (var conn = new NpgsqlConnection(_fx.ConnectionString))
        {
            await conn.OpenAsync();
            await hostile(conn);
            await using var probe = new NpgsqlCommand("SELECT count(*) FROM orders WHERE id = 77", conn);
            Convert.ToInt32(await probe.ExecuteScalarAsync()).ShouldBe(1);
        }

        var rows = await RunAsync("SELECT id FROM orders", "acme", prepare: hostile);
        Ids(rows).ShouldBe(new List<int> { 1, 2, 6 });                  // never 99 or 77
        (await RunAsync("WITH orders AS (SELECT id FROM public.orders) SELECT id FROM orders", "other", prepare: hostile)).Select(r => Convert.ToInt32(r[0])).ShouldBe(new List<int> { 5 });
    }

    [Fact]
    public async Task UnionCteJoinSubquery_AllScopesAreSecured()
    {
        var rows = await RunAsync(
            "WITH o AS (SELECT id, status FROM orders) " +
            "SELECT o.id FROM o JOIN orders p ON p.id = o.id WHERE o.id IN (SELECT id FROM orders) " +
            "UNION ALL SELECT id FROM orders WHERE id = (SELECT max(id) FROM orders)",
            "acme");
        rows.Select(r => Convert.ToInt32(r[0])).ShouldAllBe(id => id == 1 || id == 2 || id == 6);
    }

    [Fact]
    public async Task RecursiveCte_ExecutesAndOnlyReadsTheTenantsRows()
    {
        // CR-ADG-29: the CTE name resolves to itself; the anchor reads the secured table.
        var rows = await RunAsync(
            "WITH RECURSIVE chain (id, n) AS (SELECT id, 1 FROM orders UNION ALL SELECT id, CASE WHEN n = 1 THEN 2 ELSE 3 END FROM chain WHERE n < 3) SELECT id, n FROM chain",
            "acme");
        rows.ShouldNotBeEmpty();
        rows.Select(r => Convert.ToInt32(r[0])).ShouldAllBe(id => id == 1 || id == 2 || id == 6);
        rows.Max(r => Convert.ToInt32(r[1])).ShouldBe(3);
        (rows.Count % 3).ShouldBe(0);
        await Should.ThrowAsync<System.Security.SecurityException>(() => RunAsync(
            "WITH RECURSIVE orders (id, n) AS (SELECT id, 1 FROM orders UNION ALL SELECT id, CASE WHEN n = 1 THEN 2 ELSE 3 END FROM orders WHERE n < 3) SELECT id FROM orders",
            "acme"));
    }

    // ---- issue #277: recursive CTE hierarchy walk and bounds ----

    [Fact]
    public async Task RecursiveCte_HierarchyWalk_ReturnsSameRowsAsUnsecuredQuery()
    {
        var secured = (await RunAsync("WITH RECURSIVE w(id) AS (SELECT id FROM org WHERE parentid IS NULL UNION ALL SELECT o.id FROM org o JOIN w ON o.parentid = w.id) SELECT id FROM w", "acme")).Select(r => Convert.ToInt32(r[0])).OrderBy(i => i).ToList();

        await using var conn = new NpgsqlConnection(_fx.ConnectionString);
        await conn.OpenAsync();
        await using var raw = conn.CreateCommand();
        raw.CommandText = """
            WITH RECURSIVE w(id) AS (SELECT id FROM public.org WHERE parentid IS NULL AND tenantid = 'acme'
                UNION ALL SELECT o.id FROM public.org o JOIN w ON o.parentid = w.id WHERE o.tenantid = 'acme')
            SELECT id FROM w ORDER BY id
            """;
        var unsecured = new List<int>();
        await using (var reader = await raw.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync()) unsecured.Add(reader.GetInt32(0));
        }

        secured.ShouldBe(unsecured);
        secured.ShouldBe(new List<int> { 1, 2, 3, 4 });
        (await RunAsync("WITH RECURSIVE w(id) AS (SELECT id FROM org WHERE parentid IS NULL UNION ALL SELECT o.id FROM org o JOIN w ON o.parentid = w.id) SELECT id FROM w", "other")).Select(r => Convert.ToInt32(r[0])).OrderBy(i => i).ShouldBe(new List<int> { 5, 6 });
    }

    [Fact]
    public async Task RecursiveCte_CounterToThree_ReturnsThreeRows() =>
        (await RunAsync("WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 3) SELECT n FROM t", "acme")).Select(r => Convert.ToInt32(r[0])).OrderBy(i => i).ShouldBe(new List<int> { 1, 2, 3 });

    [Fact]
    public async Task RecursiveCte_OuterAggregateOverRunaway_IsBounded()
    {
        const int TimeoutSeconds = 2;
        var clock = System.Diagnostics.Stopwatch.StartNew();

        var ex = await Should.ThrowAsync<NpgsqlException>(() => RunAsync("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c", "acme", commandTimeoutSeconds: TimeoutSeconds));

        Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex).ShouldBe(Autheris.Application.Common.DataAccessErrorKind.Timeout);
        clock.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(TimeoutSeconds + 3));
    }

    [Fact]
    public async Task WebSql_UserDivisionPredicate_DoesNotObserveRowsOutsideRowPolicy()
    {
        // Under #1038, PostgreSQL wraps policy/tenant scans in an OFFSET 0 evaluation fence so column expressions evaluate only over
        // 'acme' visible rows {1, 2, 6}, never touching 'other' row id = 5 or 'ACME' rows {3, 4}; constant hazards remain refused.
        Ids(await RunAsync("SELECT id FROM orders WHERE 1 / (id - 5) = 1", "acme")).ShouldBe(new List<int> { 6 });
        Ids(await RunAsync("SELECT id FROM orders WHERE 1 / (id - id + 1) = 1", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
        Ids(await RunAsync("SELECT id FROM orders WHERE id + 1 > 3", "acme")).ShouldBe(new List<int> { 6 });
        Ids(await RunAsync("SELECT id FROM orders WHERE sqrt(id) > 1", "acme")).ShouldBe(new List<int> { 2, 6 });

        await Should.ThrowAsync<System.Security.SecurityException>(() =>
            RunAsync("SELECT id FROM orders WHERE CASE WHEN id = 5 THEN sqrt(-1) ELSE 0 END = 0", "acme"));
    }

    [Theory]
    [InlineData("SELECT status, count(*) AS n, max(amount) AS total FROM orders GROUP BY status ORDER BY status")]
    [InlineData("SELECT id FROM orders WHERE status = 'open' AND amount > 10.5 ORDER BY id OFFSET 1 LIMIT 5")]
    [InlineData("SELECT id FROM orders ORDER BY id FETCH FIRST 2 ROWS WITH TIES")]
    [InlineData("SELECT id, max(amount) OVER (PARTITION BY status ORDER BY amount ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS rn FROM orders")]
    [InlineData("SELECT id, CASE WHEN amount > 15 THEN 'big' ELSE 'small' END AS size FROM orders")]
    [InlineData("SELECT id FROM orders WHERE email LIKE '%@acme.example' OR email IS NULL")]
    [InlineData("SELECT id, cast('x' AS varchar) AS t FROM orders")]
    [InlineData("SELECT id, amount > 15 AS flag FROM orders")]
    [InlineData("SELECT id FROM orders WHERE id BETWEEN 1 AND 6 AND status IN ('open', 'closed') AND NOT (amount < 0)")]
    [InlineData("SELECT * FROM (VALUES (1, 'a'), (2, 'b')) AS v (x, y)")]
    [InlineData("SELECT date '2024-01-15' AS d, timestamp '2024-01-15 10:30:00' AS ts, time '10:30:00' AS tm FROM orders")]
    [InlineData("SELECT substring(email FROM 1 FOR 3) AS s, upper(status) AS u, length(status) AS l FROM orders")]
    [InlineData("SELECT DISTINCT region FROM orders ORDER BY region")]
    [InlineData("SELECT id FROM orders GROUP BY id, status HAVING count(*) > 0")]
    [InlineData("SELECT id FROM orders ORDER BY amount DESC NULLS LAST, id")]
    [InlineData("SELECT count(*) FILTER (WHERE amount > 15) AS n FROM orders")]
    [InlineData("SELECT region, GROUPING(region) AS g, count(*) AS n FROM orders GROUP BY ROLLUP (region)")]
    [InlineData("SELECT o.id FROM orders o CROSS JOIN LATERAL (SELECT e.id FROM entitlements e WHERE e.orderid = o.id) l")]
    [InlineData("SELECT extract(year FROM date '2024-05-06') AS y, extract(dow FROM date '2024-05-06') AS w FROM orders")]
    [InlineData("SELECT a.id FROM orders a WHERE a.amount IS DISTINCT FROM 20.00")]
    public async Task UserQueryShapes_CompileAndExecute(string sql)
    {
        (await RunAsync(sql, "acme")).ShouldNotBeNull();
    }

    [Theory]
    [InlineData("SELECT CAST(__param_t AS regclass) FROM orders")]
    [InlineData("SELECT CAST(__param_t AS regrole) FROM orders")]
    [InlineData("SELECT __param_t::regclass FROM orders")]
    [InlineData("SELECT CAST(status AS xml) FROM orders")]
    public async Task CastToCatalogProbingType_IsRejected_BeforeExecution(string sql)
    {
        // CR-ADG-25: the compiler refuses it; nothing reaches the database.
        Should.Throw<Exception>(() => _engine.Compile(sql.AsMemory(), Request("acme"), CancellationToken.None));
        await Task.CompletedTask;
    }

    private void EventsUnderRowPolicy() =>
        _policies.Predicates[new TableIdentity("public", "events")] = PolicyPredicate.Create(
            new BinaryExpression(Col("id"), BinaryOperator.GreaterThan, new PolicyParameterExpression("__pol_min", SqlParameterType.Int32)),
            new Dictionary<string, PolicyValue> { ["__pol_min"] = new(0, SqlParameterType.Int32) });

    [Theory]
    [InlineData("2024-01-01T00:00:00Z", new[] { 2 })]
    [InlineData("2024-03-14T22:00:00+02:00", new[] { 2 })]
    [InlineData("2019-06-01T12:00:00+02:00", new[] { 1, 2 })]
    [InlineData("2019-06-01T10:00:00Z", new[] { 1, 2 })]
    [InlineData("2019-06-01", new[] { 1, 2 })]
    public async Task TimestampParam_WithZAndOffset_BindsUnderRowPolicy(string since, int[] expected)
    {
        EventsUnderRowPolicy();

        var rows = await RunAsync("SELECT id FROM events WHERE created_at >= __param_since", "acme", new Dictionary<string, object?> { ["since"] = since });

        Ids(rows).ShouldBe(expected.ToList());
    }

    [Theory]
    [InlineData("01/02/2026")]
    [InlineData("2024-1-2")]
    [InlineData(" 2024-01-01T00:00:00Z")]
    [InlineData("2024-01-01T00:00:00+0200")]
    [InlineData("2024-01-01T00:00:00+25:00")]
    public async Task TimestampParam_WrongForm_IsSqlDataError(string since)
    {
        EventsUnderRowPolicy();

        var ex = await Should.ThrowAsync<GovernedSqlException>(() =>
            RunAsync("SELECT id FROM events WHERE created_at >= __param_since", "acme", new Dictionary<string, object?> { ["since"] = since }));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.DataError);
        ex.Message.ShouldNotContain(since.Trim());
    }

    [Fact]
    public async Task OptionalFilter_WithNull_ReturnsAllTenantRows()
    {
        var rows = await RunAsync("SELECT id FROM orders WHERE (__param_r IS NULL OR region = __param_r)", "acme",
            new Dictionary<string, object?> { ["r"] = null }, nulls: ClientNullShapes.Create(["r"]));
        Ids(rows).ShouldBe(new List<int> { 1, 2, 6 });
    }

    [Fact]
    public async Task OptionalFilter_WithValue_Filters()
    {
        var rows = await RunAsync("SELECT id FROM orders WHERE (__param_r IS NULL OR region = __param_r)", "acme",
            new Dictionary<string, object?> { ["r"] = "EU" });
        Ids(rows).ShouldBe(new List<int> { 1, 6 });
    }

    [Theory]
    [InlineData("region", new[] { 1, 6, 2 })]
    [InlineData("status", new[] { 6, 1, 2 })]
    [InlineData("unknown", new[] { 1, 2, 6 })]
    [InlineData(null, new[] { 1, 2, 6 })]
    public async Task SelectableSort_OrdersByChosenKey(string? sort, int[] expected)
    {
        var rows = await RunAsync("SELECT id FROM orders ORDER BY CASE __param_sort WHEN 'region' THEN region END, CASE __param_sort WHEN 'status' THEN status END, id", "acme",
            new Dictionary<string, object?> { ["sort"] = sort }, nulls: sort is null ? ClientNullShapes.Create(["sort"]) : null);
        OrderedIds(rows).ShouldBe(expected.ToList());
    }

    [Fact]
    public async Task SelectableSort_UnderRowPolicy_OrdersOnlyPolicyRows()
    {
        // the sort runs over the rows the tenant predicate lets through; the other tenant's row 5 never appears
        const string sql = "SELECT id FROM orders ORDER BY CASE __param_sort WHEN 'region' THEN region END, CASE __param_sort WHEN 'status' THEN status END, id";
        OrderedIds(await RunAsync(sql, "acme", new Dictionary<string, object?> { ["sort"] = "status" })).ShouldBe(new List<int> { 6, 1, 2 });
        OrderedIds(await RunAsync(sql, "other", new Dictionary<string, object?> { ["sort"] = "status" })).ShouldBe(new List<int> { 5 });
    }

    [Fact]
    public async Task ClientNamedParameter_IsBoundPositionally()
    {
        Ids(await RunAsync("SELECT id FROM orders WHERE status = __param_st AND amount > __param_min", "acme",
            new Dictionary<string, object?> { ["st"] = "closed", ["min"] = 5m })).ShouldBe(new List<int> { 6 });
    }

    [Fact]
    public async Task PlanCache_RebindsTheTenant_NeverServesTheOtherTenantsRows()
    {
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
        Ids(await RunAsync("SELECT id FROM orders", "other")).ShouldBe(new List<int> { 5 });
        Ids(await RunAsync("SELECT id FROM orders", "ACME")).ShouldBe(new List<int> { 3, 4 });
        _engine.CompileCache.Stats.Hits.ShouldBe(2);
    }

    [Theory]
    [InlineData("'; DROP TABLE public.orders; --")]
    [InlineData("acme' OR '1'='1")]
    [InlineData("acme\"; DROP TABLE public.orders; --")]
    [InlineData("$$acme$$")]
    [InlineData("acme\\")]
    public async Task HostileTenantValue_IsJustAValue_NoRows_TableIntact(string hostile)
    {
        (await RunAsync("SELECT id FROM orders", hostile)).ShouldBeEmpty();
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
    }

    [Fact]
    public async Task EmbeddedNul_IsRejectedByTheBinder()
    {
        await Should.ThrowAsync<System.Security.SecurityException>(() => RunAsync("SELECT id FROM orders", "acme\u0000"));
    }

    [Theory]
    [InlineData("it's")]
    [InlineData("'; DELETE FROM public.orders; --")]
    [InlineData("%")]
    public async Task HostileUserLiteral_IsBound(string hostile)
    {
        (await RunAsync("SELECT id FROM orders WHERE status = __param_s", "acme", new Dictionary<string, object?> { ["s"] = hostile })).ShouldBeEmpty();
    }

    // ---- masks ----

    private static PolicyParameterExpression MaskParam(string name, SqlParameterType type) => new(name, type, ParameterOrigin.Mask);

    [Fact]
    public async Task Redact_MaskedEmail_IsNeverInClear()
    {
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Redact,
            new MaskArguments(Constant: MaskParam("__mask_email", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__mask_email"] = new("[REDACTED]", SqlParameterType.String) }.ToFrozenDictionary());

        (await RunAsync("SELECT id, email FROM orders", "acme")).Select(r => (string?)r[1]).ShouldAllBe(e => e == "[REDACTED]");
        // SELECT * (citext has no Npgsql mapping, so the rows are read as JSON text).
        var compiled = _engine.Compile("SELECT * FROM orders".AsMemory(), Request("acme"), CancellationToken.None);
        await using var conn = new NpgsqlConnection(_fx.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        _binder.Bind(cmd, compiled, new Dictionary<string, object?>());
        cmd.CommandText = "SELECT to_jsonb(q)::text FROM (" + compiled.Sql + ") q";
        var texts = new List<string>();
        await using (var reader = await cmd.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync()) texts.Add(reader.GetString(0));
        }

        texts.ShouldNotBeEmpty();
        texts.ShouldAllBe(t => !t.Contains("@acme.example") && t.Contains("[REDACTED]"));
    }

    [Fact]
    public async Task PartialMask_KeepsPrefixAndSuffix_AndNegativeCountsCannotExposeTheValue()
    {
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.PartialMask,
            new MaskArguments(
                KeepPrefix: MaskParam("m_p", SqlParameterType.Int32), KeepSuffix: MaskParam("m_s", SqlParameterType.Int32), MaskChar: MaskParam("m_c", SqlParameterType.String)),
            new Dictionary<string, PolicyValue>
            {
                ["m_p"] = new(2, SqlParameterType.Int32), ["m_s"] = new(4, SqlParameterType.Int32), ["m_c"] = new("*", SqlParameterType.String)
            }.ToFrozenDictionary());

        var masked = (string)(await RunAsync("SELECT id, email FROM orders WHERE id = 1", "acme")).Single()[1]!;
        masked.ShouldStartWith("al");
        masked.ShouldEndWith("mple");
        masked.ShouldContain("*");

        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.PartialMask,
            new MaskArguments(
                KeepPrefix: MaskParam("m_p", SqlParameterType.Int32), KeepSuffix: MaskParam("m_s", SqlParameterType.Int32), MaskChar: MaskParam("m_c", SqlParameterType.String)),
            new Dictionary<string, PolicyValue>
            {
                ["m_p"] = new(-3, SqlParameterType.Int32), ["m_s"] = new(-3, SqlParameterType.Int32), ["m_c"] = new("*", SqlParameterType.String)
            }.ToFrozenDictionary());
        var negative = (string)(await RunAsync("SELECT id, email FROM orders WHERE id = 1", "acme")).Single()[1]!;
        negative.ShouldNotContain("alice");
    }

    [Fact]
    public async Task Hmac_MatchesTheReferenceHmacSha256()
    {
        string key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Hmac,
            new MaskArguments(HmacKey: MaskParam("k", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["k"] = new(key, SqlParameterType.String) }.ToFrozenDictionary());

        var rows = await RunAsync("SELECT id, email FROM orders WHERE id = 1", "acme");
        string expected = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes("alice.smith@acme.example"))).ToLowerInvariant();
        ((string)rows.Single()[1]!).ShouldBe(expected);
    }

    [Fact]
    public async Task GeoJitterAndNullify_ExecuteAndNeverShowTheRawValue()
    {
        _policies.Masks[(Orders, "amount")] = new MaskSpec(MaskKind.GeoJitter, new MaskArguments(Decimals: 0), FrozenDictionary<string, PolicyValue>.Empty);
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);

        var row = (await RunAsync("SELECT id, amount, email FROM orders WHERE id = 1", "acme")).Single();
        Convert.ToDecimal(row[1]).ShouldBe(11m);
        row[2].ShouldBeNull();
    }

    [Fact]
    public async Task MaskedColumn_InWhereOrOrderBy_IsRejected()
    {
        _policies.Masks[(Orders, "email")] = new MaskSpec(MaskKind.Nullify, new MaskArguments(), FrozenDictionary<string, PolicyValue>.Empty);
        await Should.ThrowAsync<System.Security.SecurityException>(() => RunAsync("SELECT id FROM orders WHERE email = 'x'", "acme"));
        await Should.ThrowAsync<System.Security.SecurityException>(() => RunAsync("SELECT id FROM orders ORDER BY email", "acme"));
    }

    [Fact]
    public async Task BindLimitProbe_PostgreSqlAcceptsTheCapabilityTableValue()
    {
        int max = TrinoSqlEngine.Ast.Capabilities.DialectCapabilityTable.Default.Get(TargetSqlDialect.PostgreSql).MaxBindParameters;
        var sql = new StringBuilder("SELECT count(*) FROM generate_series(1, 10) AS g(x) WHERE x IN (");
        for (int i = 1; i <= max; i++)
        {
            if (i > 1) sql.Append(',');
            sql.Append('$').Append(i);
        }

        sql.Append(')');
        await using var conn = new NpgsqlConnection(_fx.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql.ToString();
        for (int i = 1; i <= max; i++) cmd.Parameters.Add(new NpgsqlParameter { Value = i });
        Convert.ToInt32(await cmd.ExecuteScalarAsync()).ShouldBe(10);
    }

    // ---- WP-X0-fix: function mappings executed against the real engine, compared with Trino semantics ----

    [Theory]
    [InlineData("date_add('day', 1, current_timestamp) > current_timestamp")]
    [InlineData("date_add('day', -1, current_timestamp) < current_timestamp")]
    [InlineData("date_add('month', 1, current_timestamp) > date_add('day', 27, current_timestamp)")]
    [InlineData("date_add('month', 1, current_timestamp) < date_add('day', 32, current_timestamp)")]
    [InlineData("date_add('hour', 2, current_timestamp) > date_add('minute', 119, current_timestamp)")]
    [InlineData("date_add('week', 1, current_timestamp) > date_add('day', 6, current_timestamp)")]
    [InlineData("date_add('week', 1, current_timestamp) < date_add('day', 8, current_timestamp)")]
    public async Task DateAdd_TranslatedAndExecuted(string predicate)
    {
        var rows = await RunAsync($"SELECT id FROM orders WHERE id = 1 AND {predicate}", "acme", translateDates: true);
        Ids(rows).ShouldBe(new List<int> { 1 });
    }

    // ---- WP-X0-fix item 5: a string literal compared with a non-text column is typed by the server, like an unknown literal ----

    [Theory]
    [InlineData("SELECT id FROM events WHERE created_at < '2020-01-01'", "1")]
    [InlineData("SELECT id FROM events WHERE created_at >= '2020-01-01 00:00:00'", "2")]
    [InlineData("SELECT id FROM events WHERE created_at IS NOT DISTINCT FROM '2024-03-15'", "2")]
    public async Task StringLiteralVsNonTextColumn_IsExecutable(string sql, string expectedIds) =>
        string.Join(',', Ids(await RunAsync(sql, "acme"))).ShouldBe(expectedIds);

    // A text literal against a numeric column is an implicit conversion that can fail on row data: refused under a tenant predicate.
    [Theory]
    [InlineData("SELECT id FROM orders WHERE id = '2'")]
    [InlineData("SELECT id FROM orders WHERE '2' = id")]
    [InlineData("SELECT id FROM orders WHERE id IN ('1', '2')")]
    [InlineData("SELECT id FROM orders WHERE id BETWEEN '1' AND '2'")]
    [InlineData("SELECT id FROM orders WHERE id <> '2'")]
    [InlineData("SELECT id FROM orders WHERE id IS NOT DISTINCT FROM '2'")]
    [InlineData("SELECT id FROM orders WHERE amount = '20.00'")]
    [InlineData("SELECT id FROM orders WHERE amount < '20'")]
    [InlineData("SELECT id FROM orders WHERE status = 'open' AND id = '1'")]
    [InlineData("SELECT id FROM orders WHERE id = 'abc'")]
    public async Task StringLiteralVsNumericColumn_IsRefusedUnderTenantPredicate(string sql) =>
        await Should.ThrowAsync<System.Security.SecurityException>(() => RunAsync(sql, "acme"));

    [Fact]
    public async Task StringLiteralVsCitextTenantColumn_KeepsTextEquality()
    {
        // The literal is compared with the citext column as text (case-sensitive), exactly as before the change.
        Ids(await RunAsync("SELECT id FROM orders WHERE tenantid = 'ACME'", "acme")).ShouldBeEmpty();
    }

    // ---- REQ-SQL-128: client lists on a real PostgreSQL (AC-128-1, AC-128-2, AC-128-8) ---------------------------------------------

    private async Task<List<object?[]>> RunListAsync(string sql, string tenant, Dictionary<string, ClientListValue> lists)
    {
        var shapes = ClientListShapes.Create(lists.ToDictionary(l => l.Key, l => l.Value.Count));
        var compiled = _engine.Compile(sql.AsMemory(), Request(tenant) with { ClientLists = shapes }, CancellationToken.None);
        await using var conn = new NpgsqlConnection(_fx.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        _binder.Bind(cmd, compiled, lists.ToDictionary(l => l.Key, l => (object?)l.Value));
        var rows = new List<object?[]>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            var row = new object[reader.FieldCount];
            reader.GetValues(row);
            rows.Add(row);
        }

        return rows;
    }

    private static ClientListValue Ints(params int[] values) => ClientListValue.Create(values.Select(v => (object)v).ToList(), SqlParameterType.Int32);

    private static ClientListValue Texts(params string[] values) => ClientListValue.Create(values.Cast<object>().ToList(), SqlParameterType.String);

    [Fact]
    public async Task ClientList_IntegerList_ReturnsOnlyTheTenantsRows_AndNotInIsItsComplement()
    {
        var ids = new Dictionary<string, ClientListValue> { ["ids"] = Ints(1, 2, 3, 5, 6) };
        Ids(await RunListAsync("SELECT id FROM orders WHERE id IN (__param_ids)", "acme", ids)).ShouldBe(new List<int> { 1, 2, 6 });
        Ids(await RunListAsync("SELECT id FROM orders WHERE id NOT IN (__param_ids)", "acme", ids)).ShouldBeEmpty();
        Ids(await RunListAsync("SELECT id FROM orders WHERE id NOT IN (__param_ids)", "acme", new() { ["ids"] = Ints(1) })).ShouldBe(new List<int> { 2, 6 });
    }

    [Fact]
    public async Task ClientList_EmptyList_IsFalse_AndNotInIsTrue()
    {
        var none = new Dictionary<string, ClientListValue> { ["ids"] = Ints() };
        Ids(await RunListAsync("SELECT id FROM orders WHERE id IN (__param_ids)", "acme", none)).ShouldBeEmpty();
        Ids(await RunListAsync("SELECT id FROM orders WHERE id NOT IN (__param_ids)", "acme", none)).ShouldBe(new List<int> { 1, 2, 6 });
    }

    [Fact]
    public async Task ClientList_HostileTextValues_AreBoundNeverExecuted()
    {
        var hostile = new Dictionary<string, ClientListValue> { ["s"] = Texts("open'; DROP TABLE orders; --", "x' OR '1'='1", "/* c */", "open") };
        Ids(await RunListAsync("SELECT id FROM orders WHERE status IN (__param_s)", "acme", hostile)).ShouldBe(new List<int> { 1, 2 });
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });
    }

    [Fact]
    public async Task ClientList_OneThousandValues_AreBound()
    {
        var many = new Dictionary<string, ClientListValue> { ["ids"] = Ints(Enumerable.Range(1, 1000).ToArray()) };
        Ids(await RunListAsync("SELECT id FROM orders WHERE id IN (__param_ids)", "acme", many)).ShouldBe(new List<int> { 1, 2, 6 });
    }
}
