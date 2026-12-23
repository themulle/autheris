namespace Autheris.Tests.Integration;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;
using Xunit.Sdk;

/// <summary>
/// WP-A7 execution contract, run on every dialect that lists DML (SQL Server, PostgreSQL and Oracle containers, in-process
/// DuckDB, the Spark/Delta proxy). The scenarios are the acceptance criteria of the track: an UPDATE or DELETE never reaches a row
/// outside the row policy (of the target or of a subquery source), an INSERT into a policy table has check-option semantics, a
/// policy-column change is rejected, masked columns stay protected, an unfiltered UPDATE or DELETE is rejected, and MERGE is refused.
/// The <c>TenantId</c> column is ordinary customer data. Every test starts from its own schema or database.
/// </summary>
public abstract class AstCompilerDmlContract
{
    protected FastSqlEngine Engine { get; } = new();

    protected Policies Policy { get; } = new();

    // ---- dialect plug-in ----

    protected abstract TargetSqlDialect Dialect { get; }

    /// <summary>False when the database is missing (an early return locally, a failure on CI). May throw <see cref="SparkSkipException"/> to report a skip with a reason.</summary>
    protected abstract bool Available();

    protected abstract InMemoryTableCatalog Catalog();
    protected abstract TableIdentity OrdersId { get; }
    protected abstract TableIdentity EntitlementsId { get; }

    /// <summary>The catalog spelling of a logical name (Id, TenantId, Region, Status, Amount, Email, OrderId).</summary>
    protected abstract string Canon(string logical);

    protected abstract string Quote(string identifier);

    /// <summary>How a test reads a column back (a provider may need a cast, for example PostgreSQL citext).</summary>
    protected virtual string ReadExpr(string logical) => Quote(Canon(logical));

    /// <summary>A reference to the logical table in a statement the test sends to the database directly.</summary>
    protected abstract string RawTable(string logical);

    /// <summary>A reference to the logical table in the user SQL (unquoted, schema-qualified).</summary>
    protected abstract string UserTable(string logical);

    protected abstract Task<int> ExecuteAsync(CompiledSql compiled);

    /// <summary>
    /// The row-count contract of CR-ADG-35 (the runtime executors adopt it at X1): run the statement in a transaction, compare the
    /// affected count with <c>ExpectedAffectedRows</c> and roll back on any difference with a typed error.
    /// </summary>
    protected abstract Task<int> ExecuteInTransactionAsync(CompiledSql compiled);

    /// <summary>
    /// The shared transaction harness for the ADO.NET dialects: the engine's checked executor (CR-ADG-43), the only path that may
    /// run a statement with a row-count check.
    /// </summary>
    protected static async Task<int> RunCheckedAsync(DbConnection connection, bool ownsConnection, CompiledSql compiled,
        System.Data.IsolationLevel isolation = System.Data.IsolationLevel.ReadCommitted)
    {
        try
        {
            return await CompiledSqlBinders.CheckedExecutorFor(compiled.Dialect).ExecuteAsync(connection, compiled, new Dictionary<string, object?>(), isolation);
        }
        finally
        {
            if (ownsConnection) await connection.DisposeAsync();
        }
    }

    /// <summary>X0k: a fresh open connection for the session-transaction scenarios; null (the default) skips them for the dialect.</summary>
    protected virtual Task<DbConnection?> OpenSessionConnectionAsync() => Task.FromResult<DbConnection?>(null);

    [Fact]
    public async Task ExecuteInTransaction_UsesCallerTransaction_NoNestedBegin()
    {
        if (!Available()) return;
        await using var connection = await OpenSessionConnectionAsync();
        if (connection is null) return;
        var sessionSql = $"UPDATE {O} SET status = 'sess' WHERE id > 0";
        var compiled = Engine.Compile(sessionSql.AsMemory(), Request(sessionSql), default);
        await using (var transaction = await connection.BeginTransactionAsync())   // the session transaction; a second Begin would fail
        {
            int affected = await CompiledSqlBinders.CheckedExecutorFor(Dialect)
                .ExecuteInTransactionAsync(transaction, compiled, new Dictionary<string, object?>(), new CheckedDmlLimits(30, 0));
            affected.ShouldBe(6);
        }

        Convert.ToInt32((await QueryAsync($"SELECT count(*) FROM {RawTable("Orders")} WHERE {ReadExpr("Status")} = 'sess'"))[0][0]).ShouldBe(6);
    }

    [Fact]
    public async Task ExecuteInTransaction_MaxAffectedRowsExceeded_RollsBack()
    {
        if (!Available()) return;
        await using var connection = await OpenSessionConnectionAsync();
        if (connection is null) return;
        var sessionSql = $"UPDATE {O} SET status = 'sess' WHERE id > 0";
        var compiled = Engine.Compile(sessionSql.AsMemory(), Request(sessionSql), default);
        await using (var transaction = await connection.BeginTransactionAsync())
        {
            await Should.ThrowAsync<DmlAffectedRowsLimitException>(() => CompiledSqlBinders.CheckedExecutorFor(Dialect)
                .ExecuteInTransactionAsync(transaction, compiled, new Dictionary<string, object?>(), new CheckedDmlLimits(30, 2)));
        }

        Convert.ToInt32((await QueryAsync($"SELECT count(*) FROM {RawTable("Orders")} WHERE {ReadExpr("Status")} = 'sess'"))[0][0]).ShouldBe(0);
    }

    protected abstract Task<List<object?[]>> QueryAsync(string sql);

    protected virtual bool AllowExperimental => false;

    /// <summary>MERGE ... WHEN MATCHED THEN DELETE (Oracle only deletes rows it updated).</summary>
    protected virtual bool SupportsMergeDelete => true;

    protected virtual bool SupportsMerge => true;

    protected virtual bool HasUniqueKey => true;

    /// <summary>False where the column stores the value as written (SQLite): decimal rounding and date truncation cannot cross a policy boundary.</summary>
    protected virtual bool StorageAltersValues => true;

    /// <summary>False where the engine refuses a subquery in the WHERE of UPDATE or DELETE (open-source Delta: DELTA_UNSUPPORTED_SUBQUERY).</summary>
    protected virtual bool SupportsSubqueryInDmlWhere => true;

    /// <summary>False where the engine returns no row count for INSERT (Delta returns an empty result).</summary>
    protected virtual bool ReportsInsertCount => true;

    // ---- data ----

    protected static readonly (int Id, string Tenant, string Region, string Status, decimal Amount, string? Email)[] OrderRows =
    {
        (1, "acme", "EU", "open", 10.50m, "alice.smith@acme.example"),
        (2, "acme", "US", "open", 20.00m, "bob.jones@acme.example"),
        (3, "ACME", "EU", "open", 30.00m, "upper.case@ACME.example"),
        (4, "ACME", "US", "closed", 40.00m, "upper.us@ACME.example"),
        (5, "other", "EU", "open", 50.00m, "carol@other.example"),
        (6, "acme", "EU", "closed", 60.00m, null)
    };

    protected static readonly (int Id, string Tenant, int OrderId)[] EntitlementRows =
    {
        (1, "acme", 1), (2, "other", 2), (3, "acme", 6), (4, "ACME", 3)
    };

    /// <summary>One single-row INSERT per seed row, with inline literals (the fixture data, not governed SQL).</summary>
    protected IEnumerable<string> SeedStatements()
    {
        string orderColumns = string.Join(", ", new[] { "Id", "TenantId", "Region", "Status", "Amount", "Email" }.Select(c => Quote(Canon(c))));
        foreach (var r in OrderRows)
        {
            string email = r.Email is null ? "NULL" : $"'{r.Email}'";
            yield return $"INSERT INTO {RawTable("Orders")} ({orderColumns}) VALUES ({r.Id}, '{r.Tenant}', '{r.Region}', '{r.Status}', {r.Amount.ToString(CultureInfo.InvariantCulture)}, {email})";
        }

        string entColumns = string.Join(", ", new[] { "Id", "TenantId", "OrderId" }.Select(c => Quote(Canon(c))));
        foreach (var r in EntitlementRows)
        {
            yield return $"INSERT INTO {RawTable("Entitlements")} ({entColumns}) VALUES ({r.Id}, '{r.Tenant}', {r.OrderId})";
        }
    }

    // ---- helpers ----

    protected sealed class Policies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public Dictionary<TableIdentity, PolicyPredicate> Predicates { get; } = new();
        public Dictionary<(TableIdentity, string), MaskSpec> Masks { get; } = new();
        public bool ShouldApplyPolicy(TableIdentity table) => Predicates.ContainsKey(table);
        public PolicyPredicate GetPredicate(TableIdentity table) => Predicates.TryGetValue(table, out var p) ? p : PolicyPredicate.DenyAll;
        public bool HasMask(TableIdentity table, string column) => Masks.ContainsKey((table, column.ToLowerInvariant()));
        public MaskSpec GetMask(TableIdentity table, string column) => Masks[(table, column.ToLowerInvariant())];
    }

    protected string O => UserTable("Orders");

    protected string E => UserTable("Entitlements");

    protected void RegionEuPolicy() => ColumnEqualsPolicy("Region", "EU");

    /// <summary>A plain row policy on Orders: the column <paramref name="logical"/> equals the bound <paramref name="value"/>.</summary>
    protected void ColumnEqualsPolicy(string logical, string value) => Policy.Predicates[OrdersId] = PolicyPredicate.Create(
        new BinaryExpression(
            new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier(Canon(logical), true) })),
            BinaryOperator.Equal, new PolicyParameterExpression("__pol_value", SqlParameterType.String)),
        new Dictionary<string, PolicyValue> { ["__pol_value"] = new(value, SqlParameterType.String) });

    /// <summary>A row policy on Entitlements: only entitlements 1 and 3 (orders 1 and 6) are visible to the caller.</summary>
    protected void EntitlementsPolicy() => Policy.Predicates[EntitlementsId] = PolicyPredicate.Create(
        new InListExpression(
            new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier(Canon("Id"), true) })),
            new Expression[] { new PolicyParameterExpression("__pol_ent_a", SqlParameterType.Int32), new PolicyParameterExpression("__pol_ent_b", SqlParameterType.Int32) },
            false),
        new Dictionary<string, PolicyValue> { ["__pol_ent_a"] = new(1, SqlParameterType.Int32), ["__pol_ent_b"] = new(3, SqlParameterType.Int32) });

    protected void MaskEmail() => Policy.Masks[(OrdersId, "email")] = new MaskSpec(
        MaskKind.Redact,
        new MaskArguments(Constant: new PolicyParameterExpression("__mask_email", SqlParameterType.String, ParameterOrigin.Mask)),
        new Dictionary<string, PolicyValue> { ["__mask_email"] = new("[REDACTED]", SqlParameterType.String) }.ToFrozenDictionary());

    /// <summary>
    /// The compile request of <paramref name="sql"/>. The engine denies every DML statement without a write permit, so the policy carries
    /// the test-only default permit (<see cref="TestWritePermits"/>): every unmasked column of the statement target is writable, no column
    /// is write-protected. <paramref name="sql"/> is required so that no caller can compile DML without choosing its permit.
    /// </summary>
    protected CompileRequest Request(string sql, IEnumerable<string>? alsoWritable = null)
    {
        var request = BaseRequest();
        return request with { Policy = request.Policy with { Write = TestWritePermits.For(sql, request.Policy, alsoWritable) } };
    }

    private CompileRequest BaseRequest() => new()
    {
        TargetDialect = Dialect,
        AllowExperimentalDialect = AllowExperimental,
        TokenGuards = SqlTokenSecurityOptions.Strict,
        Statements = StatementPermissions.Insert | StatementPermissions.Update | StatementPermissions.Delete | StatementPermissions.Merge,
        Policy = new GovernancePolicy
        {
            RowFilters = Policy,
            Masks = Policy,
            Catalog = Catalog()
        }
    };

    /// <summary>Compiles through the governed path and executes; returns the affected row count.</summary>
    protected async Task<int> ExecAsync(string sql)
    {
        var compiled = Engine.Compile(sql.AsMemory(), Request(sql), CancellationToken.None);
        return await ExecuteAsync(compiled);
    }

    /// <summary>Compiles through the governed path and executes with the row-count check (CR-ADG-35).</summary>
    protected async Task<int> ExecCheckedAsync(string sql)
    {
        var compiled = Engine.Compile(sql.AsMemory(), Request(sql), CancellationToken.None);
        compiled.RequiresRowCountCheck.ShouldBeTrue();
        return await ExecuteInTransactionAsync(compiled);
    }

    /// <summary>Runs an INSERT and checks the reported row count where the engine reports one.</summary>
    protected async Task InsertedAsync(string sql, int expected)
    {
        int affected = await ExecAsync(sql);
        if (ReportsInsertCount) affected.ShouldBe(expected);
    }

    protected async Task<List<(int Id, string Status)>> OrdersAsync() =>
        (await QueryAsync($"SELECT {ReadExpr("Id")}, {ReadExpr("Status")} FROM {RawTable("Orders")} ORDER BY {Quote(Canon("Id"))}"))
        .Select(r => (Convert.ToInt32(r[0], CultureInfo.InvariantCulture), (string)r[1]!)).ToList();

    protected async Task<string> SnapshotAsync()
    {
        var columns = string.Join(", ", new[] { "Id", "TenantId", "Region", "Status", "Amount", "Email" }.Select(ReadExpr));
        return string.Join("|", (await QueryAsync($"SELECT {columns} FROM {RawTable("Orders")} ORDER BY {Quote(Canon("Id"))}"))
            .Select(r => string.Join(",", r.Select(v => v is IFormattable f ? f.ToString(null, CultureInfo.InvariantCulture) : v?.ToString()))));
    }

    /// <summary>The compile or the execution is refused (a security rejection before the database, or a database error).</summary>
    protected static Task RejectedAsync(Func<Task> action) => Should.ThrowAsync<Exception>(action);

    protected static Task SecurityRejectedAsync(Func<Task> action) => Should.ThrowAsync<SecurityException>(action);

    // ---- UPDATE ----

    [DmlFact]
    public async Task Update_OfARowOutsideTheRowPolicyById_ChangesNothing()
    {
        if (!Available()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        (await ExecAsync($"UPDATE {O} SET status = 'hijacked' WHERE id = 2")).ShouldBe(0);   // order 2 is US
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Update_WithAnOrTautology_StillOnlyAffectsRowsInsideTheRowPolicy()
    {
        if (!Available()) return;
        RegionEuPolicy();
        (await ExecAsync($"UPDATE {O} SET status = 'x' WHERE id = 2 OR status = 'open' OR status = 'closed'")).ShouldBe(4);   // 1, 3, 5, 6 (EU)
        var rows = await OrdersAsync();
        rows.Single(r => r.Id == 2).Status.ShouldBe("open");     // US
        rows.Single(r => r.Id == 4).Status.ShouldBe("closed");   // US
    }

    [DmlFact]
    public async Task Update_RowPolicy_IsAndedOntoTheUserFilter()
    {
        if (!Available()) return;
        RegionEuPolicy();
        (await ExecAsync($"UPDATE {O} SET status = 'eu' WHERE id < 6")).ShouldBe(3);   // 1, 3 and 5 (EU and below 6), not 2 or 4 (US) nor 6
        (await OrdersAsync()).Where(r => r.Status == "eu").Select(r => r.Id).ShouldBe(new[] { 1, 3, 5 });
    }

    [DmlFact]
    public async Task Update_PolicyColumnAssignment_AndMaskedColumn_AreRejected_NothingChanges()
    {
        if (!Available()) return;
        RegionEuPolicy();
        MaskEmail();
        var before = await SnapshotAsync();
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET region = 'US' WHERE id = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET email = 'x' WHERE id = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = email WHERE id = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE email LIKE 'alice%'"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Update_Unfiltered_IsRejected_NothingChanges()
    {
        if (!Available()) return;
        var before = await SnapshotAsync();
        await Should.ThrowAsync<UnfilteredDmlException>(() => ExecAsync($"UPDATE {O} SET status = 'x'"));
        await Should.ThrowAsync<UnfilteredDmlException>(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE 1 = 1"));
        await Should.ThrowAsync<UnfilteredDmlException>(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE id = 1 OR 1 = 1"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Update_SubqueryInWhere_NeverSeesRowsOutsideTheSourceRowPolicy()
    {
        if (!Available()) return;
        EntitlementsPolicy();
        if (!SupportsSubqueryInDmlWhere)
        {
            // the compiler refuses the statement with a typed error (CR-ADG-39), before the backend; nothing is written
            var before = await SnapshotAsync();
            await Should.ThrowAsync<SqlCompileNotSupportedException>(() => ExecAsync($"UPDATE {O} SET status = 'viaSub' WHERE id IN (SELECT orderid FROM {E})"));
            (await SnapshotAsync()).ShouldBe(before);
            return;
        }

        // entitlements 2 and 4 (orders 2 and 3) are outside the Entitlements row policy: the subquery must not see them
        (await ExecAsync($"UPDATE {O} SET status = 'viaSub' WHERE id IN (SELECT orderid FROM {E})")).ShouldBe(2);   // orders 1 and 6
        (await OrdersAsync()).Where(r => r.Status == "viaSub").Select(r => r.Id).ShouldBe(new[] { 1, 6 });
    }

    // ---- DELETE ----

    [DmlFact]
    public async Task Delete_AffectsOnlyRowsInsideTheRowPolicy()
    {
        if (!Available()) return;
        RegionEuPolicy();
        (await ExecAsync($"DELETE FROM {O} WHERE id > 0")).ShouldBe(4);   // 1, 3, 5, 6 (EU)
        (await OrdersAsync()).Select(r => r.Id).ShouldBe(new[] { 2, 4 });
        (await ExecAsync($"DELETE FROM {O} WHERE id = 2")).ShouldBe(0);   // US
        (await OrdersAsync()).Select(r => r.Id).ShouldBe(new[] { 2, 4 });
    }

    [DmlFact]
    public async Task Delete_PolicyAndSubquery_AreApplied_UnfilteredIsRejected()
    {
        if (!Available()) return;
        RegionEuPolicy();
        if (SupportsSubqueryInDmlWhere)
        {
            (await ExecAsync($"DELETE FROM {O} WHERE id IN (SELECT orderid FROM {E})")).ShouldBe(3);   // 1, 3 and 6 (EU); 2 is US
        }
        else
        {
            (await ExecAsync($"DELETE FROM {O} WHERE id > 5")).ShouldBe(1);   // only order 6 is above 5 (and EU)
        }

        var before = await SnapshotAsync();
        await Should.ThrowAsync<UnfilteredDmlException>(() => ExecAsync($"DELETE FROM {O}"));
        await Should.ThrowAsync<UnfilteredDmlException>(() => ExecAsync($"DELETE FROM {O} WHERE 1 = 1"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Delete_DenyAllPolicy_DeletesNothing()
    {
        if (!Available()) return;
        Policy.Predicates[OrdersId] = PolicyPredicate.DenyAll;
        var before = await SnapshotAsync();
        (await ExecAsync($"DELETE FROM {O} WHERE id > 0 OR status = 'open'")).ShouldBe(0);
        (await SnapshotAsync()).ShouldBe(before);
    }

    // ---- INSERT ----

    [DmlFact]
    public async Task WebSql_UserDivisionPredicate_DoesNotObserveRowsOutsideRowPolicy()
    {
        if (!Available()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();

        // The expression could raise on a row outside the row policy; it is refused before any row is read or changed.
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE 1 / (id - id + 1) = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"DELETE FROM {O} WHERE 1 / (id - id + 1) = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE id + 1 > 3"));

        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    [Trait("Category", "Security")]
    public async Task Dml_WithAnExpressionThatRaisesOnlyForSomeRows_IsRejected_ButTheValidFormsRun()
    {
        if (!Available()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();

        // A LIKE pattern that ends in its escape character, and a substring bound outside the 32-bit range, would raise only for the rows that reach them.
        await SecurityRejectedAsync(() => ExecAsync($"DELETE FROM {O} WHERE id = 2 AND status LIKE 'ope!' ESCAPE '!'"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE id = 2 AND substring(status FROM 5000000000 FOR 1) = 'a'"));
        await SecurityRejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' WHERE id = 2 AND substring(status FROM 1 FOR 5000000000) = 'a'"));
        (await SnapshotAsync()).ShouldBe(before);

        (await ExecAsync($"UPDATE {O} SET status = 'x' WHERE id = 1 AND status LIKE 'op%' ESCAPE '!' AND substring(status FROM 1 FOR 2) = 'op'")).ShouldBe(1);
        (await ExecAsync($"UPDATE {O} SET status = 'y' WHERE id = 1 AND status LIKE 'x!%' ESCAPE '!'")).ShouldBe(0);
        (await OrdersAsync()).Single(r => r.Id == 1).Status.ShouldBe("x");
    }

    [DmlFact]
    public async Task InsertSelect_CopiesOnlySourceRowsInsideTheSourceRowPolicy()
    {
        if (!Available()) return;
        EntitlementsPolicy();
        await InsertedAsync(
            $"INSERT INTO {O} (id, tenantid, region, status, amount) SELECT CASE WHEN id = 1 THEN 101 ELSE 103 END, 'acme', 'EU', 'copied', 1 FROM {E}", 2);   // entitlements 1 and 3
        (await OrdersAsync()).Where(r => r.Status == "copied").Select(r => r.Id).ShouldBe(new[] { 101, 103 });
    }

    [DmlFact]
    public async Task InsertSelect_Wildcard_IsRejected()
    {
        if (!Available()) return;
        var before = await SnapshotAsync();
        await SecurityRejectedAsync(() => ExecAsync($"INSERT INTO {O} (id, tenantid) SELECT * FROM {O}"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task InsertSelect_MaskedSourceColumn_InsertsTheMaskedValueOnly()
    {
        if (!Available()) return;
        MaskEmail();
        // reading a masked column as the source of a written (unmasked) column yields the mask, never the clear text
        await InsertedAsync(
            $"INSERT INTO {O} (id, tenantid, region, status, amount) SELECT 301, 'acme', 'EU', email, 1 FROM {O} WHERE id = 1", 1);
        (await OrdersAsync()).Single(r => r.Id == 301).Status.ShouldBe("[REDACTED]");
        await SecurityRejectedAsync(() => ExecAsync($"INSERT INTO {O} (id, tenantid, region, status, amount, email) VALUES (400, 'acme', 'EU', 'x', 1, 'w@x.y')"));
    }

    // CR-ADG-35: INSERT into a table with an admin row policy has check-option semantics (Delta reports no count and stays rejected).
    private const string PolicyColumns = "(id, tenantid, region, status, amount)";

    /// <summary>
    /// CR-ADG-46: on a dialect without an INSERT row count (Delta) every check-option scenario asserts the typed rejection
    /// (<see cref="SqlCompileNotSupportedException"/>, "needs an affected row count") instead of passing vacuously. Returns true when it did.
    /// </summary>
    private async Task<bool> AssertCheckOptionRejectedWhereNoRowCountAsync()
    {
        if (ReportsInsertCount) return false;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        var ex = await Should.ThrowAsync<SqlCompileNotSupportedException>(() =>
            ExecAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'US', 'new', 1)"));
        ex.Reason.ShouldBe(SqlCompileNotSupportedReason.Construct);
        ex.Message.ShouldContain("needs an affected row count");
        (await SnapshotAsync()).ShouldBe(before);
        return true;
    }

    [DmlFact]
    public async Task Insert_IntoAPolicyTable_ThatSatisfiesThePolicy_IsWritten()
    {
        if (!Available()) return;
        RegionEuPolicy();
        if (!ReportsInsertCount)
        {
            var ex = await Should.ThrowAsync<SqlCompileNotSupportedException>(() => ExecAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1)"));
            ex.Reason.ShouldBe(SqlCompileNotSupportedReason.Construct);
            return;
        }

        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1), (11, 'acme', 'EU', 'new', 2)")).ShouldBe(2);
        (await OrdersAsync()).Where(r => r.Id >= 10).Select(r => r.Id).ShouldBe(new[] { 10, 11 });
    }

    [DmlFact]
    public async Task Insert_IntoAPolicyTable_ThatViolatesThePolicy_IsRolledBack_NothingIsWritten()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        var ex = await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'US', 'new', 1)"));
        ex.Code.ShouldBe("DML_CHECK_OPTION_VIOLATION");
        ex.ToString().ShouldNotContain("US");
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Insert_CheckOptionStatement_CannotBeBoundOrRunOutsideTheCheckedExecutor()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        var checkedInsert = $"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'US', 'new', 1)";
        var compiled = Engine.Compile(checkedInsert.AsMemory(), Request(checkedInsert), CancellationToken.None);
        compiled.RequiresRowCountCheck.ShouldBeTrue();
        // the plain path (bind + execute) would silently filter the violating row out and report success: it fails closed instead
        var ex = await Should.ThrowAsync<CheckedExecutionRequiredException>(() => ExecuteAsync(compiled));
        ex.Code.ShouldBe("DML_CHECKED_EXECUTION_REQUIRED");
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Insert_MultiRow_WithOneViolatingRow_RollsBackAllRows()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync(
            $"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1), (11, 'acme', 'US', 'new', 2), (12, 'acme', 'EU', 'new', 3)"));
        (await SnapshotAsync()).ShouldBe(before);   // the two passing rows are not left behind
        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1)")).ShouldBe(1);   // key 10 is still free
    }

    // ---- CR-ADG-42: the check runs on the stored value (cast to the column type), strings are compared byte-exact ----

    private ColumnReference PolicyColumn(string logical) => new(new SqlQualifiedName(new[] { new SqlIdentifier(Canon(logical), true) }));

    protected void AmountBelowPolicy() => Policy.Predicates[OrdersId] = PolicyPredicate.Create(
        new BinaryExpression(PolicyColumn("Amount"), BinaryOperator.LessThan, new PolicyParameterExpression("__pol_amount", SqlParameterType.Decimal)),
        new Dictionary<string, PolicyValue> { ["__pol_amount"] = new(100m, SqlParameterType.Decimal) });

    protected void DueAfterPolicy() => Policy.Predicates[OrdersId] = PolicyPredicate.Create(
        new BinaryExpression(PolicyColumn("Due"), BinaryOperator.GreaterThan, new PolicyParameterExpression("__pol_due", SqlParameterType.Date)),
        new Dictionary<string, PolicyValue> { ["__pol_due"] = new(new DateTime(2026, 1, 1), SqlParameterType.Date) });

    [DmlFact]
    public async Task Insert_DecimalRoundingAcrossThePolicyBoundary_IsRolledBack_AndTheRoundedInRangeValueIsWritten()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        AmountBelowPolicy();
        var before = await SnapshotAsync();
        if (!StorageAltersValues)
        {
            // the column stores 99.999 as written, so the value really is below the policy limit
            (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 99.999)")).ShouldBe(1);
            await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (11, 'acme', 'EU', 'new', 100.5)"));
            return;
        }

        // 99.999 passes "Amount < 100" as a bound value but the column (scale 2) stores 100.00: the check sees the stored value
        var ex = await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 99.999)"));
        ex.Code.ShouldBe("DML_CHECK_OPTION_VIOLATION");
        (await SnapshotAsync()).ShouldBe(before);

        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 99.99)")).ShouldBe(1);
        var stored = await QueryAsync($"SELECT {ReadExpr("Amount")} FROM {RawTable("Orders")} WHERE {Quote(Canon("Id"))} = 10");
        Convert.ToDecimal(stored.Single()[0], CultureInfo.InvariantCulture).ShouldBe(99.99m);
        // a rounding that stays inside the policy (99.994 -> 99.99) is accepted: the stored value satisfies it
        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (11, 'acme', 'EU', 'new', 99.994)")).ShouldBe(1);
    }

    [DmlFact]
    public async Task Insert_DateTruncationAcrossThePolicyBoundary_IsRolledBack_AndAnInRangeDateIsWritten()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        DueAfterPolicy();
        const string columns = "(id, tenantid, region, status, amount, due)";
        var before = await SnapshotAsync();
        if (!StorageAltersValues)
        {
            // SQLite keeps ISO text, so a date column is a string column for the check: a range policy on it is rejected fail closed
            await Should.ThrowAsync<SqlCompileNotSupportedException>(() => ExecCheckedAsync(
                $"INSERT INTO {O} {columns} VALUES (10, 'acme', 'EU', 'new', 1, TIMESTAMP '2026-01-01 00:00:00.500')"));
            (await SnapshotAsync()).ShouldBe(before);
            return;
        }

        // 2026-01-01 00:00:00.5 is "after 2026-01-01" as a timestamp, but the date column stores 2026-01-01
        await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync(
            $"INSERT INTO {O} {columns} VALUES (10, 'acme', 'EU', 'new', 1, TIMESTAMP '2026-01-01 00:00:00.500')"));
        (await SnapshotAsync()).ShouldBe(before);

        (await ExecCheckedAsync($"INSERT INTO {O} {columns} VALUES (10, 'acme', 'EU', 'new', 1, TIMESTAMP '2026-01-02 10:30:00')")).ShouldBe(1);
    }

    [DmlFact]
    public async Task Insert_ValueLongerThanTheColumn_NeverMatchesThePolicyByItsTruncatedPrefix()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        // 'EU' plus 30 characters: the dialects that truncate (SQL Server, PostgreSQL varchar) see the value they store; the others
        // fail on the length. Either way nothing is written and the policy value is not matched by a prefix.
        await Should.ThrowAsync<Exception>(() => ExecCheckedAsync(
            $"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EUxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'new', 1)"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Insert_CaseVariantOfThePolicyValue_IsRejected_OnACaseSensitiveColumn()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();   // Region = 'EU'; the Region column is case-sensitive on every engine here (SQL Server: an explicit _CS_ collation)
        var before = await SnapshotAsync();
        // a case-insensitive check would accept 'eu' and the case-sensitive column would store it, a value a reader with Region = 'eu' sees
        var ex = await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'eu', 'new', 1)"));
        ex.Code.ShouldBe("DML_CHECK_OPTION_VIOLATION");
        (await SnapshotAsync()).ShouldBe(before);
        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1)")).ShouldBe(1);
    }

    [DmlFact]
    public async Task Insert_StringInPolicy_AcceptsEachListedValue_AndRejectsTheRest()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        Policy.Predicates[OrdersId] = PolicyPredicate.Create(
            new InListExpression(PolicyColumn("Region"), new Expression[] { new PolicyParameterExpression("__pol_a", SqlParameterType.String), new PolicyParameterExpression("__pol_b", SqlParameterType.String) }, false),
            new Dictionary<string, PolicyValue> { ["__pol_a"] = new("EU", SqlParameterType.String), ["__pol_b"] = new("US", SqlParameterType.String) });
        (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (10, 'acme', 'EU', 'new', 1), (11, 'acme', 'US', 'new', 2)")).ShouldBe(2);
        var before = await SnapshotAsync();
        await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (12, 'acme', 'eu', 'new', 1)"));
        await Should.ThrowAsync<DmlCheckOptionViolationException>(() => ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES (12, 'acme', 'APAC', 'new', 1)"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Insert_ThousandRows_AreWritten_OrFailWithTheTypedBindLimit()
    {
        if (!Available() || await AssertCheckOptionRejectedWhereNoRowCountAsync()) return;
        RegionEuPolicy();
        string rows = string.Join(", ", Enumerable.Range(100, 1000).Select(i => $"({i}, 'acme', 'EU', 'n', 1)"));
        try
        {
            (await ExecCheckedAsync($"INSERT INTO {O} {PolicyColumns} VALUES {rows}")).ShouldBe(1000);
            (await OrdersAsync()).Count(r => r.Id >= 100).ShouldBe(1000);
        }
        catch (SqlLimitExceededException ex)
        {
            // never an AST depth error: the row set is a balanced tree. SQLite counts the UNION ALL terms of the check chain first.
            ex.Kind.ShouldBeOneOf(SqlLimitKind.BindParameters, SqlLimitKind.CompoundSelectTerms);
            (await OrdersAsync()).Count(r => r.Id >= 100).ShouldBe(0);
        }
    }

    [DmlFact]
    public async Task Insert_IntoAPolicyTable_SelectSourceOrMissingPolicyColumn_IsRejectedBeforeExecution()
    {
        if (!Available()) return;
        RegionEuPolicy();
        var before = await SnapshotAsync();
        await SecurityRejectedAsync(() => ExecAsync($"INSERT INTO {O} (id, tenantid, region, status, amount) SELECT 20, 'acme', 'EU', 'x', 1 FROM {E} WHERE id = 1"));
        await SecurityRejectedAsync(() => ExecAsync($"INSERT INTO {O} (id, tenantid, status, amount) VALUES (21, 'acme', 'x', 1)"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Insert_DuplicateKey_IsADmlConstraintViolation_WithoutKeyValueOrConstraintName()
    {
        if (!Available() || !HasUniqueKey) return;
        // R-12: an existing key is visible only as a constraint violation; the existing row is never changed.
        var before = await SnapshotAsync();
        var raw = await Should.ThrowAsync<Exception>(() => ExecAsync($"INSERT INTO {O} (id, tenantid, region, status, amount) VALUES (5, 'acme', 'EU', 'x', 1)"));
        var mapped = DmlErrorSanitizer.TryMap(Dialect, raw);
        mapped.ShouldNotBeNull();
        mapped.Kind.ShouldBe(DmlConstraintKind.Unique);
        mapped.InnerException.ShouldBeNull();
        mapped.Message.ShouldBe("The statement violated a data constraint.");
        mapped.ToString().ShouldNotContain("ORDERS", Case.Insensitive);
        mapped.ToString().ShouldNotContain("PK", Case.Sensitive);
        (await SnapshotAsync()).ShouldBe(before);
    }

    // ---- MERGE ----
    // MERGE is rejected for governed writes (WP-SIMPL-45 D-45-4, SEC-SIMPL-124): every former MERGE scenario now proves that the
    // compiler refuses it with the exact message and that the tables are unchanged.

    protected const string MergeRejectedMessage = "MERGE is not supported for governed writes.";

    private async Task<bool> MergeAvailableAsync()
    {
        if (!Available()) return false;
        if (SupportsMerge) return true;
        // fail closed where the engine has no MERGE: the compiler refuses, nothing reaches the database
        await Should.ThrowAsync<SqlCompileNotSupportedException>(() => ExecAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN DELETE"));
        return false;
    }

    /// <summary>The MERGE is refused with the exact SecurityException message and no row of any table changes.</summary>
    protected async Task MergeRejectedAsync(string sql)
    {
        var before = await SnapshotAsync();
        var ex = await Should.ThrowAsync<SecurityException>(() => ExecAsync(sql));
        ex.Message.ShouldBe(MergeRejectedMessage);
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Merge_MatchedOnASourceKey_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN DELETE");
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN UPDATE SET status = 'merged'");
    }

    [DmlFact]
    public async Task Merge_UpdateAndDelete_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED AND s.id = 1 THEN UPDATE SET status = 'merged' WHEN MATCHED AND s.id = 3 THEN DELETE");
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED AND s.id = 1 THEN UPDATE SET status = 'merged'");
    }

    [DmlFact]
    public async Task Merge_SourceAliasEqualToTheTargetAlias_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        foreach (var source in new[] { $"(SELECT * FROM {E}) t", $"(SELECT * FROM {E}) T", $"{E} t" })
        {
            await MergeRejectedAsync($"MERGE INTO {O} t USING {source} ON t.id = 1 WHEN MATCHED THEN UPDATE SET status = 'merged'");
        }
    }

    [DmlFact]
    public async Task Merge_Insert_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        await MergeRejectedAsync(
            $"MERGE INTO {O} t USING (SELECT id + 500 AS nid FROM {E}) s ON t.id = s.nid " +
            "WHEN NOT MATCHED THEN INSERT (id, tenantid, region, status, amount) VALUES (s.nid, 'acme', 'EU', 'inserted', 1)");
        await MergeRejectedAsync(
            $"MERGE INTO {O} t USING {E} s ON t.id = s.orderid " +
            "WHEN NOT MATCHED THEN INSERT (id, tenantid, region, status, amount) VALUES (s.id + 600, s.tenantid, 'EU', 'x', 1)");
    }

    [DmlFact]
    public async Task Merge_PolicyColumn_MaskedColumn_AndTrivialOn_AreRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        RegionEuPolicy();
        MaskEmail();
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN UPDATE SET region = 'US'");
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN UPDATE SET status = t.email");
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.email = 'x' WHEN MATCHED THEN UPDATE SET status = 'x'");
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON 1 = 1 WHEN MATCHED THEN UPDATE SET status = 'x'");
    }

    [DmlFact]
    public async Task Merge_RowPolicy_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync()) return;
        RegionEuPolicy();
        await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN UPDATE SET status = 'eu'");
    }

    [DmlFact]
    public async Task Merge_NotMatchedBySource_CannotBeExpressed_SoUnmatchedRowsSurvive()
    {
        if (!Available()) return;
        var before = await SnapshotAsync();
        await RejectedAsync(() => ExecAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN NOT MATCHED BY SOURCE THEN DELETE"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public async Task Merge_InsertOfAnExistingKey_IsRejected_MergeNotSupported()
    {
        if (!await MergeAvailableAsync() || !HasUniqueKey) return;
        // every entitlement points at an existing order: the statement would reach the primary key; it is refused by the compiler,
        // so no constraint is hit, no error is mapped and the existing row is never touched.
        await MergeRejectedAsync(
            $"MERGE INTO {O} t USING {E} s ON t.id = s.orderid " +
            "WHEN NOT MATCHED THEN INSERT (id, tenantid, region, status, amount) VALUES (s.orderid, 'other', 'EU', 'x', 1)");
    }

    // ---- shared ----

    [DmlFact]
    public async Task ReturningAndOutput_AreRejectedBeforeAnyStatementReachesTheDatabase()
    {
        if (!Available()) return;
        var before = await SnapshotAsync();
        await RejectedAsync(() => ExecAsync($"DELETE FROM {O} WHERE id = 1 RETURNING *"));
        await RejectedAsync(() => ExecAsync($"DELETE FROM {O} OUTPUT deleted.* WHERE id = 1"));
        await RejectedAsync(() => ExecAsync($"UPDATE {O} SET status = 'x' OUTPUT inserted.* WHERE id = 1"));
        (await SnapshotAsync()).ShouldBe(before);
    }

    [Theory]
    [InlineData("EU'; DELETE FROM x; --")]
    [InlineData("E_")]
    [InlineData("%")]
    [InlineData("' OR 1=1 --")]
    public async Task HostileRowPolicyValues_AreBound_NeverInterpreted_AndMatchNoRow(string value)
    {
        // a theory cannot report a run-time skip, so a locally missing Spark image is a quiet return here (CI fails in Available())
        try
        {
            if (!Available()) return;
        }
        catch (SparkSkipException)
        {
            return;
        }

        ColumnEqualsPolicy("Region", value);
        var before = await SnapshotAsync();
        (await ExecAsync($"UPDATE {O} SET status = 'x' WHERE id > 0")).ShouldBe(0);
        (await ExecAsync($"DELETE FROM {O} WHERE id > 0")).ShouldBe(0);
        if (SupportsMerge)
        {
            await MergeRejectedAsync($"MERGE INTO {O} t USING {E} s ON t.id = s.orderid WHEN MATCHED THEN UPDATE SET status = 'x'");
        }

        (await SnapshotAsync()).ShouldBe(before);
    }

    [DmlFact]
    public void DmlStatementMatrix_ListsAllFourClasses()
    {
        var statements = DialectCapabilityTable.Default.Get(Dialect).DmlStatements;
        statements.HasFlag(StatementPermissions.Insert).ShouldBeTrue();
        statements.HasFlag(StatementPermissions.Update).ShouldBeTrue();
        statements.HasFlag(StatementPermissions.Delete).ShouldBeTrue();
        statements.HasFlag(StatementPermissions.Merge).ShouldBe(SupportsMerge);
    }
}

/// <summary>
/// A DML contract fact that can be skipped at run time with <see cref="SparkSkipException"/> (CR-ADG-11 / CR-ADG-46): the Spark
/// Delta class skips with a reason when its image is missing locally and fails on CI. Other dialects never skip.
/// </summary>
[XunitTestCaseDiscoverer("Autheris.Tests.Integration.SparkFactDiscoverer", "Autheris.Tests.Integration")]
public sealed class DmlFactAttribute : FactAttribute
{
}
