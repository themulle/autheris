namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

[Trait("Category", "Security")]
public sealed class WebSqlDmlSelfRefAndValidatorSecurityTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly TableIdentifier OrdersId = new("default", "public", "orders");
    private static readonly PolicyPredicateRenderer PredicateRenderer = new();

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-100-200-401"),
            new Claim("tenant_id", Tenant.Value),
            new Claim("scp", "Sql.Write")
        ], "TestAuth")));

    private static TableMetadata OrdersMetadata() => new()
    {
        Identifier = OrdersId,
        PrimaryKeyColumns = ["id"],
        Table = new Table
        {
            SourceName = string.Empty,
            SourceType = "PostgreSql",
            SchemaName = "public",
            TableName = "orders",
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" },
            new TableColumn { ColumnName = "owner", DataType = "varchar" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "status", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "integer" }
        ]
    };

    private static IRowPolicy EqualsPolicy(string column, string value, string paramName = "__gql_rls_0")
    {
        var expr = new BinaryExpression(
            new ColumnReference(new SqlQualifiedName([new SqlIdentifier(column, IsQuoted: true)])),
            BinaryOperator.Equal,
            new PolicyParameterExpression(paramName, SqlParameterType.String));
        var predicate = PolicyPredicate.Create(
            expr,
            new Dictionary<string, PolicyValue> { [paramName] = new(value, SqlParameterType.String) });
        return new PolicyPredicateRowPolicy(predicate, TargetSqlDialect.PostgreSql, PredicateRenderer);
    }

    private static TableAccessDecision WriteDecision(IRowPolicy? rowPolicy, WriteRowScope scope)
    {
        var colAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["tenant_id"] = ColumnAccessLevel.Clear,
            ["owner"] = ColumnAccessLevel.Clear,
            ["region"] = ColumnAccessLevel.Clear,
            ["status"] = ColumnAccessLevel.Clear,
            ["amount"] = ColumnAccessLevel.Clear
        };
        var baseDecision = TableAccessDecision.Allowed(OrdersId, colAccess, rowFilterSql: null, hasUnconstrainedColumnAllow: true) with
        {
            WriteGrant = new TableWriteDecision(
                scope,
                new HashSet<string>(["amount"], StringComparer.OrdinalIgnoreCase),
                MaxRowsPerStatement: 50,
                GrantIds: ["wg-1"])
        };

        return rowPolicy is not null ? baseDecision.WithAdditionalRowPolicy(rowPolicy) : baseDecision;
    }

    private static TableAccessDecision ReadDecision(bool allowed = true, IRowPolicy? rowPolicy = null)
    {
        if (!allowed)
        {
            return TableAccessDecision.Denied(OrdersId, "No read consent.");
        }

        var colAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["tenant_id"] = ColumnAccessLevel.Clear,
            ["owner"] = ColumnAccessLevel.Clear,
            ["region"] = ColumnAccessLevel.Clear,
            ["status"] = ColumnAccessLevel.Clear,
            ["amount"] = ColumnAccessLevel.Clear
        };
        var baseDecision = TableAccessDecision.Allowed(OrdersId, colAccess, rowFilterSql: null, hasUnconstrainedColumnAllow: true);
        return rowPolicy is not null ? baseDecision.WithAdditionalRowPolicy(rowPolicy) : baseDecision;
    }

    private static (GovernedSqlExecutionService Service, RecordingConnectionFactory Connections, InMemoryAuditLogRepository Audit) CreateService(
        Func<AccessRequest, TableAccessDecision> decide)
    {
        var metadata = OrdersMetadata();
        var tableRepo = new InMemoryTableMetadataRepository([metadata]);
        var auditRepo = new InMemoryAuditLogRepository();
        var connFactory = new RecordingConnectionFactory();
        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, AllowDml = true, MaxAffectedRows = 100 },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["default"] = new DataSourceConnectionOptions
                    {
                        ConnectionString = "Data Source=stub",
                        WriteConnectionString = "Data Source=stub",
                        Provider = "PostgreSql",
                        DefaultSchema = "public"
                    }
                }
            }
        });

        var service = GovernedSqlExecutionServiceFactory.Create(
            options: options,
            auditLogRepository: auditRepo,
            executionGuard: GovernedTestSupport.Guard,
            tableRepository: tableRepo,
            connectionFactory: connFactory,
            sqlEngine: new FastSqlEngine(),
            policyFactory: GovernedTestSupport.PolicyFactory(tableRepo, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options),
            accessDecisionPoint: new FakeAccessDecisionPoint(decide));

        return (service, connFactory, auditRepo);
    }

    [Fact]
    public async Task Delete_OwnRowsWriteGrant_WithBroaderReadGrant_AndSelfReferenceExists_StillEnforcesOwnRowsPredicate()
    {
        var (service, connections, _) = CreateService(req => req.Operation == AccessOperation.Read
            ? ReadDecision(allowed: true, rowPolicy: null)
            : WriteDecision(EqualsPolicy("owner", "alice"), WriteRowScope.OwnRows));

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "DELETE FROM orders WHERE id > 0 AND EXISTS (SELECT 1 FROM orders o2 WHERE o2.id = orders.id)",
                Transport: SqlTransports.WebSql),
            CreateUser(),
            Tenant);

        var (sql, parameters) = connections.ExecutedCommands.ShouldHaveSingleItem();
        sql.ShouldContain("\"owner\"");
        sql.ShouldContain("\"tenant_id\"");
        parameters.Values.ShouldContain("alice");
        parameters.Values.ShouldContain("tenant-a");
    }

    [Fact]
    public async Task Update_OwnRowsWriteGrant_WithBroaderReadGrant_AndSelfReferenceInSubquery_StillEnforcesOwnRowsPredicate()
    {
        var (service, connections, _) = CreateService(req => req.Operation == AccessOperation.Read
            ? ReadDecision(allowed: true, rowPolicy: null)
            : WriteDecision(EqualsPolicy("owner", "alice"), WriteRowScope.OwnRows));

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "UPDATE orders SET amount = 999 WHERE id IN (SELECT o2.id FROM orders o2 WHERE o2.status = 'OPEN')",
                Transport: SqlTransports.WebSql),
            CreateUser(),
            Tenant);

        var (sql, parameters) = connections.ExecutedCommands.ShouldHaveSingleItem();
        sql.ShouldContain("\"owner\"");
        sql.ShouldContain("\"tenant_id\"");
        parameters.Values.ShouldContain("alice");
        parameters.Values.ShouldContain("tenant-a");
    }

    [Fact]
    public async Task Delete_OwnRowsWriteGrant_WithDifferentReadRowFilter_CombinesBothWithoutParameterCollision()
    {
        var (service, connections, _) = CreateService(req => req.Operation == AccessOperation.Read
            ? ReadDecision(allowed: true, rowPolicy: EqualsPolicy("region", "EU", "__gql_rls_0"))
            : WriteDecision(EqualsPolicy("owner", "alice", "__gql_rls_0"), WriteRowScope.OwnRows));

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "DELETE FROM orders WHERE id > 0 AND EXISTS (SELECT 1 FROM orders o2 WHERE o2.id = orders.id)",
                Transport: SqlTransports.WebSql),
            CreateUser(),
            Tenant);

        var (sql, parameters) = connections.ExecutedCommands.ShouldHaveSingleItem();
        sql.ShouldContain("\"owner\"");
        sql.ShouldContain("\"region\"");
        parameters.Values.ShouldContain("alice");
        parameters.Values.ShouldContain("EU");
    }

    [Fact]
    public async Task Delete_AllRowsWriteGrant_WithFilteredReadGrant_AndSelfReferenceExists_EnforcesReadRowFilter()
    {
        var (service, connections, _) = CreateService(req => req.Operation == AccessOperation.Read
            ? ReadDecision(allowed: true, rowPolicy: EqualsPolicy("region", "EU", "__gql_rls_0"))
            : WriteDecision(rowPolicy: null, WriteRowScope.AllRows));

        await service.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "DELETE FROM orders WHERE id > 0 AND EXISTS (SELECT 1 FROM orders o2 WHERE o2.id = orders.id)",
                Transport: SqlTransports.WebSql),
            CreateUser(),
            Tenant);

        var (sql, parameters) = connections.ExecutedCommands.ShouldHaveSingleItem();
        sql.ShouldContain("\"region\"");
        parameters.Values.ShouldContain("EU");
    }

    [Fact]
    public async Task Delete_OwnRowsWriteGrant_WithoutReadGrant_SelfReferenceExists_DeniesTable()
    {
        var (service, connections, _) = CreateService(req => req.Operation == AccessOperation.Read
            ? ReadDecision(allowed: false)
            : WriteDecision(EqualsPolicy("owner", "alice"), WriteRowScope.OwnRows));

        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(
                    "DELETE FROM orders WHERE id > 0 AND EXISTS (SELECT 1 FROM orders o2 WHERE o2.id = orders.id)",
                    Transport: SqlTransports.WebSql),
                CreateUser(),
                Tenant));
        connections.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    public async Task GatewayGeneratedRowFilter_FailingValidation_MapsToServerPolicyError_NotBadRequest()
    {
        var oversizedValue = new string('x', SqlSecurityValidator.MaxPredicateLengthWithVirtualFilters + 50);
        var (service, connections, audit) = CreateService(_ =>
            ReadDecision(allowed: true, rowPolicy: EqualsPolicy("owner", "__unused"))
                .WithMandatoryPredicate($"\"owner\" = '{oversizedValue}'", ["vf_too_long"]));

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM orders", Transport: SqlTransports.WebSql),
                CreateUser(),
                Tenant));

        ex.Code.ShouldBe(GovernedSqlErrorCodes.CompilerInvariant);
        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(500);
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.CompilerInvariant);
        connections.ExecutedCommands.ShouldBeEmpty();

        var entry = audit.Entries.ShouldHaveSingleItem();
        var details = JsonDocument.Parse(entry.DetailsJson).RootElement;
        details.GetProperty("reasonCode").GetString().ShouldBe(GovernedSqlErrorCodes.CompilerInvariant);
        details.GetProperty("error").GetString().ShouldBe(GovernedSqlErrorCodes.CompilerInvariant);
    }

    private sealed class FakeAccessDecisionPoint(Func<AccessRequest, TableAccessDecision> decide) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(decide(request));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(
                objects.Select(o => decide(new AccessRequest(subject, o, operation, transport))).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class RecordingConnectionFactory : ISqlConnectionFactory
    {
        public List<(string Sql, IReadOnlyDictionary<string, object?> Params)> ExecutedCommands { get; } = [];

        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
            Task.FromResult<DbConnection>(new FakeConnection(this));

        private sealed class FakeConnection(RecordingConnectionFactory owner) : DbConnection
        {
            private ConnectionState _state = ConnectionState.Open;
            [AllowNull] public override string ConnectionString { get; set; } = string.Empty;
            public override string Database => "main";
            public override string DataSource => "stub";
            public override string ServerVersion => "1.0";
            public override ConnectionState State => _state;
            public override void ChangeDatabase(string databaseName) { }
            public override void Close() => _state = ConnectionState.Closed;
            public override void Open() => _state = ConnectionState.Open;
            protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new FakeTx(this);
            protected override DbCommand CreateDbCommand() => new FakeCmd(this, owner);
        }

        private sealed class FakeTx(FakeConnection conn) : DbTransaction
        {
            public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
            protected override DbConnection DbConnection => conn;
            public override void Commit() { }
            public override Task CommitAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
            public override void Rollback() { }
        }

        private sealed class FakeCmd(FakeConnection conn, RecordingConnectionFactory owner) : DbCommand
        {
            private readonly FakeParams _params = new();
            [AllowNull] public override string CommandText { get; set; } = string.Empty;
            public override int CommandTimeout { get; set; }
            public override CommandType CommandType { get; set; } = CommandType.Text;
            public override bool DesignTimeVisible { get; set; }
            public override UpdateRowSource UpdatedRowSource { get; set; }
            protected override DbConnection? DbConnection { get; set; } = conn;
            protected override DbParameterCollection DbParameterCollection => _params;
            protected override DbTransaction? DbTransaction { get; set; }
            public override void Cancel() { }
            public override void Prepare() { }
            protected override DbParameter CreateDbParameter() => new FakeParam();
            public override int ExecuteNonQuery()
            {
                if (!CommandText.StartsWith("SET ", StringComparison.OrdinalIgnoreCase))
                {
                    owner.ExecutedCommands.Add((CommandText, _params.ToDict()));
                }
                return 1;
            }
            public override Task<int> ExecuteNonQueryAsync(CancellationToken cancellationToken) => Task.FromResult(ExecuteNonQuery());
            public override object? ExecuteScalar() => null;
            protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => new DataTable().CreateDataReader();
        }

        private sealed class FakeParams : DbParameterCollection
        {
            private readonly List<DbParameter> _list = [];
            public IReadOnlyDictionary<string, object?> ToDict() => _list
                .Select((p, index) => (Key: string.IsNullOrEmpty(p.ParameterName) ? $"${index + 1}" : p.ParameterName, p.Value))
                .ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);
            public override int Count => _list.Count;
            public override object SyncRoot => _list;
            public override int Add(object value) { _list.Add((DbParameter)value); return _list.Count - 1; }
            public override void AddRange(Array values) { foreach (DbParameter p in values) _list.Add(p); }
            public override void Clear() => _list.Clear();
            public override bool Contains(object value) => _list.Contains((DbParameter)value);
            public override bool Contains(string value) => IndexOf(value) >= 0;
            public override void CopyTo(Array array, int index) => ((ICollection)_list).CopyTo(array, index);
            public override IEnumerator GetEnumerator() => _list.GetEnumerator();
            protected override DbParameter GetParameter(int index) => _list[index];
            protected override DbParameter GetParameter(string parameterName) => _list[IndexOf(parameterName)];
            public override int IndexOf(object value) => _list.IndexOf((DbParameter)value);
            public override int IndexOf(string parameterName) => _list.FindIndex(p => string.Equals(p.ParameterName, parameterName, StringComparison.OrdinalIgnoreCase));
            public override void Insert(int index, object value) => _list.Insert(index, (DbParameter)value);
            public override void Remove(object value) => _list.Remove((DbParameter)value);
            public override void RemoveAt(int index) => _list.RemoveAt(index);
            public override void RemoveAt(string parameterName) { var i = IndexOf(parameterName); if (i >= 0) _list.RemoveAt(i); }
            protected override void SetParameter(int index, DbParameter value) => _list[index] = value;
            protected override void SetParameter(string parameterName, DbParameter value) { var i = IndexOf(parameterName); if (i >= 0) _list[i] = value; }
        }

        private sealed class FakeParam : DbParameter
        {
            public override DbType DbType { get; set; }
            public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
            public override bool IsNullable { get; set; }
            [AllowNull] public override string ParameterName { get; set; } = string.Empty;
            public override int Size { get; set; }
            [AllowNull] public override string SourceColumn { get; set; } = string.Empty;
            public override bool SourceColumnNullMapping { get; set; }
            public override object? Value { get; set; }
            public override void ResetDbType() { }
        }
    }
}
