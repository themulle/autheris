namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class WebSqlDatasetFactsContainerAndOriginTests
{
    private sealed class ListLogger<T>(List<string> sink) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            sink.Add(formatter(state, exception));
    }
    private static Consent AllowConsent(TableMetadata meta, Guid tableId, string[] clearColumns, params ConsentRowFilter[] rowFilters) => new()
    {
        Id = Guid.NewGuid(),
        TableId = tableId,
        TableIdentifier = meta.Identifier,
        TenantId = TenantA,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = CallerSid,
        ValidFrom = FixedNow.AddDays(-1),
        ValidTo = FixedNow.AddDays(30),
        ColumnRules = clearColumns.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = [.. rowFilters]
    };

    private sealed class InMemoryDomainRepo : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<(TenantId, Guid), GovernanceDomain> _domains = [];
        private readonly Dictionary<(TenantId, Guid), Guid> _assignments = [];

        public Task<long> GetEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(TenantId tenant, CancellationToken ct = default) => Task.FromResult(2L);
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Where(d => d.Tenant == tenant).Skip(offset).Take(limit).ToList());
        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.GetValueOrDefault((tenant, domainId)));
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
        {
            var stored = domain with { Version = expectedVersion + 1 };
            _domains[(domain.Tenant, domain.Id)] = stored;
            return Task.FromResult(new GovernanceDomainUpsertResult(GovernanceDomainWriteStatus.Created, stored));
        }
        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) => Task.FromResult(false);
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) => throw new NotSupportedException();
        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var id in tableIds) _assignments[(tenant, id)] = domainId;
            return Task.CompletedTask;
        }
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((null, new Dictionary<string, ObjectProtection>()));
        public Task SetProtectionAsync(TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task SetTableProtectionAsync(TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default)
        {
            if (_assignments.TryGetValue((tenant, tableId), out var domainId) && _domains.TryGetValue((tenant, domainId), out var domain))
            {
                return Task.FromResult(new ContainerDefaults(new ContainerRef(ContainerKind.Domain, domain.Id), domain.OwnerGroupSid, domain.DefaultClass, domain.Visibility, !domain.IsSystemUnassigned));
            }
            return Task.FromResult(ContainerDefaults.Unassigned);
        }
    }

    private sealed class NoopChangeNotifier : IGovernanceChangeNotifier
    {
        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler) => new Token();
        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default) => Task.CompletedTask;
        private sealed class Token : IDisposable { public void Dispose() { } }
    }

    private sealed class StaticCatalogVersionProvider : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(new CatalogVersion(1, 1));
        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult("1:1");
    }

    private sealed class StaticProcedureInvoker(RawProcedureResult result) : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(ProcedureDefinition definition, IReadOnlyDictionary<string, object?> clientValues, ProcedureSecurityContext security, int rowBudget, CancellationToken ct) =>
            Task.FromResult(result);
    }

    private sealed class StaticProductQueryRunner : IProductQueryRunner
    {
        public Task<ProductQueryResult> RunAsync(ProductDefiner definer, CancellationToken ct)
        {
            var cols = definer.Product.Columns.Select(static c => c.Name).ToArray();
            var row = cols.Select<string, object?>(c => c == "id" ? 1 : "EU").ToArray();
            return Task.FromResult(new ProductQueryResult(cols, SingleRow(row)));
        }

        private static async IAsyncEnumerable<IReadOnlyList<object?>> SingleRow(object?[] row)
        {
            await Task.Yield();
            yield return row;
        }
    }

    private sealed class StaticSemanticBackend(IReadOnlyList<AggregationGroupRow> groups) : ISemanticQueryBackend
    {
        public int CallCount { get; private set; }
        public string BackendName => SemanticBackendKind.SqlEngine;
        public string EnforcementMode => SemanticEnforcementMode.AutherisGateway;
        public int Priority => 100;
        public bool CanHandle(SemanticQueryPlan plan) => true;
        public Task<SemanticBackendResult> ExecuteAsync(ClaimsPrincipal principal, TenantId tenantId, SemanticQueryPlan plan, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(new SemanticBackendResult(groups, null, new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false, MinGroupSizeSource.Default), BackendName, EnforcementMode));
        }
    }

    private sealed class UnusedAggService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class UnusedSqlExecutionService : IGovernedSqlExecutionService
    {
        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class UnusedDataQueryService : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class UnusedApiDispatcherService : IApiDispatcherService
    {
        public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> InvokeApiAsync(string endpoint, string method, IReadOnlyDictionary<string, object?>? parameters = null, object? body = null, RequestContext? context = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class TabularConnectionFactory(string[] columns, object?[][] rows) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
            Task.FromResult<DbConnection>(new TabularConnection(columns, rows));

        private sealed class TabularConnection(string[] columns, object?[][] rows) : DbConnection
        {
            [System.Diagnostics.CodeAnalysis.AllowNull] public override string ConnectionString { get; set; } = string.Empty;
            public override string Database => "salesdb";
            public override string DataSource => "salesdb";
            public override string ServerVersion => "1.0";
            public override ConnectionState State => ConnectionState.Open;
            public override void ChangeDatabase(string databaseName) { }
            public override void Close() { }
            public override void Open() { }
            protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new StubTransaction(this, isolationLevel);
            protected override DbCommand CreateDbCommand() => new TabularCommand(columns, rows, this);
        }

        private sealed class StubTransaction(DbConnection conn, IsolationLevel isolationLevel) : DbTransaction
        {
            public override IsolationLevel IsolationLevel => isolationLevel;
            protected override DbConnection DbConnection => conn;
            public override void Commit() { }
            public override void Rollback() { }
        }

        private sealed class TabularCommand(string[] columns, object?[][] rows, DbConnection conn) : DbCommand
        {
            [System.Diagnostics.CodeAnalysis.AllowNull] public override string CommandText { get; set; } = string.Empty;
            public override int CommandTimeout { get; set; }
            public override CommandType CommandType { get; set; }
            public override bool DesignTimeVisible { get; set; }
            public override UpdateRowSource UpdatedRowSource { get; set; }
            protected override DbConnection? DbConnection { get; set; } = conn;
            protected override DbParameterCollection DbParameterCollection { get; } = new ParamCollection();
            protected override DbTransaction? DbTransaction { get; set; }
            public override void Cancel() { }
            public override int ExecuteNonQuery() => 0;
            public override object? ExecuteScalar() => null;
            public override void Prepare() { }
            protected override DbParameter CreateDbParameter() => new Param();
            protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
            {
                var table = new DataTable();
                foreach (var c in columns) table.Columns.Add(c, c == "id" ? typeof(int) : typeof(string));
                foreach (var r in rows) table.Rows.Add(r);
                return table.CreateDataReader();
            }

            private sealed class Param : DbParameter
            {
                public override DbType DbType { get; set; }
                public override ParameterDirection Direction { get; set; }
                public override bool IsNullable { get; set; }
                [System.Diagnostics.CodeAnalysis.AllowNull] public override string ParameterName { get; set; } = string.Empty;
                [System.Diagnostics.CodeAnalysis.AllowNull] public override string SourceColumn { get; set; } = string.Empty;
                public override object? Value { get; set; }
                public override bool SourceColumnNullMapping { get; set; }
                public override int Size { get; set; }
                public override void ResetDbType() { }
            }

            private sealed class ParamCollection : DbParameterCollection
            {
                private readonly List<DbParameter> _items = [];
                public override int Count => _items.Count;
                public override object SyncRoot => _items;
                public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
                public override void AddRange(Array values) { foreach (var v in values) Add(v); }
                public override void Clear() => _items.Clear();
                public override bool Contains(object value) => _items.Contains((DbParameter)value);
                public override bool Contains(string value) => _items.Any(p => p.ParameterName == value);
                public override void CopyTo(Array array, int index) => ((System.Collections.ICollection)_items).CopyTo(array, index);
                public override System.Collections.IEnumerator GetEnumerator() => _items.GetEnumerator();
                public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
                public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
                public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
                public override void Remove(object value) => _items.Remove((DbParameter)value);
                public override void RemoveAt(int index) => _items.RemoveAt(index);
                public override void RemoveAt(string parameterName) => _items.RemoveAll(p => p.ParameterName == parameterName);
                protected override DbParameter GetParameter(int index) => _items[index];
                protected override DbParameter GetParameter(string parameterName) => _items.First(p => p.ParameterName == parameterName);
                protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
                protected override void SetParameter(string parameterName, DbParameter value) { }
            }
        }
    }
}
