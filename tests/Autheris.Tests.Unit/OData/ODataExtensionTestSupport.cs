namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>Shared tables, callers and handler wiring of the <c>$skiptoken</c>, <c>$apply</c> and <c>$expand</c> tests.</summary>
internal static class ODataExtensionTestSupport
{
    public const string Root = "https://gw/odata/v4";

    public static readonly TableIdentifier Customers = new("sales", "dbo", "customers");
    public static readonly TableIdentifier Orders = new("sales", "dbo", "orders");
    public static readonly TableIdentifier Secrets = new("sales", "dbo", "secrets");

    public static readonly byte[] SigningKey = Enumerable.Range(1, 48).Select(i => (byte)i).ToArray();

    public static TableMetadata Table(TableIdentifier id, string[] columns, string[]? primaryKey = null) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName, IsActive = true, SourceName = "erp", SourceType = "PostgreSql" },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = c is "id" or "customer_id" or "amount" ? "int" : "varchar" }).ToList(),
        PrimaryKeyColumns = primaryKey ?? ["id"]
    };

    public static TableMetadata CustomersTable() => Table(Customers, ["id", "name", "region"]);

    public static TableMetadata OrdersTable() => Table(Orders, ["id", "customer_id", "amount"]);

    public static TableMetadata SecretsTable() => Table(Secrets, ["id", "customer_id", "payload"]);

    public static ClaimsPrincipal Caller(string sid = "S-1-5-21-ANALYST", string tenant = "sales") => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, sid), new Claim("tenant_id", tenant)], "TestAuth"));

    public static TableAccessDecision Clear(TableIdentifier table, params (string Column, ColumnAccessLevel Level)[] overrides) =>
        TableAccessDecision.Allowed(
            table,
            overrides.ToDictionary(o => o.Column, o => o.Level, StringComparer.OrdinalIgnoreCase),
            hasUnconstrainedColumnAllow: true);

    public static IReadOnlyDictionary<string, object?> Row(params (string Column, object? Value)[] values) =>
        values.ToDictionary(v => v.Column, v => v.Value, StringComparer.Ordinal);

    public static List<IReadOnlyDictionary<string, object?>> Rows(int count) =>
        Enumerable.Range(1, count).Select(i => Row(("id", i), ("name", "n" + i))).ToList();

    /// <summary>A handler with the extension services set; the policy decides metadata visibility (allow all when null).</summary>
    public static ODataHandler Handler(
        StubGatewayExecutionService execution,
        IEnumerable<TableMetadata> tables,
        IKeysetCursorEncoder? encoder = null,
        IGovernedAggregationService? aggregation = null,
        ITableRelationRepository? relations = null,
        Func<TableMetadata, TableAccessDecision>? policy = null) =>
        new(
            new InMemoryTableMetadataRepository(tables.ToArray()),
            execution,
            NullLogger<ODataHandler>.Instance,
            new Autheris.Tests.Common.TestHostEnvironment(Environments.Production),
            new MemoryCache(new MemoryCacheOptions { SizeLimit = 10 * 1024 * 1024 }),
            StaticCatalogVersionProvider.Instance,
            new Autheris.Application.Tenancy.TenantResolver(() => new Autheris.Domain.Options.TenancyOptions(), null, NullLogger<Autheris.Application.Tenancy.TenantResolver>.Instance),
            PermissiveDataSourceOptionsResolver.Instance,
            new Autheris.Application.DataSources.IngressTransportContext(),
            new DelegatingODataQueryPolicyEnforcer((_, meta, _, _) => ValueTask.FromResult(policy?.Invoke(meta) ?? Clear(meta.Identifier))))
        {
            CursorEncoder = encoder,
            AggregationService = aggregation,
            RelationRepository = relations
        };

    public static KeysetCursorEncoder Encoder() => new(SigningKey);

    public static StubGatewayExecutionService Execution(Func<TableIdentifier, TablePageRequest, TableQueryPage> page) =>
        new() { OnExecutePage = (_, table, request, _) => Task.FromResult(page(table, request)) };

    public static IReadOnlyDictionary<string, object?> Payload(ODataQueryResult result) => (IReadOnlyDictionary<string, object?>)result.Payload;

    public static string? NextLink(ODataQueryResult result) =>
        Payload(result).TryGetValue("@odata.nextLink", out var link) ? link as string : null;

    public static string? SkipTokenOf(string? nextLink)
    {
        if (nextLink is null)
        {
            return null;
        }

        var query = new Uri(nextLink).Query.TrimStart('?').Split('&');
        var token = query.FirstOrDefault(q => q.StartsWith("$skiptoken=", StringComparison.Ordinal));
        return token is null ? null : Uri.UnescapeDataString(token["$skiptoken=".Length..]);
    }

    public static IReadOnlyList<IReadOnlyDictionary<string, object?>> Value(ODataQueryResult result) =>
        (IReadOnlyList<IReadOnlyDictionary<string, object?>>)Payload(result)["value"]!;

    public static string ErrorMessage(ODataQueryResult result) => result.ErrorMessage ?? string.Empty;
}

/// <summary>Records the governed aggregation queries and answers a fixed result or throws.</summary>
internal sealed class RecordingAggregationService(Func<AggregationQuery, AggregationResult> answer) : IGovernedAggregationService
{
    public List<AggregationQuery> Queries { get; } = [];

    public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default)
    {
        Queries.Add(query);
        return Task.FromResult(answer(query));
    }
}
