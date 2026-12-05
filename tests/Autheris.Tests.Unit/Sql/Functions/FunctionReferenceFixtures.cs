namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Sql.Functions;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.TimeZones;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.Catalog;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;

/// <summary>Catalog, consent and options fakes shared by the SHOW FUNCTIONS tests.</summary>
internal static class FunctionReferenceFixtures
{
    public static readonly TenantId Tenant = Wp0.TenantA;

    public static ClaimsPrincipal User(string sid = "S-1-5-21-USER") => Wp0.User(sid, Tenant.Value);

    public static TableMetadata SqlTable(string source, string name, string sourceType = "PostgreSql") => new()
    {
        Identifier = new TableIdentifier(source, "dbo", name),
        Table = new Table
        {
            SourceName = source,
            SchemaName = "dbo",
            TableName = name,
            DataSourceType = DataSourceType.Sql,
            SourceType = sourceType,
            IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };

    public static TableMetadata HttpTable(string source, string name) => Wp0.Table(source, name);

    public sealed class MutableMonitor(GatewayOptions initial) : IOptionsMonitor<GatewayOptions>
    {
        public GatewayOptions CurrentValue { get; set; } = initial;

        public GatewayOptions Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<GatewayOptions, string?> listener) => null;
    }

    public sealed class AllAvailable : ITimeZoneConversionState
    {
        public bool IsAvailable(TargetSqlDialect dialect) => true;
    }

    public static GatewayOptions Options(params string[] additional) => new()
    {
        Tenancy = Wp0.Options().Tenancy,
        WebSql = new WebSqlOptions { Enabled = true, AdditionalAllowedFunctions = [.. additional] }
    };

    /// <summary>Builds the service over <paramref name="catalog"/>; the caller holds a consent only for <paramref name="consented"/>.</summary>
    public static (WebSqlFunctionReferenceService Service, MutableMonitor Monitor) Create(
        IEnumerable<TableMetadata> catalog,
        IEnumerable<TableMetadata> consented,
        GatewayOptions? options = null,
        IEnumerable<TableMetadata>? discovered = null)
    {
        var all = catalog.ToArray();
        var repo = Wp0.Tables(all);
        var consents = Wp0.Consents([.. consented.Select(t => Wp0.Allow(t.Identifier, "S-1-5-21-USER", Tenant, [.. t.Columns.Select(c => c.ColumnName)]))]);
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(discovered ?? all);
        var monitor = new MutableMonitor(options ?? Options());
        var service = new WebSqlFunctionReferenceService(repo, visibility.Discovery, visibility.DecisionPoint, monitor, consents, new AllAvailable());
        return (service, monitor);
    }
}
