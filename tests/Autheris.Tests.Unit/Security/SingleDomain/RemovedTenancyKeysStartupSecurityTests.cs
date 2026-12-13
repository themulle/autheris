namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using Autheris.Api.Configuration;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

/// <summary>
/// Every configuration key of the removed tenancy model fails startup in every environment, and the error names the key. There is no
/// switch that lets such a key pass.
/// </summary>
[Trait("Category", "Security")]
public sealed class RemovedTenancyKeysStartupSecurityTests
{
    /// <summary>A representative key of every removed tenancy pattern and the key name the startup error must contain.</summary>
    public static TheoryData<string, string> RemovedTenancyKeys => new()
    {
        { "Gateway:Tenancy:DefaultTenantId", "Gateway:Tenancy" },
        { "Gateway:Tenancy:Mode", "Gateway:Tenancy" },
        { "Gateway:TenantIsolation:Enabled", "Gateway:TenantIsolation" },
        { "Gateway:Authentication:ForwardAuth:TenantHeader", "Gateway:Authentication:ForwardAuth:TenantHeader" },
        { "Gateway:Authentication:ForwardAuth:TrustUpstreamTenant", "TrustUpstreamTenant" },
        { "Gateway:Authentication:ForwardAuth:AllowedTenantIds:0", "AllowedTenantIds" },
        { "Gateway:Authentication:BasicAuth:Users:alice:TenantId", "Gateway:Authentication:BasicAuth:Users:*:TenantId" },
        { "Authentication:Realms:Realms:corp:FixedTenantId", "Authentication:Realms:Realms:*:FixedTenantId" },
        { "Gateway:Authentication:Realms:Realms:corp:FixedTenantId", "Authentication:Realms:Realms:*:FixedTenantId" },
        { "Authentication:Realms:Realms:corp:TenantClaimName", "TenantClaimName" },
        { "Authentication:Realms:Realms:corp:TenantClaimMapping:contoso", "TenantClaimMapping" },
        { "Gateway:Federation:TenantHeaderName", "Gateway:Federation:TenantHeaderName" },
        { "Gateway:DataSources:RequireTenantColumn", "RequireTenantColumn" },
        { "Gateway:DataSources:TenantColumnExemptTables:0", "TenantColumnExemptTables" },
        { "Gateway:DataSources:Connections:lake:Databricks:Auth:Tenants:contoso:ClientId", "Databricks:Auth:Tenants" },
        { "Gateway:DataSources:Connections:lake:Databricks:Auth:FallbackToGlobalPrincipal", "FallbackToGlobalPrincipal" },
        { "Gateway:WebSql:TenantDataSourceAllowlist:contoso:0", "Gateway:WebSql:TenantDataSourceAllowlist" },
        { "Gateway:WebSql:TenantDataSourceAllowlistMode", "TenantDataSourceAllowlistMode" },
        { "Gateway:Webhooks:Subscriptions:audit:TenantId", "Gateway:Webhooks:Subscriptions:*:TenantId" },
        { "Gateway:Webhooks:Subscriptions:audit:IsClusterWide", "IsClusterWide" },
        { "Gateway:UsageAccounting:Quotas:q1:Tenant", "Gateway:UsageAccounting:Quotas:*:Tenant" },
        { "Gateway:UsageAccounting:InitialTariffs:t1:TenantId", "Gateway:UsageAccounting:InitialTariffs:*:TenantId" },
        { "Gateway:OpenMetadata:DefaultTenantId", "Gateway:OpenMetadata:DefaultTenantId" },
        { "Gateway:OpenMetadata:ServiceDatabaseToTenantMap:svc", "ServiceDatabaseToTenantMap" },
        { "Gateway:Catalog:SharedTables:0", "Gateway:Catalog:SharedTables" },
        { "Gateway:CustomQueryPoller:Pollers:orders:TenantColumn", "Gateway:CustomQueryPoller:Pollers:*:TenantColumn" },
        { "Gateway:CustomQueryPoller:Pollers:orders:OwnerTenantId", "OwnerTenantId" },
        { "Gateway:AsyncJobs:MaxConcurrentJobsPerTenant", "Gateway:AsyncJobs:MaxConcurrentJobsPerTenant" },
        { "Gateway:AsyncJobs:MaxQueuedJobsPerTenant", "Gateway:AsyncJobs:MaxQueuedJobsPerTenant" },
        { "Gateway:ResourceGroups:MaxConcurrentPerTenant", "MaxConcurrentPerTenant" },
        { "Gateway:ResourceGroups:MaxConcurrentPerTenantPercent", "MaxConcurrentPerTenantPercent" },
        { "Gateway:ResourceGroups:MaxPersistentConnectionsPerTenant", "Gateway:ResourceGroups:MaxPersistentConnectionsPerTenant" },
        { "Gateway:GraphQL:MaxSubscriptionsPerTenant", "Gateway:GraphQL:MaxSubscriptionsPerTenant" },
        { "Gateway:DuckDbOlap:MaxConcurrentQueriesPerTenant", "Gateway:DuckDbOlap:MaxConcurrentQueriesPerTenant" },
        { "Docs:Quota:MaxDocumentsPerTenant", "Docs:Quota:MaxDocumentsPerTenant" },
        { "Gateway:Docs:Quota:MaxBytesPerTenant", "Docs:Quota:MaxBytesPerTenant" },
        { "Gateway:Events:CdcWebhooks:MaxSubscriptionsPerTenant", "Gateway:Events:CdcWebhooks:MaxSubscriptionsPerTenant" },
        { "Gateway:Telemetry:IncludeTenant", "Gateway:Telemetry:IncludeTenant" },
        { "Gateway:Telemetry:Metrics:IncludeTenant", "Gateway:Telemetry:IncludeTenant" },
        { "gateway:tenancy:defaulttenantid", "Gateway:Tenancy" },
    };

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(RemovedTenancyKeys))]
    public void UnknownGatewayKeyGuard_RemovedTenancyKeys_FailStartupNamingKey(string key, string expectedName)
    {
        var configuration = Build(new Dictionary<string, string?> { [key] = "secret-value-must-not-be-listed" });

        UnknownGatewayKeyGuard.FindRemovedTenancyKeys(configuration).ShouldNotBeEmpty();
        var error = Should.Throw<InvalidOperationException>(() => UnknownGatewayKeyGuard.ThrowIfUnknownKeys(configuration));
        error.Message.ShouldContain(expectedName);
        error.Message.ShouldContain("removed");
        error.Message.ShouldNotContain("secret-value-must-not-be-listed");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Gateway:Insecure:AllowUnknownKeys")]
    [InlineData("Gateway:Configuration:IgnoreUnknownKeys")]
    [InlineData("Gateway:Tenancy:Enabled")]
    public void UnknownGatewayKeyGuard_RemovedTenancyKeys_NoBypassSwitch(string attemptedBypassKey)
    {
        var configuration = Build(new Dictionary<string, string?>
        {
            ["Gateway:Tenancy:DefaultTenantId"] = "contoso",
            [attemptedBypassKey] = "true",
            ["ASPNETCORE_ENVIRONMENT"] = "Development",
            ["DOTNET_ENVIRONMENT"] = "Development",
        });

        var error = Should.Throw<InvalidOperationException>(() => UnknownGatewayKeyGuard.ThrowIfUnknownKeys(configuration));
        error.Message.ShouldContain("Gateway:Tenancy");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UnknownGatewayKeyGuard_StillSupportedTenantKeys_DoNotTrigger()
    {
        // The Entra directory and Databricks OBO tenant ids describe identity-provider directories and stay supported.
        var configuration = Build(new Dictionary<string, string?>
        {
            ["Gateway:EntraId:TenantId"] = "00000000-0000-0000-0000-000000000001",
        });

        UnknownGatewayKeyGuard.FindRemovedTenancyKeys(configuration).ShouldBeEmpty();
    }

    private static IConfiguration Build(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build();
}
