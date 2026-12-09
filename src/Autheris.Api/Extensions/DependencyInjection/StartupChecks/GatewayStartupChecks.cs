namespace Autheris.Api.Extensions.DependencyInjection.StartupChecks;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using Autheris.Api.Configuration;
using Autheris.Api.Security;
using Autheris.Application.Governance;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Dialects;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>Ordered startup checks of one area; each method is one contiguous section of the former <c>ValidateStartup</c>body.</summary>
internal static class GatewayStartupChecks
{
    /// <summary>The checks in execution order; the first failing check wins (fail-fast, no aggregation).</summary>
    internal static IReadOnlyList<StartupCheck> All { get; } =
    [
        new("ObjectGraph", GatewayStartupChecks.ObjectGraph),
        new("OracleRuntime", GatewayStartupChecks.OracleRuntime),
        new("SqlServerWindowsAuth", GatewayStartupChecks.SqlServerWindowsAuth),
        new("Databricks", GatewayStartupChecks.Databricks),
        new("ProcedureDialectAdmission", ProcedureStartupChecks.DialectAdmission),
        new("DataSourceMappings", GatewayStartupChecks.DataSourceMappings),
        new("DefaultSchemas", GatewayStartupChecks.DefaultSchemas),
        new("DelegatedProtection", GatewayStartupChecks.DelegatedProtection),
        new("TenantCollisions", GatewayStartupChecks.TenantCollisions),
        new("WebhookSubscriptions", GatewayStartupChecks.WebhookSubscriptions),
        new("QueryCostOptions", GatewayStartupChecks.QueryCostOptions),
        new("RecursiveCteWarning", GatewayStartupChecks.RecursiveCteWarning),
        new("DataProtectionKeyRing", GatewayStartupChecks.DataProtectionKeyRing),
        new("Egress", PolicyAndNetworkStartupChecks.Egress),
        new("ReverseProxy", PolicyAndNetworkStartupChecks.ReverseProxy),
        new("DevelopmentInContainer", GraphQlAndSwitchStartupChecks.DevelopmentInContainer),
        new("GraphQlTrustedDocuments", GraphQlAndSwitchStartupChecks.GraphQlTrustedDocuments),
        new("FederationSigning", GraphQlAndSwitchStartupChecks.FederationSigning),
        new("SecuritySwitchReport", GraphQlAndSwitchStartupChecks.SecuritySwitchReport),
        new("OperationalInvariants", GraphQlAndSwitchStartupChecks.OperationalInvariants),
        new("BasicAuthSession", AuthenticationStartupChecks.BasicAuthSession),
        new("BasicAuthUsers", AuthenticationStartupChecks.BasicAuthUsers),
        new("ForwardAuth", AuthenticationStartupChecks.ForwardAuth),
        new("ProductionGovernance", ProductionStartupChecks.ProductionGovernance),
        new("ProductionTransportAndOrigins", ProductionStartupChecks.ProductionTransportAndOrigins),
        new("ProductionAuthentication", AuthenticationStartupChecks.ProductionAuthentication),
        new("ProductionStorageAndAudit", StorageStartupChecks.ProductionStorageAndAudit),
        new("GovernanceDbProvider", StorageStartupChecks.GovernanceDbProvider),
    ];

    internal static void ObjectGraph(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateObjectRecursively(context.Options);
    }

    internal static void OracleRuntime(StartupCheckContext context)
    {
        DataSourceDialectValidator.Validate(context.Options);
        GatewayStartupValidator.ValidateDataSourceSecrets(context.Options, context.Environment, context.Logger);
    }

    internal static void SqlServerWindowsAuth(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateSqlServerWindowsAuth(context.Options, context.Environment, context.GetEnvironmentVariable, context.Logger);
    }

    internal static void Databricks(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateDatabricks(context.Options, context.Environment);
        Autheris.Infrastructure.Databricks.Provisioning.DatabricksProvisioningOptionsValidator.Validate(context.Options);
    }

    internal static void DataSourceMappings(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateDataSourceMappings(context.Options, context.Logger);
    }

    internal static void DefaultSchemas(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateDefaultSchemas(context.Options);
    }

    internal static void DelegatedProtection(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateDelegatedProtection(context.Options);
    }

    internal static void TenantCollisions(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateTenantCollisions(context.Options, context.Environment, context.Logger);
    }

    internal static void WebhookSubscriptions(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateWebhookSubscriptions(context.Options);
    }

    internal static void QueryCostOptions(StartupCheckContext context)
    {
        GatewayStartupValidator.ValidateQueryCostOptions(context.Options.QueryCost, context.Environment);
        GatewayStartupValidator.ValidateClientTierComplexityOverrides(context.Options);
    }

    internal static void RecursiveCteWarning(StartupCheckContext context)
    {
        GatewayStartupValidator.WarnAboutRecursiveCte(context.Options, context.Logger);
    }

    internal static void DataProtectionKeyRing(StartupCheckContext context)
    {
        // a conflicting pair of key directories throws here; several replicas without a shared directory fail closed because each replica
        // would reject the cursors, webhook URLs, TOTP secrets and cookies sealed by the others. A single instance only warns.
        // A persisted key ring must be encrypted at rest outside Development: whoever reads the volume could otherwise forge session cookies
        // and decrypt TOTP secrets and webhook URLs.
        var directory = Autheris.Api.Security.DataProtectionKeyRing.ResolveKeyDirectory(context.Options);
        if (directory is not null)
        {
            if (!Autheris.Api.Security.DataProtectionKeyRing.HasKeyEncryptionCertificate(context.Options))
            {
                if (!context.IsDevelopment)
                {
                    throw new System.ComponentModel.DataAnnotations.ValidationException(Autheris.Api.Security.DataProtectionKeyRing.UnencryptedKeyRingFailure);
                }

                context.Logger?.LogWarning("{Message}", Autheris.Api.Security.DataProtectionKeyRing.UnencryptedKeyRingWarning);
            }

            Autheris.Api.Security.DataProtectionKeyRing.EnsureWritable(directory);
            return;
        }

        if (context.Options.HighAvailability.MultiNodeClusterMode || context.Options.HighAvailability.Replicas > 1)
        {
            throw new System.ComponentModel.DataAnnotations.ValidationException(Autheris.Api.Security.DataProtectionKeyRing.MultiReplicaFailure);
        }

        if (!context.IsDevelopment)
        {
            context.Logger?.LogWarning("{Message}", Autheris.Api.Security.DataProtectionKeyRing.PerProcessWarning);
        }
    }
}
