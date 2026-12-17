namespace Autheris.Tests.Architecture;

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DeletedFeaturesArchitectureTests
{
    private static readonly Assembly[] ProductionAssemblies =
    [
        typeof(Autheris.Domain.Options.GatewayOptions).Assembly,
        typeof(Autheris.Application.Services.ConsentResolutionService).Assembly,
        typeof(Autheris.Infrastructure.Persistence.GovernanceRepository).Assembly,
        typeof(Autheris.GraphQL.Types.ConsentRequestPayload).Assembly,
        typeof(Autheris.Extensions.ExtensionsServiceCollectionExtensions).Assembly,
        typeof(Program).Assembly
    ];

    [Theory]
    [InlineData("Autheris.Infrastructure.Garnet")]
    [InlineData("Autheris.Application." + "Diagnostics.Shadowing")]
    [InlineData("Autheris.Extensions.Itsm")]
    [InlineData("Autheris.Extensions.Backstage")]
    [InlineData("Autheris.Infrastructure.Itsm")]
    [InlineData("Autheris.Application.Integrations.Backstage")]
    [InlineData("Autheris.Application.FinOps")]
    public void Deleted_feature_namespaces_have_no_types(string deletedNamespace)
    {
        var typesInNamespace = ProductionAssemblies
            .SelectMany(a => a.GetTypes())
            .Where(t => t.Namespace != null && (t.Namespace == deletedNamespace || t.Namespace.StartsWith(deletedNamespace + ".", StringComparison.Ordinal)))
            .Select(t => t.FullName)
            .ToList();

        typesInNamespace.ShouldBeEmpty($"Types in deleted namespace '{deletedNamespace}' must not exist.");
    }

    [Theory]
    [InlineData("Autheris.Infrastructure.Garnet", "src/Autheris.Infrastructure/Garnet")]
    [InlineData("Autheris.Application." + "Diagnostics.Shadowing", "src/Autheris.Application/Diagnostics/Shadowing")]
    [InlineData("Autheris.Extensions.Itsm", "src/Autheris.Extensions/Itsm")]
    [InlineData("Autheris.Extensions.Backstage", "src/Autheris.Extensions/Backstage")]
    [InlineData("Autheris.Infrastructure.Itsm", "src/Autheris.Infrastructure/Itsm")]
    [InlineData("Autheris.Application.Integrations.Backstage", "src/Autheris.Application/Integrations/Backstage")]
    [InlineData("Autheris.Application.FinOps", "src/Autheris.Application/FinOps")]
    [InlineData("Autheris.Modules.OpenMetadata", "modules/Autheris.Modules.OpenMetadata")]
    [InlineData("Autheris.Application.Catalog.OpenMetadata", "src/Autheris.Application/Catalog/OpenMetadata")]
    [InlineData("Autheris.Extensions.DataCatalog", "src/Autheris.Extensions/DataCatalog")]
    public void Deleted_feature_directories_do_not_exist(string featureName, string relativeDirectory)
    {
        var fullPath = Path.Combine(RepositoryScan.RepoRoot, relativeDirectory);
        Directory.Exists(fullPath).ShouldBeFalse($"Deleted feature directory '{relativeDirectory}' ({featureName}) must not exist.");
    }

    [Theory]
    [InlineData("ArrowFlightSqlEndpoints")]
    [InlineData("ArrowFlightSqlServer")]
    [InlineData("IArrowFlightSqlServer")]
    [InlineData("DevPortalEndpoints")]
    [InlineData("DevPortalAssets")]
    [InlineData("CatalogWebhookHandler")]
    [InlineData("DataCatalogClientFactory")]
    [InlineData("IDataCatalogClientFactory")]
    [InlineData("IDataCatalogWebhookHandler")]
    [InlineData("IDataCatalogClient")]
    [InlineData("IDataCatalogSyncService")]
    [InlineData("DataCatalogSyncService")]
    [InlineData("DataCatalogSyncBackgroundService")]
    [InlineData("OpenMetadataOptions")]
    [InlineData("IOpenMetadataSyncService")]
    [InlineData("IOpenMetadataWebhookHandler")]
    [InlineData("JustificationAndBreakGlassInterceptor")]
    [InlineData("FinOpsEndpoints")]
    [InlineData("FinOpsBudgetMiddleware")]
    [InlineData("IFinOpsAccountingService")]
    [InlineData("FocusCostAccountingService")]
    [InlineData("FinOpsOptions")]
    [InlineData("FocusCostRecord")]
    [InlineData("BudgetStatus")]
    [InlineData("ConsentRequestService")]
    [InlineData("ConsentSubmissionPipeline")]
    [InlineData("ConsentDecisionPipeline")]
    [InlineData("IConsentDecisionPipeline")]
    [InlineData("ProfileAssignmentRequestService")]
    [InlineData("IProfileAssignmentRequestService")]
    [InlineData("IProfileAssignmentDecisionHandler")]
    [InlineData("LegacyExternalDecisionGuard")]
    [InlineData("ILegacyExternalDecisionGuard")]
    [InlineData("DataOwner")]
    [InlineData("DataOwnerDelegation")]
    [InlineData("IDataOwnershipRepository")]
    [InlineData("IDataOwnerAssignmentRepository")]
    [InlineData("DataOwnerAssignmentRequest")]
    [InlineData("DataOwnerSpec")]
    [InlineData("TableOwnerAssignmentSpec")]
    [InlineData("OwnerGrantService")]
    [InlineData("IOwnerGrantService")]
    [InlineData("IOwnerGrantStore")]
    [InlineData("IProductOwnershipSync")]
    [InlineData("ProductOwnershipSync")]
    [InlineData("IProductCatalogOwnerStore")]
    [InlineData("ProductCatalogOwnerStore")]
    [InlineData("IDataOwnerIdentityVerifier")]
    [InlineData("ScimDataOwnerIdentityVerifier")]
    [InlineData("AssignDataOwnerPayload")]
    public void Deleted_Types_Do_Not_Exist_In_Production_Assemblies(string typeName)
    {
        foreach (var assembly in ProductionAssemblies)
        {
            var found = assembly.GetTypes().Any(t => t.Name == typeName || t.FullName?.EndsWith("." + typeName, StringComparison.Ordinal) == true);
            found.ShouldBeFalse($"Type {typeName} was found in {assembly.GetName().Name}, but should have been deleted.");
        }
    }

    [Theory]
    [InlineData("CasbinEnforcementService")]
    [InlineData("IPolicyEnforcementService")]
    [InlineData("CasbinModelContract")]
    [InlineData("CasbinDecisionCache")]
    [InlineData("CasbinOptions")]
    [InlineData("CasbinDecisionCacheOptions")]
    public void Deleted_Casbin_Types_Do_Not_Exist_In_Production_Assemblies(string typeName) =>
        Deleted_Types_Do_Not_Exist_In_Production_Assemblies(typeName);

    [Theory]
    [InlineData("Purview")]
    [InlineData("Collibra")]
    [InlineData("Alation")]
    [InlineData("DataHub")]
    [InlineData("Backstage")]
    [InlineData("ServiceNow")]
    [InlineData("JiraCloud")]
    [InlineData("ItsmWebhook")]
    [InlineData("ItsmOutbox")]
    [InlineData("ItsmWorkflow")]
    [InlineData("ItsmConsentRequest")]
    public void Deleted_Type_Prefixes_Do_Not_Exist_In_Production_Assemblies(string prefix)
    {
        foreach (var assembly in ProductionAssemblies)
        {
            var matches = assembly.GetTypes()
                .Where(t => t.Name.StartsWith(prefix, StringComparison.Ordinal))
                .Select(t => t.FullName)
                .ToList();
            matches.ShouldBeEmpty($"Types starting with '{prefix}' were found in {assembly.GetName().Name}: {string.Join(", ", matches)}");
        }
    }

    [Fact]
    public void No_itsm_identifiers_in_src_deploy()
    {
        // 1. deploy/ contains no itsm identifiers
        var deployFiles = RepositoryScan.EnumerateFiles("deploy", "*.*");
        var deployViolations = new List<string>();
        foreach (var file in deployFiles)
        {
            var text = RepositoryScan.ReadText(file);
            if (text.Contains("itsm", StringComparison.OrdinalIgnoreCase))
            {
                deployViolations.Add(file);
            }
        }
        deployViolations.ShouldBeEmpty($"Found ITSM references in deploy: {string.Join(", ", deployViolations)}");

        // 2. src/ deleted feature locations contain no itsm identifiers
        string[] cleanedSourceFiles =
        [
            "src/Autheris.Infrastructure/Security/DefaultEnvironmentSecretProvider.cs",
            "src/Autheris.Api/Middleware/ErrorSanitizingFilter.cs",
            "src/Autheris.Application/Security/EgressAllowlist.cs",
            "src/Autheris.Domain/Options/Security/OutboundEgressOptions.cs",
            "src/Autheris.Domain/Diagnostics/GatewayDiagnostics.cs",
            "src/Autheris.Api/Configuration/LegacySwitchGuard.cs",
            "src/Autheris.Application/Security/SecureOutboundHttp.cs",
            "src/Autheris.Application/Security/SsrfProtectionHandler.cs",
            "src/Autheris.Domain/Options/Security/ApiKeyOptions.cs",
            "src/Autheris.Api/Endpoints/WebhookEndpoints.cs"
        ];

        var srcViolations = new List<string>();
        foreach (var file in cleanedSourceFiles)
        {
            var text = RepositoryScan.ReadText(file);
            if (text.Contains("itsm", StringComparison.OrdinalIgnoreCase))
            {
                srcViolations.Add(file);
            }
        }
        srcViolations.ShouldBeEmpty($"Found ITSM references in cleaned source files: {string.Join(", ", srcViolations)}");
    }

    [Fact]
    public void No_differential_privacy_members()
    {
        typeof(Autheris.Application.Analytics.AggregationMetadata).GetProperty("NoiseApplied").ShouldBeNull();
        typeof(Autheris.Application.Analytics.AggregationMetadata).GetProperty("EpsilonConsumed").ShouldBeNull();
        typeof(Autheris.Application.Analytics.AggregationMetadata).GetProperty("RemainingEpsilon").ShouldBeNull();
        typeof(Autheris.Application.Analytics.AggregationResult).GetProperty("NoiseApplied").ShouldBeNull();

        var appAssembly = typeof(Autheris.Application.Analytics.GovernedAggregationService).Assembly;
        appAssembly.GetType("Autheris.Application.Analytics.NoisyCacheKey").ShouldBeNull();

        typeof(Autheris.Api.Errors.ApiErrorCodes).GetField("PrivacyBudgetExhausted").ShouldBeNull();

        var filterText = RepositoryScan.ReadText("src/Autheris.Api/Middleware/ErrorSanitizingFilter.cs");
        filterText.ShouldNotContain("PRIVACY_BUDGET_EXHAUSTED");

        var graphQlAssembly = typeof(Autheris.GraphQL.Types.ConsentRequestPayload).Assembly;
        foreach (var typeName in new[]
        {
            "Autheris.GraphQL.Catalog.AutherisTypedAggregationResult",
            "Autheris.GraphQL.Catalog.AggregateResultDto",
            "Autheris.GraphQL.Catalog.MetricResultDto"
        })
        {
            var type = graphQlAssembly.GetType(typeName);
            type.ShouldNotBeNull();
            type!.GetProperty("NoiseApplied").ShouldBeNull();
        }
    }

    [Fact]
    public void No_physical_key_chain_types_or_refresh_routes()
    {
        foreach (var typeName in new[]
        {
            "IPhysicalKeyRefreshService",
            "PhysicalKeyRefreshService",
            "IPhysicalIndexRepository",
            "IKeyIndexMetadataReader",
            "IPhysicalKeyCatalog",
            "PhysicalNonUniqueIndexResolver",
            "CatalogPhysicalIndexStore",
            "PhysicalKeyDirectionReconciler",
            "PhysicalIndexSync",
            "PostgreSqlKeyIndexMetadataReader",
            "SqlServerKeyIndexMetadataReader",
            "PhysicalIndexDefinition"
        })
        {
            Deleted_Types_Do_Not_Exist_In_Production_Assemblies(typeName);
        }

        typeof(Autheris.Domain.Model.TableMetadata).GetProperty("PhysicalIndexes").ShouldBeNull();

        var endpointsText = RepositoryScan.ReadText("src/Autheris.Api/Endpoints/CatalogApiEndpoints.cs");
        endpointsText.ShouldNotContain("refresh-physical-keys");
    }

    [Fact]
    public void No_finops_members_remain()
    {
        typeof(Autheris.Domain.Options.GatewayOptions).GetProperty("FinOps").ShouldBeNull();
        typeof(Autheris.Domain.Options.GatewaySections).GetField("FinOps").ShouldBeNull();
        typeof(Autheris.Api.Errors.ApiErrorCodes).GetField("FinOpsBudgetExceeded").ShouldBeNull();
    }

    [Theory]
    [InlineData("RecertificationEndpoints")]
    [InlineData("RecertificationService")]
    [InlineData("IRecertificationService")]
    [InlineData("RecertificationGovernorHostedService")]
    [InlineData("RecertificationStore")]
    [InlineData("IRecertificationRepository")]
    public void Recertification_types_gone(string typeName) =>
        Deleted_Types_Do_Not_Exist_In_Production_Assemblies(typeName);
}
