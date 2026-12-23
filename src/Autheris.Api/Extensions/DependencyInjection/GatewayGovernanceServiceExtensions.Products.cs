namespace Autheris.Api.Extensions.DependencyInjection;

using Autheris.Application.Governance.Ownership;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.State;
using Autheris.Application.VirtualFilters;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

public static partial class GatewayGovernanceServiceExtensions
{
    /// <summary>Data products: creation authority, product-owner rules, base-owner notification and column classification.</summary>
    private static void AddDataProducts(IServiceCollection services)
    {
        services.AddSingleton<Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader>(sp => new Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader(sp.GetRequiredService<IClassificationRepository>()));
        services.AddSingleton<IProductCatalogColumns>(sp => new ProductCatalogColumns(sp.GetRequiredService<ITableMetadataRepository>(), sp.GetRequiredService<Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader>()));
        // the catalog object is persisted by the governance store; a host without it keeps products unpersisted (fail closed)
        services.AddSingleton<IOnDemandProductStore>(sp => new Autheris.Infrastructure.Persistence.Products.OnDemandProductStore(sp.GetRequiredService<Autheris.Infrastructure.Persistence.IGovernanceDbSession>()));
        services.AddSingleton<IProductCatalogObjectWriter>(sp => new Autheris.Infrastructure.Persistence.Products.ProductCatalogObjectWriter(sp.GetRequiredService<Autheris.Infrastructure.Persistence.IGovernanceDbSession>()));
        services.AddSingleton<IProductCatalogStore>(sp => new ProductCatalogStore(
            sp.GetRequiredService<IProductCatalogObjectWriter>(),
            sp.GetRequiredService<Autheris.Application.Governance.Classification.IColumnClassificationService>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IProcedureRegistry>()));
        services.AddScoped<IProductReadAccess, ProductReadAccess>();
        // the listing cursor is encrypted, never plaintext: Data Protection comes from AddAutherisGovernance, the only caller of this method,
        // and the protector cannot be built without it
        services.AddSingleton<IProductCursorProtector, Autheris.Api.Security.DataProtectionProductCursorProtector>();
        // refresh times come from the stage 1 loader when the table cache is enabled; without it no product has a result
        services.AddScoped(sp => new ProductDiscoveryService(
            sp.GetRequiredService<IDataProductRepository>(),
            sp.GetRequiredService<IProductReadAccess>(),
            sp.GetService<IProductRefreshTimes>() ?? NoProductRefreshTimes.Instance,
            sp.GetRequiredService<IProductCursorProtector>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<ProductUsageTracker>()));
        services.AddSingleton(sp => new ViewDowngradeGuard(
            sp.GetRequiredService<IGovernanceCapabilities>(),
            sp.GetRequiredService<IAuditWriter>(),
            sp.GetService<TimeProvider>()));
        services.AddSingleton(sp => new ProductAuthorityService(
            sp.GetRequiredService<IContainerOwnership>(),
            sp.GetRequiredService<IDataProductRepository>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<IGovernanceCapabilities>(),
            sp.GetService<IGovernanceDomainRepository>(),
            sp.GetService<ITableMetadataRepository>()));
        services.AddSingleton(sp => new DataProductService(
            sp.GetRequiredService<IDataProductRepository>(),
            sp.GetRequiredService<ProductAuthorityService>(),
            sp.GetRequiredService<IProductCatalogColumns>(),
            sp.GetRequiredService<TrinoSqlEngine.ISqlEngine>(),
            sp.GetRequiredService<IContainerOwnership>(),
            sp.GetRequiredService<IAuditWriter>(),
            sp.GetRequiredService<IConsentEventOutbox>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<ILogger<DataProductService>>(),
            sp.GetService<IProductCatalogStore>(),
            sp.GetService<ViewDowngradeGuard>(),
            sp.GetService<Autheris.Application.Governance.Policy.IAccessPolicySettingsProvider>(),
            null,
            sp.GetService<Autheris.Application.Governance.Caching.IGovernanceWriteInvalidator>(),
            sp.GetService<IConsentRepository>() is { } consentRepo
                ? new Autheris.Application.Governance.Grants.OwnerGrantSynchronizer(
                    consentRepo,
                    sp.GetService<ITableMetadataRepository>(),
                    timeProvider: sp.GetService<TimeProvider>())
                : null,
            sp.GetRequiredService<IProductCursorProtector>()));
        services.AddSingleton(sp => new Autheris.Application.Governance.Grants.ContainerOwnerGrantReconciler(
            new Autheris.Application.Governance.Grants.OwnerGrantSynchronizer(
                sp.GetRequiredService<IConsentRepository>(),
                sp.GetRequiredService<ITableMetadataRepository>(),
                timeProvider: sp.GetService<TimeProvider>()),
            sp.GetRequiredService<IGovernanceDomainRepository>(),
            sp.GetRequiredService<ITableMetadataRepository>(),
            sp.GetRequiredService<Autheris.Application.Governance.Protection.TableContainerResolver>(),
            sp.GetRequiredService<IDataProductRepository>(),
            sp.GetRequiredService<IAuditWriter>(),
            sp.GetRequiredService<ILogger<Autheris.Application.Governance.Grants.ContainerOwnerGrantReconciler>>(),
            sp.GetService<TimeProvider>()));
        services.AddScoped<Autheris.Application.Governance.Grants.OwnerGrantReconcileJob>();
        services.AddHostedService<Autheris.Application.Governance.Grants.OwnerGrantReconcileService>();
        services.AddSingleton(sp => new ProductSyncService(
            sp.GetRequiredService<DataProductService>(),
            sp.GetRequiredService<IDataProductRepository>(),
            sp.GetRequiredService<IAuditWriter>(),
            sp.GetService<IProcedureRegistry>(),
            sp.GetService<TimeProvider>(),
            sp.GetService<ProcedureDefinitionLoader>(),
            sp.GetService<IProcedureDefinitionRepository>(),
            sp.GetService<ITableMetadataRepository>(),
            sp.GetService<IVirtualFilterSnapshotProvider>(),
            sp.GetService<IGovernanceDomainRepository>(),
            sp.GetService<Autheris.Application.Governance.Caching.IGovernanceWriteInvalidator>(),
            sp.GetService<ILogger<ProductSyncService>>()));
        services.AddSingleton(sp => new ProductSyncWebhookService(
            sp.GetService<IKeyVaultSecretProvider>(),
            sp.GetService<IDistributedClusterStateProvider>(),
            sp.GetRequiredService<IAuditWriter>(),
            sp.GetService<TimeProvider>()));
    }
}
