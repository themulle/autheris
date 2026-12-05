namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Tests.Common;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Products;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

internal static class OriginVisibilityTestSupport
{
    private static readonly Sid Owner = new("S-1-5-21-900-100-10");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    public static async Task<(DataProduct Product, TableMetadata Meta)> AddViewProductAsync(
        InMemoryDataProductRepository products,
        FakeDiscoveryTableRepository tables,
        TenantId tenant,
        string schema,
        string name,
        params TableIdentifier[] bases)
    {
        var definition = "SELECT 1 FROM " + string.Join(", ", bases);
        var product = new DataProduct(
            Id: Guid.NewGuid(),
            Tenant: tenant,
            Schema: schema,
            Name: name,
            Kind: DataProductKind.View,
            Definition: definition,
            DefinitionHash: ProductDefinitions.Hash(definition),
            BaseObjects: bases,
            Columns: [],
            CreatedBy: Owner,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "View product",
            OwnerGroupSid: Owner,
            Visibility: CatalogVisibilityMode.Open);
        await products.CreateProductAsync(
            product,
            new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, Owner, product.Authority, Now));
        var meta = ProductCatalogProjector.Project(product, Now, Now);
        tables.Tables.Add(meta);
        return (product, meta);
    }

    public static DiscoveryService CreateService(
        FakeDiscoveryTableRepository tables,
        InMemoryDataProductRepository products,
        Autheris.Application.Procedures.Interfaces.IProcedureRegistry? registry = null) =>
        new(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance,
            productRepository: products,
            procedureRegistry: registry);
}
