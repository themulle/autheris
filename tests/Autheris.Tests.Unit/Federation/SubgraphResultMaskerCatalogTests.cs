#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Federation;
using HotChocolate.Language;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SubgraphResultMaskerCatalogTests
{
    private static readonly ClaimsPrincipal Reader = ReaderFor();

    private static ClaimsPrincipal ReaderFor() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.Role, "Reader")], "TestAuth"));

    private static IFederatedMaskingCatalog CatalogWith(params string[] sensitiveNormalizedNames)
    {
        var catalog = Substitute.For<IFederatedMaskingCatalog>();
        catalog.GetClassificationsAsync(Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var map = new Dictionary<string, MaskingRule>();
                {
                    foreach (var n in sensitiveNormalizedNames)
                    {
                        map[n] = new MaskingRule { RuleType = "REDACT" };
                    }
                }
                return new ValueTask<IReadOnlyDictionary<string, MaskingRule>>(map);
            });
        return catalog;
    }

    private static SubgraphResultMasker CreateMasker(
        IFederatedMaskingCatalog? catalog,
        FederationOptions? federation = null)
    {
        var provider = Substitute.For<IColumnMaskingProvider>();
        provider.MaskValue(Arg.Any<string>(), Arg.Any<object?>(), Arg.Any<MaskingRule>()).Returns("[MASKED]");
        var options = Options.Create(new GatewayOptions
        {
            Federation = federation ?? new FederationOptions { Enabled = true, EnableResultMasking = true }
        });
        return new SubgraphResultMasker(provider, options, NullLogger<SubgraphResultMasker>.Instance, catalog);
    }

    private static Dictionary<string, object?> Row(params (string Key, object? Value)[] fields)
    {
        var d = new Dictionary<string, object?>();
        foreach (var (k, v) in fields) d[k] = v;
        return d;
    }

    [Fact]
    public async Task MaskResultData_FieldClassifiedSensitiveInCatalog_IsMasked_EvenWithoutNameMatch()
    {
        var masker = CreateMasker(CatalogWith("loyaltycode"));
        var data = Row(("loyaltyCode", "LC-1"), ("name", "Acme"));

        var result = await masker.MaskResultDataAsync(data, Reader, null) as IReadOnlyDictionary<string, object?>;

        result.ShouldNotBeNull();
        result["loyaltyCode"].ShouldBe("[MASKED]");
        result["name"].ShouldBe("Acme");
    }

    [Fact]
    public async Task MaskResultData_UnderscoreCatalogName_MatchesCamelCaseField()
    {
        var masker = CreateMasker(CatalogWith(FederatedFieldName.Normalize("loyalty_code")));

        var result = await masker.MaskResultDataAsync(Row(("loyaltyCode", "LC-1")), Reader, null) as IReadOnlyDictionary<string, object?>;

        result!["loyaltyCode"].ShouldBe("[MASKED]");
    }

    [Fact]
    public async Task MaskResultData_HeuristicFieldsRemainMasked_WithCatalogPresent()
    {
        var masker = CreateMasker(CatalogWith());

        var result = await masker.MaskResultDataAsync(Row(("userEmail", "a@b.c"), ("taxNumber", "12345"), ("passportNo", "X1")), Reader, null) as IReadOnlyDictionary<string, object?>;

        result!["userEmail"].ShouldBe("[MASKED]");
        result["taxNumber"].ShouldBe("[MASKED]");
        result["passportNo"].ShouldBe("[MASKED]");
    }

    [Fact]
    public async Task ConfigMap_OverridesHeuristic()
    {
        var federation = new FederationOptions
        {
            Enabled = true,
            EnableResultMasking = true,
            FieldClassifications = new Dictionary<string, string>
            {
                ["crm.Customer.contactEmail"] = "NONE",
                ["crm.Customer.nickname"] = "REDACT"
            }
        };
        var masker = CreateMasker(CatalogWith(), federation);

        var result = await masker.MaskResultDataAsync(Row(("contactEmail", "a@b.c"), ("nickname", "bob")), Reader, null) as IReadOnlyDictionary<string, object?>;

        result!["contactEmail"].ShouldBe("a@b.c");
        result["nickname"].ShouldBe("[MASKED]");
    }

    [Fact]
    public async Task CatalogLookupFails_FallsBackToHeuristic()
    {
        var catalog = Substitute.For<IFederatedMaskingCatalog>();
        catalog.GetClassificationsAsync(Arg.Any<CancellationToken>())
            .Returns<ValueTask<IReadOnlyDictionary<string, MaskingRule>>>(_ => throw new InvalidOperationException("catalog down"));
        var federation = new FederationOptions
        {
            Enabled = true,
            EnableResultMasking = true,
            DefaultMaskUnknownSensitiveScalars = false
        };
        var masker = CreateMasker(catalog, federation);

        var result = await masker.MaskResultDataAsync(Row(("userEmail", "a@b.c"), ("name", "Acme")), Reader, null) as IReadOnlyDictionary<string, object?>;

        result!["userEmail"].ShouldBe("[MASKED]");
        result["name"].ShouldBe("Acme");
    }

    [Fact]
    public async Task CatalogLookupFails_WithDefaultMaskUnknownScalars_MasksNonIdentifierScalars()
    {
        var catalog = Substitute.For<IFederatedMaskingCatalog>();
        catalog.GetClassificationsAsync(Arg.Any<CancellationToken>())
            .Returns<ValueTask<IReadOnlyDictionary<string, MaskingRule>>>(_ => throw new InvalidOperationException("catalog down"));
        var federation = new FederationOptions { Enabled = true, EnableResultMasking = true, DefaultMaskUnknownSensitiveScalars = true };
        var masker = CreateMasker(catalog, federation);

        var data = Row(("id", "1"), ("customerId", "2"), ("loyaltyCode", "LC-1"), ("nested", Row(("note", "x"))));
        var result = await masker.MaskResultDataAsync(data, Reader, null) as IReadOnlyDictionary<string, object?>;

        result!["id"].ShouldBe("1");
        result["customerId"].ShouldBe("2");
        result["loyaltyCode"].ShouldBe("[MASKED]");
        ((IReadOnlyDictionary<string, object?>)result["nested"]!)["note"].ShouldBe("[MASKED]");
    }

    [Fact]
    public async Task Admin_masked_like_every_other_caller()
    {
        var masker = CreateMasker(CatalogWith("loyaltycode"));
        var admin = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Role, "GovernanceAdmin")], "TestAuth"));

        var result = await masker.MaskResultDataAsync(Row(("loyaltyCode", "LC-1")), admin, null) as IReadOnlyDictionary<string, object?>;

        result!["loyaltyCode"].ShouldBe("[MASKED]");
    }

    [Fact]
    public async Task CatalogFederatedMaskingCatalog_MapsSensitiveColumns_AndCaches()
    {
        var repo = Substitute.For<ITableMetadataRepository>();
        var table = new TableMetadata
        {
            Columns =
            [
                new TableColumn { ColumnName = "loyalty_code" },
                new TableColumn { ColumnName = "note" },
                new TableColumn { ColumnName = "pin" }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["pin"] = new MaskingRule { RuleType = "NULLIFY" } }
        }.WithPii("loyalty_code");
        repo.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([table]));
        Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(repo);
        var options = Options.Create(new GatewayOptions { Federation = new FederationOptions { CatalogMaskingCacheSeconds = 60 } });
        var catalog = new CatalogFederatedMaskingCatalog(repo, options, new Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader(new Autheris.Tests.Unit.Governance.Classification.TestInMemoryClassificationStore()));

        var map = await catalog.GetClassificationsAsync();
        await catalog.GetClassificationsAsync();

        map.ShouldContainKey("loyaltycode");
        map["pin"].RuleType.ShouldBe("NULLIFY");
        map.ShouldNotContainKey("note");
        await repo.Received(1).QueryTablesAsync(
            Arg.Any<Autheris.Application.Catalog.CatalogTableQuery>(),
            Arg.Any<CancellationToken>());

        await catalog.GetClassificationsAsync();
        await repo.Received(1).QueryTablesAsync(
            Arg.Any<Autheris.Application.Catalog.CatalogTableQuery>(),
            Arg.Any<CancellationToken>());
    }

    /// <summary>The map follows the column policy of the decision point, which also knows the classifications and mask overrides of the local scope.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task CatalogFederatedMaskingCatalog_MapsLocallyProtectedColumns()
    {
        TableColumn Column(string name) => new() { Id = Guid.NewGuid(), ColumnName = name };
        var (margin, bonus, note) = (Column("margin"), Column("bonus"), Column("note"));
        var repo = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = new TableIdentifier("erp", "dbo", "orders"),
            Table = new Table { SourceName = "erp", SchemaName = "dbo", TableName = "orders", IsActive = true },
            Columns = [margin, bonus, note],
        });
        var store = new Autheris.Tests.Unit.Governance.Classification.TestInMemoryClassificationStore();
        store.ColumnClassifications.Add(new ColumnClassification
        {
            Scope = ClassificationScopes.Local, TableColumnId = margin.Id.ToString(), Code = "FINANCIAL", Source = "OWNER", AssignedAt = DateTimeOffset.UnixEpoch,
        });
        store.ColumnClassifications.Add(new ColumnClassification
        {
            Scope = ClassificationScopes.Local, TableColumnId = note.Id.ToString(), Code = ClassificationScopes.PublicCode, Source = "OWNER", AssignedAt = DateTimeOffset.UnixEpoch,
        });

        var map = await new CatalogFederatedMaskingCatalog(
            repo, Options.Create(new GatewayOptions()), new Autheris.Application.Policy.Classification.EffectiveColumnClassificationReader(store)).GetClassificationsAsync();

        map.Keys.ShouldBe(["margin"]);
    }
}
