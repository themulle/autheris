namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SubgraphResultMaskerFailClosedSecurityTests
{
    private static ClaimsPrincipal ReaderPrincipal() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"),
            new Claim("tenant_id", "tenant-a"),
            new Claim(ClaimTypes.Role, "Reader")
        ], "Bearer"));

    [Fact]
    public void FederationOptions_DefaultMaskUnknownSensitiveScalars_IsTrueByDefault()
    {
        var defaults = new FederationOptions();
        defaults.DefaultMaskUnknownSensitiveScalars.ShouldBeTrue();
    }

    [Fact]
    public async Task CatalogLookupFails_WithDefaultOptions_MasksUnknownNonIdentifierScalars()
    {
        var options = Options.Create(new GatewayOptions
        {
            Federation = new FederationOptions
            {
                Enabled = true,
                EnableResultMasking = true
            }
        });

        var masker = new SubgraphResultMasker(
            new FakeMaskingProvider(),
            options,
            NullLogger<SubgraphResultMasker>.Instance,
            catalog: new ThrowingMaskingCatalog());

        var payload = new Dictionary<string, object?>
        {
            ["id"] = "pat-1",
            ["customerId"] = "cust-99",
            ["__typename"] = "Patient",
            ["dob"] = "1985-04-12",
            ["diagnosisText"] = "Type 2 diabetes",
            ["name"] = "Alice Example",
            ["nested"] = new Dictionary<string, object?>
            {
                ["recordId"] = "rec-7",
                ["freeTextNote"] = "Confidential note"
            }
        };

        var masked = await masker.MaskResultDataAsync(payload, ReaderPrincipal(), null) as IReadOnlyDictionary<string, object?>;

        masked.ShouldNotBeNull();
        masked["id"].ShouldBe("pat-1");
        masked["customerId"].ShouldBe("cust-99");
        masked["__typename"].ShouldBe("Patient");
        masked["dob"].ShouldBe("[MASKED]");
        masked["diagnosisText"].ShouldBe("[MASKED]");
        masked["name"].ShouldBe("[MASKED]");

        var nested = masked["nested"] as IReadOnlyDictionary<string, object?>;
        nested.ShouldNotBeNull();
        nested["recordId"].ShouldBe("rec-7");
        nested["freeTextNote"].ShouldBe("[MASKED]");
    }

    private sealed class FakeMaskingProvider : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => "[MASKED]";
    }

    private sealed class ThrowingMaskingCatalog : IFederatedMaskingCatalog
    {
        public ValueTask<IReadOnlyDictionary<string, MaskingRule>> GetClassificationsAsync(TenantId tenant, CancellationToken ct = default)
            => throw new InvalidOperationException("Catalog storage unavailable");
    }
}
