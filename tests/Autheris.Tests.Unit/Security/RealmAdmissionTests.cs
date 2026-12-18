namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity;
using Autheris.Application.Identity.Validators;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Realm admission filter and the workforce/customer audience mix guard: both replace admission gates that the former tenant
/// resolution provided and must fail closed.
/// </summary>
[Trait("Category", "Security")]
public sealed class RealmAdmissionTests
{
    private const string Issuer = "https://issuer.example";
    private const string AdmissionClaim = "tid";

    private static IdentityRealmsOptions AdmissionRealmOptions(params string[] allowedValues)
    {
        var options = new IdentityRealmsOptions { DefaultRealm = "workforce" };
        options.Realms["workforce"] = new IdentityRealmConfigOptions
        {
            Kind = IdentityRealmKind.EntraWorkforce,
            Issuers = [Issuer],
            GroupSource = RealmGroupSource.Token,
            Admission = new RealmAdmissionOptions { ClaimName = AdmissionClaim, AllowedValues = [.. allowedValues] },
        };
        return options;
    }

    private static IdentityRealmRegistry Registry(IdentityRealmsOptions options)
    {
        IdentityRealmOptionsValidator.Validate(options);
        var registry = new IdentityRealmRegistry();
        registry.Initialize(options);
        return registry;
    }

    private static ClaimsPrincipal Raw(params Claim[] claims) =>
        new(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"), new Claim("sub", "user-1"), new Claim("iss", Issuer), .. claims],
            "Bearer"));

    private static Task<ClaimsPrincipal> ProcessAsync(IdentityRealmRegistry registry, ClaimsPrincipal raw) =>
        TestIdentityPipeline.Create(registry).ProcessAsync(raw, "Bearer", null, CancellationToken.None).AsTask();

    private static IdentityRealmsOptions MixedRealmOptions(IdentityRealmKind workforceKind, IdentityRealmKind customerKind, bool allowMixed)
    {
        var options = new IdentityRealmsOptions { AllowMixedAudiences = allowMixed };
        options.Realms["staff"] = new IdentityRealmConfigOptions { Kind = workforceKind, Issuers = ["https://staff.example"] };
        options.Realms["shop"] = new IdentityRealmConfigOptions { Kind = customerKind, Issuers = ["https://shop.example"] };
        return options;
    }

    private static IdentityRealmsOptions ResolveThroughOptionsPipeline(IdentityRealmsOptions configured)
    {
        var services = new ServiceCollection();
        services.AddOptions<IdentityRealmsOptions>()
            .Configure(o =>
            {
                o.AllowMixedAudiences = configured.AllowMixedAudiences;
                foreach (var (id, realm) in configured.Realms)
                {
                    o.Realms[id] = realm;
                }
            });
        services.AddSingleton<IValidateOptions<IdentityRealmsOptions>, IdentityRealmOptionsValidator>();
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<IdentityRealmsOptions>>().Value;
    }

    [Fact]
    public async Task RealmAdmission_UnlistedClaimValue_Denied()
    {
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        registry.GetRealm("workforce")!.Admission.ShouldNotBeNull();
        var result = await ProcessAsync(registry, Raw(new Claim(AdmissionClaim, "directory-b")));

        result.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_MissingClaim_Denied()
    {
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        var result = await ProcessAsync(registry, Raw());

        result.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_ConflictingClaimValues_Denied()
    {
        var registry = Registry(AdmissionRealmOptions("directory-a", "directory-b"));

        var result = await ProcessAsync(registry, Raw(new Claim(AdmissionClaim, "directory-a"), new Claim(AdmissionClaim, "directory-b")));

        result.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_ValueDiffersOnlyInCase_Denied()
    {
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        var result = await ProcessAsync(registry, Raw(new Claim(AdmissionClaim, "DIRECTORY-A")));

        result.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_ListedClaimValue_Admitted()
    {
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        var result = await ProcessAsync(registry, Raw(new Claim(AdmissionClaim, "directory-a")));

        result.Identity!.IsAuthenticated.ShouldBeTrue();
    }

    [Fact]
    public async Task RealmAdmission_ShortClaimNameTid_MatchesMappedEntraTenantIdUri()
    {
        const string mappedTenantIdClaim = "http://schemas.microsoft.com/identity/claims/tenantid";
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        var admitted = await ProcessAsync(registry, Raw(new Claim(mappedTenantIdClaim, "directory-a")));
        var denied = await ProcessAsync(registry, Raw(new Claim(mappedTenantIdClaim, "directory-b")));

        admitted.Identity!.IsAuthenticated.ShouldBeTrue();
        denied.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_MappedEntraTenantIdUri_MatchesShortClaimNameTid()
    {
        const string mappedTenantIdClaim = "http://schemas.microsoft.com/identity/claims/tenantid";
        var options = AdmissionRealmOptions("directory-a");
        options.Realms["workforce"].Admission!.ClaimName = mappedTenantIdClaim;
        var registry = Registry(options);

        var result = await ProcessAsync(registry, Raw(new Claim("tid", "directory-a")));

        result.Identity!.IsAuthenticated.ShouldBeTrue();
    }

    [Fact]
    public async Task RealmAdmission_ConflictingShortAndMappedClaimValues_Denied()
    {
        const string mappedTenantIdClaim = "http://schemas.microsoft.com/identity/claims/tenantid";
        var registry = Registry(AdmissionRealmOptions("directory-a", "directory-b"));

        var result = await ProcessAsync(
            registry,
            Raw(new Claim("tid", "directory-a"), new Claim(mappedTenantIdClaim, "directory-b")));

        result.Identity!.IsAuthenticated.ShouldBeFalse();
    }

    [Fact]
    public async Task RealmAdmission_MatchingShortAndMappedClaimValues_Admitted()
    {
        const string mappedTenantIdClaim = "http://schemas.microsoft.com/identity/claims/tenantid";
        var registry = Registry(AdmissionRealmOptions("directory-a"));

        var result = await ProcessAsync(
            registry,
            Raw(new Claim("tid", "directory-a"), new Claim(mappedTenantIdClaim, "directory-a")));

        result.Identity!.IsAuthenticated.ShouldBeTrue();
    }

    [Fact]
    public async Task RealmAdmission_ShortClaimNameOid_MatchesMappedObjectIdentifierUri()
    {
        const string mappedObjectIdClaim = "http://schemas.microsoft.com/identity/claims/objectidentifier";
        var options = AdmissionRealmOptions("obj-1");
        options.Realms["workforce"].Admission!.ClaimName = "oid";
        var registry = Registry(options);

        var result = await ProcessAsync(registry, Raw(new Claim(mappedObjectIdClaim, "obj-1")));

        result.Identity!.IsAuthenticated.ShouldBeTrue();
    }

    [Fact]
    public async Task RealmAdmission_NotConfigured_AdmitsAuthenticatedPrincipal()
    {
        var options = AdmissionRealmOptions();
        options.Realms["workforce"].Admission = null;
        var registry = Registry(options);

        registry.GetRealm("workforce")!.Admission.ShouldBeNull();
        var result = await ProcessAsync(registry, Raw());

        result.Identity!.IsAuthenticated.ShouldBeTrue();
    }

    [Fact]
    public void RealmAdmission_ClaimNameWithoutValues_FailsStartup()
    {
        var options = AdmissionRealmOptions();

        Should.Throw<ValidationException>(() => IdentityRealmOptionsValidator.Validate(options));
        Should.Throw<InvalidOperationException>(() => new IdentityRealmRegistry().Initialize(options));
    }

    [Fact]
    public void RealmAdmission_ValuesWithoutClaimName_FailsStartup()
    {
        var options = AdmissionRealmOptions("directory-a");
        options.Realms["workforce"].Admission!.ClaimName = " ";

        Should.Throw<ValidationException>(() => IdentityRealmOptionsValidator.Validate(options));
        Should.Throw<InvalidOperationException>(() => new IdentityRealmRegistry().Initialize(options));
    }

    [Fact]
    public void RealmAdmission_EmptyAllowedValue_FailsStartup()
    {
        var options = AdmissionRealmOptions("directory-a", "");

        Should.Throw<ValidationException>(() => IdentityRealmOptionsValidator.Validate(options));
        Should.Throw<InvalidOperationException>(() => new IdentityRealmRegistry().Initialize(options));
    }

    [Theory]
    [InlineData(IdentityRealmKind.EntraWorkforce, IdentityRealmKind.EntraExternalId)]
    [InlineData(IdentityRealmKind.EntraWorkforce, IdentityRealmKind.AzureAdB2C)]
    [InlineData(IdentityRealmKind.Adfs, IdentityRealmKind.Customer)]
    [InlineData(IdentityRealmKind.Kerberos, IdentityRealmKind.EntraExternalId)]
    public void MixedWorkforceAndCustomerRealms_WithoutOptIn_FailStartup(IdentityRealmKind workforceKind, IdentityRealmKind customerKind)
    {
        var options = MixedRealmOptions(workforceKind, customerKind, allowMixed: false);

        var result = new IdentityRealmOptionsValidator().Validate(null, options);

        result.Failed.ShouldBeTrue();
        result.FailureMessage!.ShouldContain("AllowMixedAudiences");
        Should.Throw<OptionsValidationException>(() => ResolveThroughOptionsPipeline(options));
    }

    [Fact]
    public void MixedWorkforceAndCustomerRealms_WorkforceRealmIdWithOtherKind_FailStartup()
    {
        var options = new IdentityRealmsOptions();
        options.Realms["workforce-entra"] = new IdentityRealmConfigOptions { Kind = IdentityRealmKind.GenericOidc };
        options.Realms["shop"] = new IdentityRealmConfigOptions { Kind = IdentityRealmKind.Customer };

        new IdentityRealmOptionsValidator().Validate(null, options).Failed.ShouldBeTrue();
    }

    [Fact]
    public void MixedWorkforceAndCustomerRealms_WithOptIn_PassStartup()
    {
        var options = MixedRealmOptions(IdentityRealmKind.EntraWorkforce, IdentityRealmKind.EntraExternalId, allowMixed: true);

        new IdentityRealmOptionsValidator().Validate(null, options).Succeeded.ShouldBeTrue();
        ResolveThroughOptionsPipeline(options).Realms.Count.ShouldBe(2);
    }

    [Theory]
    [InlineData(IdentityRealmKind.EntraWorkforce)]
    [InlineData(IdentityRealmKind.EntraExternalId)]
    public void SingleAudienceRealms_WithoutOptIn_PassStartup(IdentityRealmKind kind)
    {
        var options = new IdentityRealmsOptions
        {
            Realms = new Dictionary<string, IdentityRealmConfigOptions>(StringComparer.OrdinalIgnoreCase)
            {
                ["one"] = new() { Kind = kind },
                ["two"] = new() { Kind = kind },
            },
        };

        new IdentityRealmOptionsValidator().Validate(null, options).Succeeded.ShouldBeTrue();
    }
}
