namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Identity.Validators;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.Security;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SubjectRoleOptionsValidatorTests
{
    private static IdentityRealmsOptions Options(Action<IdentityRealmConfigOptions>? tweak = null, params SubjectRoleMapping[] entries)
    {
        var realm = new IdentityRealmConfigOptions
        {
            Kind = IdentityRealmKind.GenericOidc,
            Issuers = ["https://issuer.example"],
            Audiences = ["autheris"],
            MetadataAddress = "https://issuer.example/.well-known/openid-configuration",
            UserKeyClaim = "sub",
            GroupSource = RealmGroupSource.Resolver,
            ResolverChain = ["subject-roles"],
            AllowedGatewayRoles = ["Consumer", "GovernanceAdmin"],
            SubjectRoles = entries.Length > 0 ? [.. entries] : [Entry("system:serviceaccount:data:dbt", "Consumer")]
        };
        tweak?.Invoke(realm);
        return new IdentityRealmsOptions { Realms = new(StringComparer.OrdinalIgnoreCase) { ["workload"] = realm } };
    }

    private static SubjectRoleMapping Entry(string subject, params string[] roles) => new() { Subject = subject, Roles = [.. roles] };

    private static bool Fails(IdentityRealmsOptions options) => new SubjectRoleOptionsValidator().Validate(null, options).Failed;

    [Fact]
    public void Valid_Configuration_Succeeds() => Fails(Options()).ShouldBeFalse();

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Startup_EmptySubject_Fails(string subject) => Fails(Options(null, Entry(subject, "Consumer"))).ShouldBeTrue();

    [Theory]
    [InlineData("*")]
    [InlineData("a?b")]
    [InlineData("a%b")]
    [InlineData("a[b")]
    [InlineData("a]b")]
    [InlineData("a^b")]
    [InlineData("a$b")]
    [InlineData("a|b")]
    public void Startup_WildcardCharacters_Fails(string subject) => Fails(Options(null, Entry(subject, "Consumer"))).ShouldBeTrue();

    [Fact]
    public void Startup_PaddedOrControlSubject_Fails()
    {
        Fails(Options(null, Entry(" a", "Consumer"))).ShouldBeTrue();
        Fails(Options(null, Entry("a\nb", "Consumer"))).ShouldBeTrue();
    }

    [Fact]
    public void Startup_DuplicateSubject_Fails() =>
        Fails(Options(null, Entry("a:b", "Consumer"), Entry("a:b", "GovernanceAdmin"))).ShouldBeTrue();

    [Fact]
    public void Startup_UnknownRole_Fails() => Fails(Options(null, Entry("a:b", "Wizard"))).ShouldBeTrue();

    [Theory]
    [InlineData("1")]
    [InlineData("2")]
    public void Startup_NumericRole_Fails(string role) => Fails(Options(null, Entry("a:b", role))).ShouldBeTrue();

    [Fact]
    public void Startup_RoleNotInAllowedGatewayRoles_Fails() => Fails(Options(null, Entry("a:b", "SecurityAuditor"))).ShouldBeTrue();

    [Fact]
    public void Startup_EmptyRoleList_Fails() => Fails(Options(null, Entry("a:b"))).ShouldBeTrue();

    [Fact]
    public void Startup_LimitsExceeded_Fails()
    {
        var many = Enumerable.Range(0, 33).Select(i => Entry($"s:{i}", "Consumer")).ToArray();
        Fails(Options(null, many)).ShouldBeTrue();
        Fails(Options(null, Entry("a:b", [.. Enumerable.Repeat("Consumer", 9)]))).ShouldBeTrue();
        Fails(Options(null, Entry(new string('x', 257), "Consumer"))).ShouldBeTrue();
    }

    [Fact]
    public void Startup_NonGenericOidcRealm_Fails() =>
        Fails(Options(r => r.Kind = IdentityRealmKind.EntraWorkforce)).ShouldBeTrue();

    [Fact]
    public void Startup_UserKeyClaimNotSub_Fails() => Fails(Options(r => r.UserKeyClaim = "oid")).ShouldBeTrue();

    [Fact]
    public void Startup_ChainWithoutSubjectRolesProvider_Fails() =>
        Fails(Options(r => r.ResolverChain = ["scim-store"])).ShouldBeTrue();

    [Fact]
    public void Startup_NonResolverGroupSource_Fails() => Fails(Options(r => r.GroupSource = RealmGroupSource.Token)).ShouldBeTrue();

    [Fact]
    public void Startup_GatewayAdminWithoutOptInFlag_Fails() =>
        Fails(Options(r => r.AllowedGatewayRoles = ["GatewayAdmin"], Entry("a:b", "GatewayAdmin"))).ShouldBeTrue();

    [Fact]
    public void Startup_GatewayAdminWithoutCeilingEntry_Fails() =>
        Fails(Options(r => r.AllowPrivilegedSubjectRoles = true, Entry("a:b", "GatewayAdmin"))).ShouldBeTrue();

    [Fact]
    public void Startup_GatewayAdminWithoutAudiences_Fails() =>
        Fails(Options(r =>
        {
            r.AllowedGatewayRoles = ["GatewayAdmin"];
            r.AllowPrivilegedSubjectRoles = true;
            r.Audiences = [];
        }, Entry("a:b", "GatewayAdmin"))).ShouldBeTrue();

    [Fact]
    public void Startup_GatewayAdminWithFlag_Succeeds() =>
        Fails(Options(r =>
        {
            r.AllowedGatewayRoles = ["GatewayAdmin"];
            r.AllowPrivilegedSubjectRoles = true;
        }, Entry("a:b", "GatewayAdmin"))).ShouldBeFalse();

    [Fact]
    public void Startup_PrivilegedFlagWithoutMapping_Fails() =>
        Fails(Options(r =>
        {
            r.SubjectRoles = [];
            r.AllowPrivilegedSubjectRoles = true;
        })).ShouldBeTrue();

    [Fact]
    public void Startup_FailureMessage_DoesNotEchoSubject()
    {
        var result = new SubjectRoleOptionsValidator().Validate(null, Options(null, Entry("secret:subject:value", "Wizard")));

        result.Failed.ShouldBeTrue();
        result.FailureMessage.ShouldNotContain("secret:subject:value");
    }

    [Fact]
    public void Startup_GenericOidcEmptyReadOnlyScopes_WarnsAndSucceeds()
    {
        var logger = new CapturingLogger<SubjectRoleOptionsValidator>();
        var validator = new SubjectRoleOptionsValidator(logger);

        var options = Options(r =>
        {
            r.SubjectRoles = [];
            r.ReadOnlyScopes = [];
        });

        validator.Validate(null, options).Succeeded.ShouldBeTrue();
        logger.Warnings.ShouldContain(w => w.Contains("ReadOnlyScopes", StringComparison.Ordinal) && w.Contains("workload", StringComparison.Ordinal));

        var noWarnLogger = new CapturingLogger<SubjectRoleOptionsValidator>();
        var noWarnValidator = new SubjectRoleOptionsValidator(noWarnLogger);
        noWarnValidator.Validate(null, Options(r => r.ReadOnlyScopes = null)).Succeeded.ShouldBeTrue();
        noWarnValidator.Validate(null, Options(r =>
        {
            r.Kind = IdentityRealmKind.EntraWorkforce;
            r.SubjectRoles = [];
            r.ReadOnlyScopes = [];
        })).Succeeded.ShouldBeTrue();
        noWarnLogger.Warnings.ShouldBeEmpty();
    }

    [Fact]
    public void GenericOidcRealm_WithoutMetadataAddress_Warns()
    {
        var logger = new CapturingLogger<SubjectRoleOptionsValidator>();

        new SubjectRoleOptionsValidator(logger).Validate(null, Options(r => r.MetadataAddress = null)).Succeeded.ShouldBeTrue();

        logger.Warnings.ShouldContain(w => w.Contains("MetadataAddress", StringComparison.Ordinal) && w.Contains("workload", StringComparison.Ordinal));
    }
}
