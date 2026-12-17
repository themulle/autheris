namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class IdentityFactsReaderTests
{
    private const string Tenant = "11111111-2222-3333-4444-555555555555";
    private const string OtherTenant = "99999999-2222-3333-4444-555555555555";
    private static readonly string Issuer = $"https://login.microsoftonline.com/{Tenant}/v2.0";

    private static IdentityFacts Read(params Claim[] claims) => IdentityFactsReader.Read(claims);

    [Fact]
    public void Tenant_binding_requires_matching_tid_and_entra_issuer()
    {
        Read(new Claim("tid", Tenant), new Claim("iss", Issuer)).TenantBoundEntraTenantId.ShouldBe(Guid.Parse(Tenant));
        Read(new Claim("http://schemas.microsoft.com/identity/claims/tenantid", Tenant), new Claim("iss", $"https://sts.windows.net/{Tenant}/"))
            .TenantBoundEntraTenantId.ShouldBe(Guid.Parse(Tenant));
    }

    [Theory]
    [InlineData(OtherTenant, "https://login.microsoftonline.com/" + Tenant + "/v2.0")]
    [InlineData(Tenant, "http://login.microsoftonline.com/" + Tenant + "/v2.0")]
    [InlineData(Tenant, "https://login.example.com/" + Tenant + "/v2.0")]
    [InlineData("not-a-guid", "https://login.microsoftonline.com/" + Tenant + "/v2.0")]
    [InlineData("00000000-0000-0000-0000-000000000000", "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0")]
    public void Tenant_binding_fails_closed(string tid, string issuer) =>
        Read(new Claim("tid", tid), new Claim("iss", issuer)).TenantBoundEntraTenantId.ShouldBeNull();

    [Fact]
    public void Conflicting_tid_or_issuer_values_yield_no_binding_and_no_issuer()
    {
        Read(new Claim("tid", Tenant), new Claim("tid", OtherTenant), new Claim("iss", Issuer)).TenantBoundEntraTenantId.ShouldBeNull();

        var facts = Read(new Claim("tid", Tenant), new Claim("iss", Issuer), new Claim("iss", "https://evil.example/"));
        facts.Issuer.ShouldBeNull();
        facts.TenantBoundEntraTenantId.ShouldBeNull();
    }

    [Fact]
    public void Guest_indicators_are_detected()
    {
        Read(new Claim("acct", "1")).IsGuest.ShouldBeTrue();
        Read(new Claim("upn", "alice_contoso.com#EXT#@fabrikam.onmicrosoft.com")).IsGuest.ShouldBeTrue();
        Read(new Claim("idp", OtherTenant), new Claim("iss", Issuer)).IsGuest.ShouldBeTrue();
        Read(new Claim("idp", "https://sts.windows.net/" + OtherTenant + "/"), new Claim("iss", Issuer)).IsGuest.ShouldBeTrue();
        Read(new Claim("idp", "live.com")).IsGuest.ShouldBeTrue();
        Read(new Claim("idp", Tenant), new Claim("iss", Issuer)).IsGuest.ShouldBeFalse();
        Read(new Claim("acct", "0"), new Claim("iss", Issuer)).IsGuest.ShouldBeFalse();
    }

    [Fact]
    public void Subject_kind_follows_the_app_markers_and_never_a_forged_pipeline_marker()
    {
        Read(new Claim("idtyp", "app")).SubjectKind.ShouldBe(IdentitySubjectKind.ServicePrincipal);
        Read(new Claim("gty", "client_credentials")).SubjectKind.ShouldBe(IdentitySubjectKind.ServicePrincipal);
        Read(new Claim("azp", "client-a")).SubjectKind.ShouldBe(IdentitySubjectKind.ServicePrincipal);
        Read(new Claim("autheris:subject_kind", "sp", ClaimValueTypes.String, IdentityClaimIssuers.Pipeline)).SubjectKind
            .ShouldBe(IdentitySubjectKind.ServicePrincipal);

        Read(new Claim("autheris:subject_kind", "sp")).SubjectKind.ShouldBe(IdentitySubjectKind.User);
        Read(new Claim("azp", "client-a"), new Claim("scp", "user_impersonation")).SubjectKind.ShouldBe(IdentitySubjectKind.User);
        Read(new Claim("azp", "client-a"), new Claim("upn", "alice@contoso.com")).SubjectKind.ShouldBe(IdentitySubjectKind.User);
    }

    [Fact]
    public void Client_id_is_set_only_when_all_client_claims_agree()
    {
        Read(new Claim("azp", "client-a"), new Claim("appid", "CLIENT-A")).ClientId.ShouldBe("client-a");

        var conflict = Read(new Claim("azp", "client-a"), new Claim("appid", "client-b"));
        conflict.ClientId.ShouldBeNull();
        conflict.HasConflictingClientIds.ShouldBeTrue();

        Read().ClientId.ShouldBeNull();
    }

    [Fact]
    public void Realm_kind_is_read_from_the_pipeline_issued_claim_only()
    {
        Read(new Claim("autheris:realm_kind", "EntraWorkforce", ClaimValueTypes.String, IdentityClaimIssuers.Pipeline))
            .PipelineRealmKind.ShouldBe(IdentityRealmKind.EntraWorkforce);
        Read(new Claim("autheris:realm_kind", "EntraWorkforce")).PipelineRealmKind.ShouldBeNull();
    }

    [Fact]
    public void Audiences_scopes_and_account_type_are_collected()
    {
        var facts = Read(new Claim("aud", "api://a"), new Claim("aud", " "), new Claim("scp", "Sql.Read Sql.Write"), new Claim("acct", "0"));
        facts.Audiences.ShouldBe(["api://a"]);
        facts.Scopes.ShouldContain("Sql.Read");
        facts.AccountType.ShouldBe("0");
    }

    [Fact]
    public void Context_facts_merge_context_claims_and_principal_claims()
    {
        var subject = new SecurityPrincipalContext
        {
            UserSid = new Sid("u"),
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            Claims = [new Claim("tid", Tenant)],
            Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("iss", Issuer)], "Bearer"))
        };

        IdentityFactsReader.Read(subject).TenantBoundEntraTenantId.ShouldBe(Guid.Parse(Tenant));
    }
}
