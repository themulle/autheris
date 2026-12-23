using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance.Requests;

public sealed partial class GrantRevokeAuthorityTests
{
    private static SecurityPrincipalContext WithClaims(SecurityPrincipalContext context, params Claim[] extra)
    {
        var identity = new ClaimsIdentity(context.Principal!.Claims.Concat(extra), "Bearer");
        return new SecurityPrincipalContext
        {
            UserSid = context.UserSid,
            GroupSids = context.GroupSids,
            GroupResolutionStatus = context.GroupResolutionStatus,
            Roles = context.Roles,
            AuthenticationScheme = context.AuthenticationScheme,
            Principal = new ClaimsPrincipal(identity)
        };
    }

    [Theory]
    [InlineData("name")]
    [InlineData("preferred_username")]
    [InlineData("upn")]
    [InlineData("email")]
    public async Task Grantee_reference_in_a_free_text_claim_does_not_confer_the_grantee_capacity(string claimType)
    {
        var authority = Authority(OwnerGroupSid);
        var caller = WithClaims(ContextFor("user:mallory"), new Claim(claimType, "corp|victim-key"));

        (await authority.EvaluateAsync(caller, GrantTo("corp|victim-key"))).ShouldBeNull();
    }

    [Fact]
    public async Task Grantee_bound_user_sid_still_confers_the_grantee_capacity()
    {
        var authority = Authority(OwnerGroupSid);
        var caller = WithClaims(ContextFor("corp|victim-key"), new Claim("name", "Victim"));

        (await authority.EvaluateAsync(caller, GrantTo("corp|victim-key"))).ShouldBe(GrantRevokeCapacity.Grantee);
    }

    [Fact]
    public void Deputy_keys_ignore_realm_qualified_values_in_free_text_claims()
    {
        var caller = WithClaims(ContextFor("user:mallory"), new Claim("autheris:realm", "corp"), new Claim("name", "corp|alice-key"));

        DeputyKey.ForCaller(caller).ShouldNotContain(DeputyKey.Qualified("corp", "alice-key"));
    }

    [Fact]
    public void Deputy_keys_keep_the_bound_user_sid_qualified_with_the_realm()
    {
        var caller = WithClaims(ContextFor("alice-key"), new Claim("autheris:realm", "corp"));

        DeputyKey.ForCaller(caller).ShouldContain(DeputyKey.Qualified("corp", "alice-key"));
    }
}
