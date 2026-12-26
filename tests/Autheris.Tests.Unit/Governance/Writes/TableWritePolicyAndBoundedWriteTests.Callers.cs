namespace Autheris.Tests.Unit.Governance.Writes;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.JsonWebTokens;
using Shouldly;
using Xunit;

/// <summary>
/// Who may write rows over REST and GraphQL: a token that carries scopes needs <c>Sql.Write</c>; a sign-in without scopes and an application
/// identity with write access are bounded by their grants.
/// </summary>
public sealed partial class TableWritePolicyAndBoundedWriteTests
{
    public enum RowWriter
    {
        EntraUserWithTheScope, EntraUserWithoutTheScope, RealmTokenWithTheScope, RealmTokenWithoutTheScope, RealmTokenWithoutScopes,
        EntraApplicationReadWrite, EntraApplicationReadOnly, AgentReadWrite, AgentReadOnly, Kerberos, ForwardAuth, Basic, BasicCookieSession,
        EmptyScope, BlankScope, ScopeOfAnotherShape, EmptyScopeArray, ReadOnlyMarkedWithTheScope
    }

    private static ClaimsPrincipal PrincipalOf(RowWriter writer)
    {
        const string MappedScope = "http://schemas.microsoft.com/identity/claims/scope";
        static ClaimsPrincipal Entra(EntraIdAuthOptions options, params Claim[] claims)
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
            EntraTokenPolicy.Apply(principal, options, new IdentitySubjectResolver()).ShouldBeNull();
            return principal;
        }

        static ClaimsPrincipal EntraUser(string scopes) => Entra(
            new EntraIdAuthOptions(), new("oid", "11111111-1111-1111-1111-111111111111"), new("azp", "web"), new("preferred_username", "anna@corp.example"), new(MappedScope, scopes));
        static ClaimsPrincipal EntraApplication(AppOnlyTokenAccess access) => Entra(
            new EntraIdAuthOptions { AppOnlyTokens = access }, new("oid", "22222222-2222-2222-2222-222222222222"), new("appid", "loader"), new("idtyp", "app"), new("roles", "Loader"));
        static ClaimsPrincipal Realm(params Claim[] claims)
        {
            var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "loader"), .. claims], "Bearer"));
            RealmTokenScopePolicy.Apply(principal, new IdentityRealmConfigOptions { Kind = IdentityRealmKind.GenericOidc });
            return principal;
        }

        static ClaimsPrincipal SignIn(string scheme) => new(new ClaimsIdentity([new Claim(ClaimTypes.Name, "CORP\\alice")], scheme));
        static ClaimsPrincipal WithEmptyArray()
        {
            var principal = Realm();
            EmptyScopeClaim.Keep(principal, new JsonWebToken(new JsonWebTokenHandler().CreateToken("""{"sub":"loader","scp":[]}""")));
            return principal;
        }

        var caller = writer switch
        {
            RowWriter.EntraUserWithTheScope => EntraUser("user_impersonation Sql.Write"),
            RowWriter.EntraUserWithoutTheScope => EntraUser("user_impersonation"),
            RowWriter.RealmTokenWithTheScope => Realm(new Claim("scope", "openid Sql.Write")),
            RowWriter.RealmTokenWithoutTheScope => Realm(new Claim("scope", "openid")),
            RowWriter.EntraApplicationReadWrite => EntraApplication(AppOnlyTokenAccess.ReadWrite),
            RowWriter.EntraApplicationReadOnly => EntraApplication(AppOnlyTokenAccess.ReadOnly),
            RowWriter.AgentReadWrite => EntraAgentIdentityAdmissionTests.AdmittedAgent(EntraAgentIdentityAdmissionTests.Options(AgentBlueprintAccess.ReadWrite)),
            RowWriter.AgentReadOnly => EntraAgentIdentityAdmissionTests.AdmittedAgent(),
            RowWriter.Kerberos => SignIn("Negotiate"),
            RowWriter.ForwardAuth => SignIn("ForwardAuth"),
            RowWriter.Basic => SignIn("Basic"),
            RowWriter.BasicCookieSession => SignIn("BasicSession"),
            RowWriter.EmptyScope => Realm(new Claim("scp", string.Empty)),
            RowWriter.BlankScope => Realm(new Claim("scope", "  ")),
            RowWriter.ScopeOfAnotherShape => Realm(new Claim("scope", """{"value":"Sql.Write"}""", JsonClaimValueTypes.Json)),
            RowWriter.EmptyScopeArray => WithEmptyArray(),
            RowWriter.ReadOnlyMarkedWithTheScope => CreateUserPrincipal(readOnly: true),
            _ => Realm()
        };

        // What the identity pipeline adds to every caller.
        ((ClaimsIdentity)caller.Identity!).AddClaims(
        [
            new Claim(ClaimTypes.PrimarySid, AliceSid),
            new Claim(ClaimTypes.GroupSid, FinanceGroupSid),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)
        ]);
        return caller;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(RowWriter.EntraUserWithTheScope, true)]
    [InlineData(RowWriter.EntraUserWithoutTheScope, false)]
    [InlineData(RowWriter.RealmTokenWithTheScope, true)]
    [InlineData(RowWriter.RealmTokenWithoutTheScope, false)]
    [InlineData(RowWriter.RealmTokenWithoutScopes, true)]
    [InlineData(RowWriter.EntraApplicationReadWrite, true)]
    [InlineData(RowWriter.EntraApplicationReadOnly, false)]
    [InlineData(RowWriter.AgentReadWrite, true)]
    [InlineData(RowWriter.AgentReadOnly, false)]
    [InlineData(RowWriter.Kerberos, true)]
    [InlineData(RowWriter.ForwardAuth, true)]
    [InlineData(RowWriter.Basic, true)]
    [InlineData(RowWriter.BasicCookieSession, true)]
    [InlineData(RowWriter.EmptyScope, false)]
    [InlineData(RowWriter.BlankScope, false)]
    [InlineData(RowWriter.ScopeOfAnotherShape, false)]
    [InlineData(RowWriter.EmptyScopeArray, false)]
    [InlineData(RowWriter.ReadOnlyMarkedWithTheScope, false)]
    public async Task RowWrite_NeedsTheWriteScope_OnlyFromATokenThatCarriesScopes(RowWriter writer, bool mayWrite)
    {
        var rest = await CreateRestHarnessAsync();
        var restResult = await PostAsync(rest, RestContext(FinanceRow, user: PrincipalOf(writer)));

        var graphQl = await CreateRestHarnessAsync();
        Task<RowWritePayload> MutateAsync() => new Mutation().InsertDatasetRowAsync(
            ParamsTable.ToString(),
            [
                new RowFieldInput("param_id", StringValue: "tax_rate"), new RowFieldInput("department_id", StringValue: "FINANCE"),
                new RowFieldInput("owner_group_sid", StringValue: FinanceGroupSid), new RowFieldInput("param_value", StringValue: "0.19")
            ],
            "gql-caller",
            graphQl.Service,
            new FakeHttpContextAccessor { HttpContext = new DefaultHttpContext { User = PrincipalOf(writer) } });

        if (mayWrite)
        {
            ShouldBeOk(restResult).AffectedRows.ShouldBe(1);
            (await MutateAsync()).AffectedRows.ShouldBe(1);
            return;
        }

        var problem = ShouldBeProblem(restResult);
        problem.Status.ShouldBe(StatusCodes.Status403Forbidden);
        problem.Code.ShouldBe(BoundedRowWriteErrorCodes.ReadOnlyToken);
        (await Should.ThrowAsync<HotChocolate.GraphQLException>(MutateAsync)).Errors[0].Code.ShouldBe(BoundedRowWriteErrorCodes.ReadOnlyToken);
        rest.Connection.ExecutedCommands.ShouldBeEmpty();
        graphQl.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_RefusedForTheMissingScope_IsAudited()
    {
        var h = await CreateRestHarnessAsync();

        ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow, user: PrincipalOf(RowWriter.RealmTokenWithoutTheScope))));

        var entry = h.Audit.Entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.WebSqlDmlRejected);
        entry.Decision.ShouldBe("DENY");
        entry.ActorSid.Value.ShouldBe(AliceSid);
        entry.TargetTable.ShouldBe(ParamsTable.ToString());
        entry.DetailsJson!.ShouldContain("\"reason\":\"READ_ONLY_TOKEN\"");
        entry.DetailsJson.ShouldContain("\"transport\":\"REST\"");
    }
}
