namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    private const string PasswordGrantSecretRef = "datasource:default:_gitsync:crm:idp";

    private static string PasswordGrantYaml(string oauth2Lines, string type = "oauth2_password", string secretRef = PasswordGrantSecretRef) => $"""
        sourceName: crm
        baseUrl: https://crm.example.com
        auth:
          type: {type}
          secretRef: {secretRef}
        oauth2:
          tokenUrl: https://crm.example.com/realms/x/protocol/openid-connect/token
          clientId: crm-client
        {oauth2Lines}
        """;

    private static HttpApiSyncRequest PasswordGrantRequest(string apiYaml) => new(
        DefaultCaller(),
        ValidCommit,
        [
            new HttpApiSyncFile("apis/crm.api.yaml", apiYaml),
            new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
        ]);

    [Theory]
    [InlineData("", HttpOAuth2ClientAuthMethod.ClientSecretBasic)]
    [InlineData("  clientAuthMethod: client_secret_basic", HttpOAuth2ClientAuthMethod.ClientSecretBasic)]
    [InlineData("  clientAuthMethod: client_secret_post", HttpOAuth2ClientAuthMethod.ClientSecretPost)]
    [InlineData("  clientAuthMethod: none", HttpOAuth2ClientAuthMethod.None)]
    public async Task ApplyAsync_OAuth2Password_PersistsUsernameAndClientAuthMethodWithoutSecrets(string authMethodLine, HttpOAuth2ClientAuthMethod expected)
    {
        var (service, repo, _) = CreateHarness();
        var yaml = PasswordGrantYaml($"""
              username: technical-user
              scope: crm.read
            {authMethodLine}
            """);

        var result = await service.ApplyAsync(PasswordGrantRequest(yaml));

        result.Count(HttpApiSyncAction.Create).ShouldBe(2);
        var endpoint = repo.Tables[new TableIdentifier("default", "crm", "customer")].Table.HttpEndpoint.ShouldNotBeNull();
        endpoint.AuthMode.ShouldBe(HttpAuthMode.OAuth2Password);
        endpoint.ApiKeySecretName.ShouldBe(PasswordGrantSecretRef);
        var oauth2 = endpoint.OAuth2.ShouldNotBeNull();
        oauth2.Username.ShouldBe("technical-user");
        oauth2.ClientId.ShouldBe("crm-client");
        oauth2.Scope.ShouldBe("crm.read");
        oauth2.ClientAuthMethod.ShouldBe(expected);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("  password: tech-user-plaintext-pw")]
    [InlineData("  clientSecret: client-plaintext-secret")]
    [InlineData("  client_secret: client-plaintext-secret")]
    [InlineData("  refreshToken: refresh-plaintext-token")]
    public async Task SEC_1915_PasswordGrant_PlaintextSecrets_RejectedInPlanAndApply(string secretLine)
    {
        var (service, repo, audit) = CreateHarness();
        var request = PasswordGrantRequest(PasswordGrantYaml($"""
              username: technical-user
            {secretLine}
            """));

        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request)))
            .Reason.ShouldBe(HttpApiSyncReasons.PlaintextSecretForbidden);
        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request)))
            .Reason.ShouldBe(HttpApiSyncReasons.PlaintextSecretForbidden);

        var secretValue = secretLine.Split(':', 2)[1].Trim();
        repo.Tables.ShouldBeEmpty();
        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncRejected).ShouldBe(2);
        audit.Entries.ShouldAllBe(e => e.DetailsJson == null || !e.DetailsJson.Contains(secretValue, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("missing_secret_ref")]
    [InlineData("missing_username")]
    [InlineData("unknown_client_auth_method")]
    [InlineData("username_on_client_credentials")]
    [InlineData("foreign_secret_namespace")]
    [InlineData("secret_key_too_long_for_client_secret")]
    [InlineData("untrusted_token_host")]
    public async Task SEC_1915_PasswordGrant_InvalidDefinitions_RejectedInPlanAndApply(string variant)
    {
        var (service, repo, _) = CreateHarness();
        var (yaml, reason) = variant switch
        {
            "missing_secret_ref" => ("""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: oauth2_password
                oauth2:
                  tokenUrl: https://crm.example.com/token
                  clientId: crm-client
                  username: technical-user
                """, HttpApiSyncReasons.SecretRefRequired),
            "missing_username" => (PasswordGrantYaml("  scope: crm.read"), HttpApiSyncReasons.OAuth2Invalid),
            "unknown_client_auth_method" => (PasswordGrantYaml("""
                  username: technical-user
                  clientAuthMethod: private_key_jwt
                """), HttpApiSyncReasons.OAuth2Invalid),
            "username_on_client_credentials" => (PasswordGrantYaml("  username: technical-user", type: "oauth2_client_credentials"), HttpApiSyncReasons.OAuth2Invalid),
            "foreign_secret_namespace" => (PasswordGrantYaml("  username: technical-user", secretRef: "datasource:default:_gitsync:billing:idp"), HttpApiSyncReasons.SecretRefInvalid),
            "secret_key_too_long_for_client_secret" => (PasswordGrantYaml("  username: technical-user", secretRef: "datasource:default:_gitsync:crm:" + new string('k', 51)), HttpApiSyncReasons.SecretRefInvalid),
            "untrusted_token_host" => (PasswordGrantYaml("  username: technical-user").Replace("https://crm.example.com/realms", "https://evil.attacker.example/realms", StringComparison.Ordinal), HttpApiSyncReasons.OAuth2Invalid),
            _ => throw new ArgumentOutOfRangeException(nameof(variant))
        };
        var request = PasswordGrantRequest(yaml);

        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request))).Reason.ShouldBe(reason);
        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request))).Reason.ShouldBe(reason);
        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    public async Task ApplyAsync_OAuth2Password_PublicClientAcceptsLongestKeyWithoutClientSecretSuffixCheck()
    {
        var (service, repo, _) = CreateHarness();
        var yaml = PasswordGrantYaml("""
              username: technical-user
              clientAuthMethod: none
            """, secretRef: "datasource:default:_gitsync:crm:" + new string('k', 64));

        await service.ApplyAsync(PasswordGrantRequest(yaml));

        repo.Tables.ShouldNotBeEmpty();
    }
}
