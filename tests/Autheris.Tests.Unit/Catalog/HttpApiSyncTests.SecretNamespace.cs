namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Audit;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("apiKey", "auth.secretRef", "datasource:b:crm:apikey")]
    [InlineData("bearer", "auth.secretRef", "datasource:b:tenant-b:crm:bearer")]
    [InlineData("oauth2_auth", "auth.secretRef", "datasource:b:crm:oauth2")]
    [InlineData("oauth2_root", "oauth2.secretRef", "datasource:b:tenant-b:crm:oauth2")]
    [InlineData("oauth2_nested", "auth.oauth2.secretRef", "datasource:b:crm:oauth2")]
    [InlineData("oauth2_conflict", "auth+oauth2.secretRef", "datasource:b:crm:oauth2")]
    public async Task SEC_CrossDomainSecretRef_RejectedInPlanAndApply_ForApiKeyBearerAndOAuth2(
        string authVariant,
        string _,
        string foreignSecretRef)
    {
        var (service, repo, audit) = CreateHarness();
        var yaml = authVariant switch
        {
            "apiKey" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: apiKey
                  secretRef: {foreignSecretRef}
                """,
            "bearer" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: http
                  scheme: bearer
                  secretRef: {foreignSecretRef}
                """,
            "oauth2_auth" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: oauth2_client_credentials
                  tokenUrl: https://crm.example.com/oauth/token
                  clientId: crm-reader
                  secretRef: {foreignSecretRef}
                """,
            "oauth2_root" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                oauth2:
                  tokenUrl: https://crm.example.com/oauth/token
                  clientId: crm-reader
                  secretRef: {foreignSecretRef}
                """,
            "oauth2_nested" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: oauth2_client_credentials
                  oauth2:
                    tokenUrl: https://crm.example.com/oauth/token
                    clientId: crm-reader
                    secretRef: {foreignSecretRef}
                """,
            "oauth2_conflict" => $"""
                sourceName: crm
                baseUrl: https://crm.example.com
                auth:
                  type: oauth2_client_credentials
                  secretRef: datasource:default:_gitsync:crm:oauth2_secret
                  oauth2:
                    tokenUrl: https://crm.example.com/oauth/token
                    clientId: crm-reader
                    secretRef: {foreignSecretRef}
                """,
            _ => throw new ArgumentOutOfRangeException(nameof(authVariant))
        };

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", yaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ]);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);

        repo.Tables.ShouldBeEmpty();
        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncRejected).ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ClusterAdmin_SecretRefOutsideTargetDomain_RejectedInPlanAndApply()
    {
        var (service, repo, audit) = CreateHarness();
        var yaml = """
            sourceName: partner_api
            domain: partner
            baseUrl: https://partner.example.com
            auth:
              type: apiKey
              secretRef: datasource:default:partner_api:key
            """;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/partner.api.yaml", yaml),
                new HttpApiSyncFile("apis/partner.openapi.json", SampleOpenApiJson)
            ]);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);

        repo.Tables.ShouldBeEmpty();
        audit.Entries.Count(e => e.EventType == AuditEventTypes.HttpApiSyncRejected).ShouldBe(2);
    }

    private static HttpApiSyncRequest GitSyncRequest(string sourceName, string secretRef) => new(
        DefaultCaller(),
        ValidCommit,
        [
            new HttpApiSyncFile($"apis/{sourceName}.api.yaml", $"""
                sourceName: {sourceName}
                baseUrl: https://{sourceName}.example.com
                auth:
                  type: apiKey
                  secretRef: {secretRef}
                """),
            new HttpApiSyncFile($"apis/{sourceName}.openapi.json", SampleOpenApiJson)
        ]);

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("datasource:default:default:warehouse:auth_secret")]
    [InlineData("datasource:default:apikey:0123abcd")]
    [InlineData("datasource:default:crm:api_key")]
    [InlineData("datasource:default:_gitsync:crm2:key")]
    [InlineData("datasource:default:_gitsync:crm-x:key")]
    public async Task SEC_GitSyncSecretRef_SiblingDatasourceAuthSecret_Rejected(string secretRef)
    {
        var (service, repo, _) = CreateHarness();
        var request = GitSyncRequest("crm", secretRef);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        planEx.Message.ShouldNotContain(secretRef, Case.Insensitive);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        applyEx.Message.ShouldNotContain(secretRef, Case.Insensitive);

        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_GitSyncSecretRef_OtherSourceNamespace_Rejected()
    {
        const string secretRef = "datasource:default:_gitsync:billing:key";
        var (service, repo, _) = CreateHarness();
        var request = GitSyncRequest("crm", secretRef);

        var planEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request));
        planEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        planEx.Message.ShouldNotContain(secretRef, Case.Insensitive);

        var applyEx = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));
        applyEx.Reason.ShouldBe(HttpApiSyncReasons.SecretRefInvalid);
        applyEx.Message.ShouldNotContain(secretRef, Case.Insensitive);

        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    public async Task GitSyncSecretRef_OwnSourceNamespace_Accepted()
    {
        var (service, repo, _) = CreateHarness();

        await service.ApplyAsync(GitSyncRequest("crm", "datasource:default:_gitsync:crm:key"));

        repo.Tables.Values.ShouldNotBeEmpty();
        repo.Tables.Values.ShouldAllBe(t => t.Table.HttpEndpoint!.ApiKeySecretName == "datasource:default:_gitsync:crm:key");
    }
}
