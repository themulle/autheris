namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>#1924: wire names, constant query parameters, CompleteResponse, expected rows, Basic auth and base-path hints in Git sync.</summary>
public sealed partial class HttpApiSyncTests
{
    private const string LookupSecretRef = "datasource:default:_gitsync:legacy:basic";

    private static readonly string LookupOpenApiJson = """
        {
          "openapi": "3.0.3",
          "info": { "title": "Legacy", "version": "1" },
          "paths": {
            "/api.php": {
              "get": {
                "x-autheris-complete-response": true,
                "x-autheris-expected-rows": 25,
                "parameters": [
                  { "name": "action", "in": "query", "required": true, "schema": { "type": "string", "enum": ["getLicense"], "default": "getLicense" } },
                  { "name": "devices[]", "in": "query", "required": true, "schema": { "type": "array", "items": { "type": "string" } } }
                ],
                "responses": { "200": { "content": { "application/json": { "schema": { "type": "array", "items": { "$ref": "#/components/schemas/Lookup" } } } } } }
              }
            }
          },
          "components": {
            "schemas": {
              "Lookup": { "properties": { "serial": { "type": "string" }, "licconversion": { "type": "string" } } }
            }
          }
        }
        """;

    private static HttpApiSyncRequest LookupRequest(string apiYaml, string? openApi = null) => new(
        DefaultCaller(),
        ValidCommit,
        [
            new HttpApiSyncFile("apis/legacy.api.yaml", apiYaml),
            new HttpApiSyncFile("apis/legacy.openapi.json", openApi ?? LookupOpenApiJson)
        ]);

    private static string LookupYaml(string extra = "", string auth = "") => $"""
        sourceName: legacy
        baseUrl: https://legacy.example.com/app/prefix
        {auth}{extra}
        """;

    [Fact]
    public async Task ApplyAsync_Issue1924_DerivesWireName_ConstantParameter_CompleteResponse_AndExpectedRows()
    {
        var (service, repo, _) = CreateHarness();

        await service.ApplyAsync(LookupRequest(LookupYaml()));

        var endpoint = repo.Tables[new TableIdentifier("default", "legacy", "lookup")].Table.HttpEndpoint.ShouldNotBeNull();
        endpoint.CompleteResponse.ShouldBeTrue();
        endpoint.ExpectedRows.ShouldBe(25);
        var action = endpoint.Parameters.Single(p => p.Name == "action");
        action.FixedValue.ShouldBe("getLicense");
        var devices = endpoint.Parameters.Single(p => p.Name == "devices");
        devices.WireName.ShouldBe("devices[]");
        devices.Required.ShouldBeTrue();
        HttpEndpointParameterRules.ResolveEffectiveParameters(endpoint).Select(p => p.Name).ShouldBe(["devices"]);
    }

    [Fact]
    public async Task ApplyAsync_Issue1924_TableOverrides_SetFixedQueryQueryNamesAndFlags()
    {
        var (service, repo, _) = CreateHarness();
        var openApi = LookupOpenApiJson
            .Replace("\"x-autheris-complete-response\": true,", string.Empty, StringComparison.Ordinal)
            .Replace("\"x-autheris-expected-rows\": 25,", string.Empty, StringComparison.Ordinal)
            .Replace("\"name\": \"devices[]\"", "\"name\": \"serials\"", StringComparison.Ordinal);
        var yaml = LookupYaml("""
            tables:
              lookup:
                completeResponse: true
                expectedRows: 10
                fixedQuery:
                  format: json
                queryNames:
                  serials: "devices[]"
            """);

        await service.ApplyAsync(LookupRequest(yaml, openApi));

        var endpoint = repo.Tables[new TableIdentifier("default", "legacy", "lookup")].Table.HttpEndpoint.ShouldNotBeNull();
        endpoint.CompleteResponse.ShouldBeTrue();
        endpoint.ExpectedRows.ShouldBe(10);
        endpoint.Parameters.Single(p => p.Name == "format").FixedValue.ShouldBe("json");
        endpoint.Parameters.Single(p => p.Name == "serials").WireName.ShouldBe("devices[]");
    }

    [Fact]
    public async Task PlanAsync_Issue1924_WarnsWhenPathRepeatsBasePath()
    {
        var (service, _, _) = CreateHarness();
        var openApi = LookupOpenApiJson.Replace("\"/api.php\"", "\"/app/prefix/api.php\"", StringComparison.Ordinal);

        var result = await service.PlanAsync(LookupRequest(LookupYaml(), openApi));

        result.Warnings.ShouldContain(w => w.Contains("starts with the baseUrl path", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ApplyAsync_Issue1924_BasicAuth_PersistsUsernameAndSecretRefOnly()
    {
        var (service, repo, _) = CreateHarness();
        var yaml = LookupYaml(auth: $"""
            auth:
              type: basic
              username: svc-reader
              secretRef: {LookupSecretRef}

            """);

        await service.ApplyAsync(LookupRequest(yaml));

        var endpoint = repo.Tables[new TableIdentifier("default", "legacy", "lookup")].Table.HttpEndpoint.ShouldNotBeNull();
        endpoint.AuthMode.ShouldBe(HttpAuthMode.Basic);
        endpoint.BasicUsername.ShouldBe("svc-reader");
        endpoint.ApiKeySecretName.ShouldBe(LookupSecretRef);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("fixedQuery:\n      tenant_id: other")]
    [InlineData("fixedQuery:\n      \"a b\": x")]
    [InlineData("queryNames:\n      devices: \"limit[]\"")]
    [InlineData("queryNames:\n      devices: \"dev ices\"")]
    [InlineData("expectedRows: 0")]
    public async Task SEC_1924_InvalidTableOverrides_AreRejected(string overrideLines)
    {
        var (service, repo, _) = CreateHarness();
        var yaml = LookupYaml($"""
            tables:
              lookup:
                {overrideLines}
            """);

        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(LookupRequest(yaml))))
            .Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
        repo.Tables.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1924_RequiredParameterThatCanNeverBeSent_RejectsTheCommit()
    {
        var (service, repo, _) = CreateHarness();
        var openApi = LookupOpenApiJson.Replace("\"name\": \"devices[]\"", "\"name\": \"dev ices\"", StringComparison.Ordinal);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(LookupRequest(LookupYaml(), openApi)));

        ex.Reason.ShouldBe(HttpApiSyncReasons.FieldInvalid);
        ex.Detail.ShouldNotBeNull().ShouldContain("cannot be sent");
        repo.Tables.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("svc:reader")]
    [InlineData("password: inline")]
    public async Task SEC_1924_BasicAuth_InvalidUsernameOrPlaintextPassword_IsRejected(string usernameLine)
    {
        var (service, repo, _) = CreateHarness();
        var authLines = usernameLine.StartsWith("password", StringComparison.Ordinal)
            ? $"auth:\n  type: basic\n  {usernameLine}\n  secretRef: {LookupSecretRef}\n"
            : $"auth:\n  type: basic\n  username: \"{usernameLine}\"\n  secretRef: {LookupSecretRef}\n";

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(LookupRequest(LookupYaml(auth: authLines))));

        ex.Reason.ShouldBeOneOf(HttpApiSyncReasons.FieldInvalid, HttpApiSyncReasons.PlaintextSecretForbidden);
        (ex.Detail ?? string.Empty).ShouldNotContain("inline");
        repo.Tables.ShouldBeEmpty();
    }
}
