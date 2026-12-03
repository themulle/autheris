namespace Autheris.Tests.Unit.Security;

using System;
using System.Diagnostics;
using Autheris.Application.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SecretScrubberTests
{
    private const string SampleJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    private const string SampleAlgNoneJwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyLTEyMyJ9.";

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t\r\n")]
    public void Redact_NullOrWhitespace_ReturnsEmptyString(string? input)
    {
        SecretScrubber.Redact(input).ShouldBe(string.Empty);
        SecretScrubber.Scrub(input).ShouldBe(string.Empty);
    }

    [Fact]
    public void Redact_BearerToken_RedactsTokenValue()
    {
        var input = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID";
        var result = SecretScrubber.Redact(input);

        result.ShouldBe("Authorization: Bearer ***REDACTED***");
    }

    [Theory]
    [InlineData("api_key: 'secret12345'", "api_key: ***REDACTED***")]
    [InlineData("api-key=\"secret12345\"", "api-key=***REDACTED***")]
    [InlineData("apikey: secret12345", "apikey: ***REDACTED***")]
    [InlineData("token = super_secret_token", "token = ***REDACTED***")]
    [InlineData("secret: 'my-pass'", "secret: ***REDACTED***")]
    [InlineData("password: \"top-secret\"", "password: ***REDACTED***")]
    [InlineData("pwd = my_password_value", "pwd = ***REDACTED***")]
    public void Redact_ApiKeyAndPasswords_RedactsValue(string input, string expected)
    {
        SecretScrubber.Redact(input).ShouldBe(expected);
    }

    [Fact]
    public void Redact_ConnectionStringPassword_RedactsPasswordValue()
    {
        var input = "Server=tcp:sql.db.windows.net;Database=governance;User Id=autheris;Password=SuperSecretPass123!;Encrypt=True;";
        var result = SecretScrubber.Redact(input);

        result.ShouldContain("Password=***REDACTED***;");
        result.ShouldNotContain("SuperSecretPass123!");
    }

    [Fact]
    public void Redact_AwsAccessKey_RedactsKey()
    {
        var input = "S3 credentials with AKIAIOSFODNN7EXAMPLE in request";
        var result = SecretScrubber.Redact(input);

        result.ShouldBe("S3 credentials with ***REDACTED*** in request");
        result.ShouldNotContain("AKIAIOSFODNN7EXAMPLE");
    }

    [Fact]
    public void Redact_CleanText_LeavesUnchanged()
    {
        var input = "SELECT id, name FROM hr.employees WHERE department = 'IT';";
        SecretScrubber.Redact(input).ShouldBe(input);
        SecretScrubber.Scrub(input).ShouldBe(input);
    }

    [Theory]
    [InlineData("{\"access_token\":\"" + SampleJwt + "\"}", "{\"access_token\":***REDACTED***}", SampleJwt)]
    [InlineData("{\"access_token\": \"" + SampleJwt + "\", \"token_type\": \"Bearer\"}", "{\"access_token\": ***REDACTED***, \"token_type\": \"Bearer\"}", SampleJwt)]
    [InlineData("{\"client_secret\" : 'Sup3r$ecret!@#'}", "{\"client_secret\" : ***REDACTED***}", "Sup3r$ecret!@#")]
    [InlineData("{\"secret\":\"p@ss\\\"word\"}", "{\"secret\":***REDACTED***}", "p@ss\\\"word")]
    [InlineData("password: Sup3r$ecret!", "password: ***REDACTED***", "Sup3r$ecret!")]
    [InlineData("password: Sup3r$ecret! failed auth", "password: ***REDACTED*** failed auth", "Sup3r$ecret!")]
    [InlineData("secret: \"p@ss word\"", "secret: ***REDACTED***", "p@ss word")]
    [InlineData("secret: \"p@ss word! #1\" and user: alice", "secret: ***REDACTED*** and user: alice", "p@ss word! #1")]
    [InlineData("https://api.example.com/cb?access_token=tok$123!&state=ok", "https://api.example.com/cb?access_token=***REDACTED***&state=ok", "tok$123!")]
    [InlineData("password=Sup3r$ecret!, user=bob", "password=***REDACTED***, user=bob", "Sup3r$ecret!")]
    [InlineData("private_key: \"-----BEGIN KEY----- xyz\"", "private_key: ***REDACTED***", "-----BEGIN KEY----- xyz")]
    [InlineData("passwd: p@ss$123!;retry=1", "passwd: ***REDACTED***;retry=1", "p@ss$123!")]
    public void Redact_JsonAndStructuredSecretsWithSpecialCharsOrQuotes_RedactsFullValue(
        string input,
        string expected,
        string secretFragment)
    {
        var result = SecretScrubber.Redact(input);

        result.ShouldBe(expected);
        result.ShouldNotContain(secretFragment);
        SecretScrubber.Scrub(input).ShouldBe(expected);
    }

    [Theory]
    [InlineData("Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic ***REDACTED***", "dXNlcjpwYXNz")]
    [InlineData("authorization=Basic YWRtaW46c2VjcmV0", "authorization=Basic ***REDACTED***", "YWRtaW46c2VjcmV0")]
    [InlineData("{\"Authorization\": \"Basic dXNlcjpwYXNz\"}", "{\"Authorization\": \"Basic ***REDACTED***\"}", "dXNlcjpwYXNz")]
    [InlineData("{\"Authorization\":\"Basic Zm9vOmJhcg==\"}", "{\"Authorization\":\"Basic ***REDACTED***\"}", "Zm9vOmJhcg==")]
    [InlineData("Header Basic dXNlcjpwYXNz rejected", "Header Basic ***REDACTED*** rejected", "dXNlcjpwYXNz")]
    [InlineData("Basic YWRtaW46cGFzc3dvcmQ=", "Basic ***REDACTED***", "YWRtaW46cGFzc3dvcmQ=")]
    [InlineData("Basic dGVzdA==", "Basic ***REDACTED***", "dGVzdA==")]
    public void Redact_BasicAuthorizationAndCredentials_RedactsCredentialValue(
        string input,
        string expected,
        string encodedCredential)
    {
        var result = SecretScrubber.Redact(input);

        result.ShouldBe(expected);
        result.ShouldNotContain(encodedCredential);
    }

    [Theory]
    [InlineData(SampleJwt, "***REDACTED***", SampleJwt)]
    [InlineData(SampleAlgNoneJwt, "***REDACTED***", SampleAlgNoneJwt)]
    [InlineData("JWT validation failed for " + SampleJwt + " in tenant t1", "JWT validation failed for ***REDACTED*** in tenant t1", SampleJwt)]
    [InlineData("{\"assertion\":\"" + SampleJwt + "\",\"ok\":true}", "{\"assertion\":\"***REDACTED***\",\"ok\":true}", SampleJwt)]
    [InlineData("https://idp.example/verify?assertion=" + SampleJwt + "&v=1", "https://idp.example/verify?assertion=***REDACTED***&v=1", SampleJwt)]
    public void Redact_JwtShapes_RedactsToken(string input, string expected, string jwt)
    {
        var result = SecretScrubber.Redact(input);

        result.ShouldBe(expected);
        result.ShouldNotContain(jwt);
    }

    [Theory]
    [InlineData("Server=sql;Password=My Pass 123!;Encrypt=True;", "Server=sql;Password=***REDACTED***;Encrypt=True;", "My Pass 123!")]
    [InlineData("Password=My Pass 123!;Server=sql;", "Password=***REDACTED***;Server=sql;", "My Pass 123!")]
    [InlineData("Server=sql;Password=\"My;Pass=1\";Encrypt=True;", "Server=sql;Password=***REDACTED***;Encrypt=True;", "My;Pass=1")]
    [InlineData("https://alice:Sup3r$ecret@idp.partner.example/oauth2/token", "https://***REDACTED***@idp.partner.example/oauth2/token", "Sup3r$ecret")]
    public void Redact_ConnectionStringVariantsAndUrlUserInfo_RedactsSecretOnly(
        string input,
        string expected,
        string secretFragment)
    {
        var result = SecretScrubber.Redact(input);

        result.ShouldBe(expected);
        result.ShouldNotContain(secretFragment);
    }

    [Theory]
    [InlineData("Basic authentication is required.")]
    [InlineData("Basic configuration for customer table")]
    [InlineData("Basic SQL query executed")]
    [InlineData("Include an 'Authorization: Basic <base64(user:pass)>' or 'Authorization: Bearer <token>' header.")]
    [InlineData("OAuth2 token endpoint rejected the request (HTTP 401, error 'invalid_client').")]
    [InlineData("Token acquisition failed: connection timed out.")]
    [InlineData("{\"error\":\"invalid_token\",\"token_type\":\"Bearer\",\"expires_in\":300}")]
    [InlineData("password_policy: strict; token_endpoint: https://idp.example/oauth2/token")]
    [InlineData("Contact alice@example.com or https://api.example.com/users/alice@example.com")]
    [InlineData("Authorization: Bearer\nHost: api.example.com")]
    public void Redact_NonSecretDiagnostics_PreservesTextUnchanged(string diagnosticText)
    {
        SecretScrubber.Redact(diagnosticText).ShouldBe(diagnosticText);
    }

    [Theory]
    [InlineData(' ', "password")]
    [InlineData('a', "password: \"")]
    [InlineData('A', "Basic ")]
    [InlineData(' ', "Authorization")]
    [InlineData('a', "https://")]
    [InlineData('a', "eyJ")]
    public void Redact_LargeAdversarialInputs_CompletesQuicklyWithoutReDoS(char repeatChar, string prefix)
    {
        var payload = prefix + new string(repeatChar, 100_000);
        var sw = Stopwatch.StartNew();

        var result = SecretScrubber.Redact(payload);

        sw.Stop();
        result.ShouldNotBeNull();
        sw.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(2));
    }
}
