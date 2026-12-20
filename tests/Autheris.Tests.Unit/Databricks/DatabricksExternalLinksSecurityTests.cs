namespace Autheris.Tests.Unit.Databricks;

using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Net.Http;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>#2006 SEC-1..SEC-5: storage downloads of EXTERNAL_LINKS results are confined, credential-free, never logged and budgeted.</summary>
[Trait("Category", "Security")]
public sealed class DatabricksExternalLinksSecurityTests
{
    private static async Task<(Exception Error, FakeDatabricksHandler Databricks, FakeStorageHandler Storage, CapturingLogger<DatabricksStatementExecutionClient> Logger)> RunFailingAsync(
        string succeeded,
        Func<HttpRequestMessage, HttpResponseMessage> storageRouter,
        GatewayOptions? options = null,
        Func<RecordedRequest, HttpResponseMessage?>? more = null)
    {
        options ??= ExternalOptions();
        var databricks = Databricks(succeeded, more);
        var storage = new FakeStorageHandler(storageRouter);
        var logger = new CapturingLogger<DatabricksStatementExecutionClient>();
        await using var connection = Connection(StreamingClient(databricks, storage, options, logger: logger), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";
        var error = await CaptureAsync(async () =>
        {
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
            }
        });
        return (error, databricks, storage, logger);
    }

    [Theory]
    [InlineData("https://evil.example.com/results/chunk0?sig=x")]
    [InlineData("http://acct.dfs.core.windows.net/results/chunk0?sig=x")]
    [InlineData("https://acct.dfs.core.windows.net:8443/results/chunk0?sig=x")]
    [InlineData("https://user@acct.dfs.core.windows.net/results/chunk0?sig=x")]
    [InlineData("https://acct.dfs.core.windows.net.evil.example/results/chunk0?sig=x")]
    [InlineData("https://10.0.0.5/results/chunk0?sig=x")]
    public async Task SEC1_link_outside_the_allowlist_or_not_https_is_refused_before_any_storage_request(string url)
    {
        var (error, databricks, storage, _) = await RunFailingAsync(SucceededLinks(Link(0, 1, 100, url: url), 1, 100), _ => Bytes([]));

        error.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        storage.Requests.ShouldBeEmpty();
        databricks.Requests.ShouldAllBe(r => r.Uri.Host == Host);
    }

    [Fact]
    public async Task SEC1_a_later_chunk_outside_the_allowlist_aborts_without_requesting_it()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var (error, _, storage, _) = await RunFailingAsync(
            SucceededLinks(Link(0, 1, chunk.Length, next: 1), 2, chunk.Length * 2),
            _ => Bytes(chunk),
            more: r => r.Uri.AbsolutePath == ChunkPath(1) ? Ok(ChunkLinks(Link(1, 1, chunk.Length, url: "https://attacker.example/x?sig=y"))) : null);

        error.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        storage.Requests.Select(r => r.Uri.Host).ShouldBe([StorageHost]);
    }

    [Theory]
    [InlineData(HttpStatusCode.Redirect)]
    [InlineData(HttpStatusCode.TemporaryRedirect)]
    [InlineData(HttpStatusCode.PermanentRedirect)]
    public async Task SEC1_redirect_from_storage_aborts_and_is_never_followed(HttpStatusCode status)
    {
        var (error, _, storage, _) = await RunFailingAsync(
            SucceededLinks(Link(0, 1, 100), 1, 100),
            _ => new HttpResponseMessage(status) { Headers = { Location = new Uri("https://evil.example.com/steal") } });

        error.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.Http);
        storage.Requests.Count.ShouldBe(1);
        storage.Requests.ShouldAllBe(r => r.Uri.Host == StorageHost);
    }

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("ACCT.dfs.core.windows.net", true)]
    [InlineData(".dfs.core.windows.net", true)]
    [InlineData(".windows.net", true)]
    [InlineData(".net", false)]
    [InlineData("*.dfs.core.windows.net", false)]
    [InlineData("https://acct.dfs.core.windows.net", false)]
    [InlineData("acct.dfs.core.windows.net/path", false)]
    [InlineData("", false)]
    public void SEC1_allowlist_entries_are_exact_hosts_or_dotted_suffixes(string entry, bool valid)
    {
        DatabricksExternalLinkPolicy.IsValidEntry(entry).ShouldBe(valid);
    }

    [Theory]
    [InlineData("https://acct.dfs.core.windows.net/x", true)]
    [InlineData("https://other.dfs.core.windows.net/x", true)]
    [InlineData("https://dfs.core.windows.net/x", false)]
    [InlineData("https://acct.blob.core.windows.net/x", false)]
    [InlineData("https://evildfs.core.windows.net/x", false)]
    public void SEC1_suffix_entries_match_whole_labels_only(string url, bool allowed)
    {
        DatabricksExternalLinkPolicy.IsAllowed(new Uri(url), [".dfs.core.windows.net"]).ShouldBe(allowed);
    }

    [Fact]
    public async Task SEC2_storage_requests_carry_no_gateway_credentials_and_only_storage_headers()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var databricks = Databricks(SucceededLinks(Link(0, 1, chunk.Length, headersJson: "{\"" + EncryptionHeader + "\":\"k1\"}"), 1, chunk.Length));
        var storage = new FakeStorageHandler(_ => Bytes(chunk));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";
        await using (var reader = await command.ExecuteReaderAsync())
        {
            while (await reader.ReadAsync())
            {
            }
        }

        var request = storage.Requests.Single();
        request.Headers.ContainsKey("Authorization").ShouldBeFalse();
        request.Headers.ContainsKey("Cookie").ShouldBeFalse();
        request.Headers.Values.ShouldAllBe(v => !v.Contains(AccessToken, StringComparison.Ordinal));
        request.Headers[EncryptionHeader].ShouldBe("k1");
        databricks.Requests.Where(r => r.Uri.AbsolutePath != "/oidc/v1/token").ShouldAllBe(r => r.Authorization == $"Bearer {AccessToken}");
    }

    [Theory]
    [InlineData("{\"Authorization\":\"Bearer stolen\"}")]
    [InlineData("{\"Cookie\":\"a=b\"}")]
    [InlineData("{\"x-ms-encryption-key\":\"a\\r\\nAuthorization: x\"}")]
    public async Task SEC2_link_headers_outside_the_storage_prefixes_are_refused(string headersJson)
    {
        var (error, _, storage, _) = await RunFailingAsync(SucceededLinks(Link(0, 1, 100, headersJson: headersJson), 1, 100), _ => Bytes([]));

        error.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        storage.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task SEC3_presigned_urls_never_reach_exceptions_or_logs()
    {
        var failures = new List<string>();
        foreach (var (succeeded, router) in new (string, Func<HttpRequestMessage, HttpResponseMessage>)[]
        {
            (SucceededLinks(Link(0, 1, 100, url: StorageUrl("chunk0", host: "evil.example.com")), 1, 100), _ => Bytes([])),
            (SucceededLinks(Link(0, 1, 100), 1, 100), _ => new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent(StorageUrl("chunk0")) }),
            (SucceededLinks(Link(0, 1, 100), 1, 100), _ => new HttpResponseMessage(HttpStatusCode.Redirect) { Headers = { Location = new Uri(StorageUrl("x")) } }),
            (SucceededLinks(Link(0, 1, 100), 1, 100), _ => throw new HttpRequestException($"connection to {StorageUrl("chunk0")} failed")),
            (SucceededLinks(Link(0, 1, 100), 1, 100), _ => Bytes([1, 2, 3, 4, 5, 6, 7, 8, 9])),
        })
        {
            var (error, _, _, logger) = await RunFailingAsync(succeeded, router);
            failures.Add(error + "\n" + string.Join('\n', logger.Lines));
        }

        foreach (var text in failures)
        {
            text.ShouldNotContain(Signature);
            text.ShouldNotContain("/results/", Case.Insensitive);
        }

        new DatabricksExternalLink(0, 1, 1, new Uri(StorageUrl("chunk0")), Now, [], null).ToString().ShouldNotContain(Signature);
    }

    [Fact]
    public async Task SEC4_manifest_totals_over_budget_fail_before_any_download_and_cancel_the_statement()
    {
        var (bytesError, bytesDatabricks, bytesStorage, _) = await RunFailingAsync(SucceededLinks(Link(0, 1, 100), 1, 5000), _ => Bytes([]), ExternalOptions(maxBytes: 4096));
        var (rowsError, rowsDatabricks, rowsStorage, _) = await RunFailingAsync(SucceededLinks(Link(0, 11, 100), 11, 100), _ => Bytes([]), ExternalOptions(maxRows: 10));

        bytesError.ShouldBeOfType<DatabricksResultTooLargeException>();
        rowsError.ShouldBeOfType<DatabricksResultTooLargeException>();
        bytesStorage.Requests.ShouldBeEmpty();
        rowsStorage.Requests.ShouldBeEmpty();
        bytesDatabricks.Requests.Count(IsCancel).ShouldBe(1);
        rowsDatabricks.Requests.Count(IsCancel).ShouldBe(1);
    }

    [Fact]
    public async Task SEC4_bytes_beyond_the_budget_abort_while_streaming_even_when_the_manifest_understates_them()
    {
        var chunk = ArrowChunk(Enumerable.Range(0, 40).Select(i => IdNameBatch((i, new string('x', 100)))).ToArray());
        var (error, databricks, _, _) = await RunFailingAsync(SucceededLinks(Link(0, 40, 10), 40, 10), _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new CountingStream(chunk)) }, ExternalOptions(maxBytes: 2048));

        error.ShouldBeOfType<DatabricksResultTooLargeException>();
        databricks.Requests.Count(IsCancel).ShouldBe(1);
    }

    [Fact]
    public async Task SEC4_rows_beyond_the_budget_abort_while_streaming_even_when_the_manifest_understates_them()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a"), (2, "b")), IdNameBatch((3, "c"), (4, "d")));
        var (error, databricks, _, _) = await RunFailingAsync(SucceededLinks(Link(0, 1, chunk.Length), 1, chunk.Length), _ => Bytes(chunk), ExternalOptions(maxRows: 3));

        error.ShouldBeOfType<DatabricksResultTooLargeException>();
        databricks.Requests.Count(IsCancel).ShouldBe(1);
    }

    [Fact]
    public void SEC5_external_links_without_allowlist_fail_startup_validation()
    {
        var withoutHosts = Options(disposition: DatabricksResultDisposition.ExternalLinks);
        var invalidEntry = Options(externalLinkHosts: ["*.windows.net"]);
        var valid = ExternalOptions(hosts: [".dfs.core.windows.net"]);

        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDatabricks(withoutHosts, Env("Production"))).Message.ShouldContain("ExternalLinkAllowedHosts");
        Should.Throw<ValidationException>(() => GatewayStartupValidator.ValidateDatabricks(invalidEntry, Env("Production")));
        Should.NotThrow(() => GatewayStartupValidator.ValidateDatabricks(valid, Env("Production")));
        Should.NotThrow(() => GatewayStartupValidator.ValidateDatabricks(Options(), Env("Production")));
    }

    [Fact]
    public async Task SEC5_client_refuses_external_links_without_allowlist_before_any_request()
    {
        var options = Options(disposition: DatabricksResultDisposition.ExternalLinks);
        var databricks = Databricks(SucceededLinks(null, 0, 0));
        await using var connection = Connection(StreamingClient(databricks, new FakeStorageHandler(_ => Bytes([])), options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        var error = await CaptureAsync(() => command.ExecuteReaderAsync());

        error.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.Configuration);
        databricks.Requests.ShouldBeEmpty();
    }
}
