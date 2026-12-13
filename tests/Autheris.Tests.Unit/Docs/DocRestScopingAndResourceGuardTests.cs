#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Docs;

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Domain.Security;
using Autheris.Application.Docs.Interfaces;
using Autheris.Application.Docs.Services;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// REST documentation endpoints follow the MCP documentation tools: callers other than a GatewayAdmin deposit user-authored
/// documents (user bundle extraction is atomic and never replaces an existing official or user-authored document), readers see official
/// documentation plus the user-authored documents, and no absolute server path is returned.
/// </summary>
public sealed class DocRestScopingAndResourceGuardTests
{
    private readonly InMemoryDocumentRepository _repository = new();
    private readonly InMemoryDocSearchService _search = new();
    private readonly GovernanceDocStore _store;

    public DocRestScopingAndResourceGuardTests()
    {
        _store = new GovernanceDocStore(_repository, _search, new MarkdownDocIngestor(), NullLogger<GovernanceDocStore>.Instance);
    }

    private static MemoryStream Zip(params (string Name, string Content)[] entries)
    {
        var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                var entry = archive.CreateEntry(name);
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write(content);
            }
        }

        ms.Position = 0;
        return ms;
    }

    [Fact]
    public async Task UserBundle_StampsEveryDocument_ServesOnlyCallersWithASession_AndSkipsManifest()
    {
        using var zip = Zip(
            ("runbook/alpha.md", "# Zebraquartz Alpha\n\nAlpha procedure."),
            ("guide/beta.md", "# Zebraquartz Beta\n\nBeta procedure."),
            ("manifest.json", """{"appId":"user-app","name":"Spoofed"}"""));

        var result = await _store.ImportBundleAsync(new DocWriter(false, "S-1-5-21-1"), "user-app", zip);

        result.Success.ShouldBeTrue();

        var manifest = await _store.GetManifestAsync(DocAccessScope.ForTenant(), "user-app");
        manifest.ShouldBeNull();

        var alpha = await _repository.GetAsync(new DocKey(true, "user-app", DocCategory.Runbook, "alpha"));
        alpha.ShouldNotBeNull();
        alpha.AuthorSid.ShouldBe("S-1-5-21-1");

        var own = await _search.SearchAsync("zebraquartz", DocAccessScope.ForTenant());
        own.Count.ShouldBeGreaterThanOrEqualTo(2);
        own.ShouldAllBe(r => r.IsUserContent);

        (await _search.SearchAsync("zebraquartz", DocAccessScope.OfficialOnly)).ShouldBeEmpty();
        (await _search.SearchAsync("zebraquartz")).ShouldBeEmpty();
    }

    [Fact]
    public async Task UserBundle_CannotOverwriteAnOfficialDocument_AndWritesNothingAtomically()
    {
        await _store.CreateAsync(new DocWriter(true, "S-ADMIN"), new DepositDocRequest("billing-service", DocCategory.Runbook, "Runbook", "# Official", DocId: "runbook"));

        using var zip = Zip(
            ("guide/harmless.md", "# Harmless"),
            ("runbook/runbook.md", "# Replaced by a user"));

        var result = await _store.ImportBundleAsync(new DocWriter(false, "S-1"), "billing-service", zip);

        result.Success.ShouldBeFalse();
        result.ErrorCode.ShouldBe("DOC_ID_RESERVED");
        (await _repository.GetAsync(new DocKey(false, "billing-service", DocCategory.Runbook, "runbook")))!.Content.ShouldBe("# Official");
        (await _repository.GetAsync(new DocKey(true, "billing-service", DocCategory.Guide, "harmless"))).ShouldBeNull();
    }

    [Fact]
    public async Task UserBundle_ZipSlipEntry_IsRejectedBeforeAnythingIsWritten()
    {
        using var zip = Zip(
            ("runbook/legit.md", "# Legit"),
            ("../../evil.md", "# Evil"));

        var result = await _store.ImportBundleAsync(new DocWriter(false, "S-1"), "slip-app", zip);

        result.Success.ShouldBeFalse();
        result.ErrorCode.ShouldBe("ZIP_SLIP_ATTEMPT");
        (await _repository.GetAsync(new DocKey(true, "slip-app", DocCategory.Runbook, "legit"))).ShouldBeNull();
    }

    [Fact]
    public async Task UserBundle_OversizedDocument_IsRejected()
    {
        using var zip = Zip(("runbook/huge.md", new string('x', 5 * 1024 * 1024 + 1)));

        var result = await _store.ImportBundleAsync(new DocWriter(false, "S-1"), "big-app", zip);

        result.Success.ShouldBeFalse();
        result.ErrorCode.ShouldBe("DOC_TOO_LARGE");
    }

    [Fact]
    public async Task OfficialBundle_StaysOfficialAndVisibleToEveryone()
    {
        using var zip = Zip(("runbook/official.md", "# Quillbarrow Official\n\nOfficial procedure."));

        var result = await _store.ImportBundleAsync(new DocWriter(true, "S-ADMIN"), "off-app", zip);

        result.Success.ShouldBeTrue();

        var hits = await _search.SearchAsync("quillbarrow", DocAccessScope.ForTenant());
        hits.ShouldNotBeEmpty();
        hits.ShouldAllBe(r => !r.IsUserContent);
        (await _search.SearchAsync("quillbarrow", DocAccessScope.OfficialOnly)).ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Deposit_NeverExposesFilePathProperty()
    {
        var result = await _store.CreateAsync(new DocWriter(true, "S-ADMIN"), new DepositDocRequest("billing-service", DocCategory.Runbook, "Runbook", "# Text", DocId: "runbook"));

        result.Success.ShouldBeTrue();
        result.Version.ShouldBe(1);
        typeof(DepositDocResult).GetProperty("FilePath").ShouldBeNull();
    }

    private static DefaultHttpContext Http(params string[] roles)
    {
        var claims = new List<Claim> { new("sub", "S-1-5-21-USER-1") };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        return new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")) };
    }

    [Fact]
    public void Depositor_GatewayAdmin_DepositsOfficialDocumentation()
    {
        var ok = DocEndpointAccess.TryResolveDepositor(Http("GatewayAdmin"), "autheris", out var writer, out var denied);

        ok.ShouldBeTrue();
        denied.ShouldBeNull();
        writer!.IsOfficial.ShouldBeTrue();
        writer.AuthorSid.ShouldBe("S-1-5-21-USER-1");
    }

    [Fact]
    public void Depositor_GovernanceAdmin_DepositsUserAuthoredDocumentation()
    {
        var ok = DocEndpointAccess.TryResolveDepositor(Http("GovernanceAdmin"), "billing-service", out var writer, out var denied);

        ok.ShouldBeTrue();
        denied.ShouldBeNull();
        writer!.IsOfficial.ShouldBeFalse();
        writer.AuthorSid.ShouldBe("S-1-5-21-USER-1");
    }

    [Theory]
    [InlineData("autheris")]
    [InlineData("GLOBAL")]
    [InlineData("system")]
    public void Depositor_GovernanceAdmin_CannotDepositForGlobalApplications(string appId)
    {
        var ok = DocEndpointAccess.TryResolveDepositor(Http("GovernanceAdmin"), appId, out _, out var denied);

        ok.ShouldBeFalse();
        denied!.ShouldBeAssignableTo<IStatusCodeHttpResult>()!.StatusCode.GetValueOrDefault().ShouldBe(StatusCodes.Status403Forbidden);
    }
}
