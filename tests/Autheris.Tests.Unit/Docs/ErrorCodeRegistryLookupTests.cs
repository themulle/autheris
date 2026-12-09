namespace Autheris.Tests.Unit.Docs;

using System.Text.Json;
using Autheris.Api.Errors;
using Autheris.Application.Common.Errors;
using Autheris.Application.Docs.Services;
using Autheris.Application.Mcp.Services;
using Autheris.Application.OData;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1556 (C7): <c>lookup_error_code</c> and <c>/api/v1/docs/errors/{code}</c> answer from the one error-code registry, so every
/// code a channel emits resolves, enriched by its documentation section when one exists.
/// </summary>
[Trait("Category", "Security")]
public sealed class ErrorCodeRegistryLookupTests
{
    private static InMemoryDocSearchService Service() => new(ErrorCodeRegistry.Instance);

    [Theory]
    [InlineData("EXECUTION_FAILED", ErrorChannels.Mcp)]
    [InlineData("OLAP_ACCESS_DENIED", ErrorChannels.Rest)]
    [InlineData("PERMISSION_DENIED", ErrorChannels.Trino)]
    [InlineData("AUTHERIS_ROW_LIMIT", ErrorChannels.Trino)]
    [InlineData("QUERY_COST_QUOTA_EXCEEDED", ErrorChannels.Sql)]
    [InlineData("CROSS_SOURCE_KEY_MASKED", ErrorChannels.GraphQl)]
    [InlineData("GRAPHQL_VALIDATION_FAILED", ErrorChannels.GraphQl)]
    public async Task Lookup_RegisteredCodeWithoutDoc_ResolvesFromRegistry(string code, ErrorChannels channel)
    {
        var def = await Service().LookupErrorCodeAsync(code.ToLowerInvariant());

        def.ShouldNotBeNull();
        def.ErrorCode.ShouldBe(code);
        def.Symptom.ShouldNotBeNullOrWhiteSpace();
        def.SourceFile.ShouldBe("error-code-registry");
        def.TenantId.ShouldBeNull();
        ErrorCodeRegistry.Instance.Find(code)!.Channels.HasFlag(channel).ShouldBeTrue();
    }

    [Fact]
    public async Task Lookup_ODataCode_ResolvesWithEquivalent()
    {
        var def = await Service().LookupErrorCodeAsync(ODataErrorCodes.UnsupportedColumnType);

        def.ShouldNotBeNull();
        def.ErrorCode.ShouldBe(ODataErrorCodes.UnsupportedColumnType);
        def.Symptom.ShouldBe(ODataErrorCodes.UnsupportedColumnTypeMessage);
        def.RootCause.ShouldContain("OData");
        def.RootCause.ShouldContain("NOT_IMPLEMENTED");
    }

    [Fact]
    public async Task Lookup_RegisteredCodeWithDoc_AddsResolutionFromDocSection()
    {
        var service = Service();
        var id = new DocChunkIdentifier("autheris", nameof(DocCategory.Runbook), "errors", "execution-failed");
        await service.IndexChunkAsync(new DocChunk(
            id, "autheris", DocCategory.Runbook, "Tool failures", "Retry the tool call later.", "Tool failures", [], ["EXECUTION_FAILED"],
            "docs/errors.md", id.SectionId, DateTimeOffset.UtcNow));

        var def = await service.LookupErrorCodeAsync("EXECUTION_FAILED");

        def.ShouldNotBeNull();
        def.Symptom.ShouldBe(McpErrorCodes.FixedMessage(McpErrorCodes.ExecutionFailed));
        def.Resolution.ShouldBe("Retry the tool call later.");
        def.RunbookRef.ShouldBe(id.ToString());
    }

    [Fact]
    public async Task Lookup_UnknownCode_ReturnsNull()
    {
        (await Service().LookupErrorCodeAsync("NO_SUCH_CODE_ANYWHERE")).ShouldBeNull();
    }

    [Fact]
    public async Task McpLookupTool_RegisteredCode_AnswersWithoutDocumentation()
    {
        var json = await McpDocTools.ExecuteLookupErrorCodeAsync(Service(), """{ "errorCode": "TOOL_NOT_AVAILABLE" }""");

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("errorCode").GetString().ShouldBe("TOOL_NOT_AVAILABLE");
        doc.RootElement.GetProperty("symptom").GetString().ShouldBe(McpErrorCodes.FixedMessage(McpErrorCodes.ToolNotAvailable));
    }
}
