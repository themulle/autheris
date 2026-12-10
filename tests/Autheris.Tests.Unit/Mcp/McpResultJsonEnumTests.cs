using System.Text.Json;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Mcp;

/// <summary>Issue #1627: MCP tool results write enums like the HTTP API, as UPPER_SNAKE strings and never as integers.</summary>
public sealed class McpResultJsonEnumTests
{
    private sealed record Probe(ContainerKind Kind, DiscoveryAccessState Access, DiscoveryRowScope? Scope);

    [Fact]
    [Trait("Category", "Security")]
    public void Enum_Serializes_UpperSnake_NoInteger()
    {
        var json = JsonSerializer.Serialize(new Probe(ContainerKind.DataProduct, DiscoveryAccessState.Granted, DiscoveryRowScope.RowRestricted), McpResultJson.Options);

        json.ShouldBe("""{"kind":"DATA_PRODUCT","access":"GRANTED","scope":"ROW_RESTRICTED"}""");
    }

    [Fact]
    public void NullEnum_IsStillOmitted()
    {
        JsonSerializer.Serialize(new Probe(ContainerKind.Domain, DiscoveryAccessState.None, null), McpResultJson.Options)
            .ShouldBe("""{"kind":"DOMAIN","access":"NONE"}""");
    }
}
