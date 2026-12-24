namespace Autheris.Tests.Unit.Telemetry;

using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options.Observability;
using Shouldly;
using Xunit;

public sealed class OtlpExportUriTests
{
    private static TelemetryOptions Options(OtlpProtocol protocol) => new() { Otlp = new OtlpOptions { Protocol = protocol } };

    [Theory]
    [InlineData("https://collector:4318", "TRACES", "https://collector:4318/v1/traces")]
    [InlineData("https://collector:4318/", "METRICS", "https://collector:4318/v1/metrics")]
    [InlineData("https://collector:4318/otlp/", "LOGS", "https://collector:4318/otlp/v1/logs")]
    public void HttpProtobuf_AppendsTheSignalPathToTheBaseEndpoint(string endpoint, string signal, string expected) =>
        GatewayTelemetryServiceExtensions.OtlpExportUri(endpoint, Options(OtlpProtocol.HttpProtobuf), signal).AbsoluteUri.ShouldBe(expected);

    [Fact]
    public void Grpc_KeepsTheEndpointAsGiven() =>
        GatewayTelemetryServiceExtensions.OtlpExportUri("https://collector:4317", Options(OtlpProtocol.Grpc), "TRACES").AbsoluteUri.ShouldBe("https://collector:4317/");
}
