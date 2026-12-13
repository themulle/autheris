using Autheris.Application.Audit;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>Startup audit of catalog governance in the catalog visibility audit trail.</summary>
public sealed class CatalogVisibilityTelemetryTests
{
    private readonly IAuditWriter _audit = Substitute.For<IAuditWriter>();

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_12_Startup_IsAudited()
    {
        var service = new CatalogGovernanceHostedService(_audit, NullLogger<CatalogGovernanceHostedService>.Instance);

        await service.StartAsync(default);

        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogVisibilityChanged
            && e.DetailsJson.Contains("\"source\":\"startup\"")), Arg.Any<CancellationToken>());
    }
}
