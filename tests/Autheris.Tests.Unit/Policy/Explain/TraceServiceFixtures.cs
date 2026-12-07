namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Security;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>Real step-up enforcer and approval service over a classified table, for the trace service contributor tests.</summary>
internal sealed class StepUpFixture
{
    internal StepUpFixture(bool enabled = true, Autheris.Application.Audit.IAuditWriter? audit = null)
    {
        Options = Microsoft.Extensions.Options.Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = enabled } });
        Approvals = new HitLStepUpApprovalService(Options, NullLogger<HitLStepUpApprovalService>.Instance);
        Enforcer = new HitLStepUpEnforcer(Options, Approvals, auditWriter: audit, logger: NullLogger<HitLStepUpEnforcer>.Instance);
    }

    internal IOptions<GatewayOptions> Options { get; }

    internal HitLStepUpApprovalService Approvals { get; }

    internal HitLStepUpEnforcer Enforcer { get; }

    internal static TableMetadata Sensitive() => TraceFixtures.Table("id", "ssn") with
    {
        ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>
        {
            ["ssn"] = [new ColumnClassification { TableColumnId = "ssn", Code = ClassificationScopes.PiiSpecialCode, Source = "TEST" }]
        }
    };

    internal static ClaimsPrincipal Principal(params string[] scopes) =>
        new(new ClaimsIdentity([new Claim("scope", string.Join(' ', scopes))], "test"));

    internal static HitLStepUpTableTarget Target(TableMetadata table) =>
        new(table.Identifier, TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear)), table);
}
