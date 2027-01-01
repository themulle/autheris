namespace Autheris.Tests.Unit.TestSupport;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;

/// <summary>
/// The real decision point over the consents a test hands to the query analysis or the catalog. The tests call these without the identity
/// pipeline, so a principal without its marker is completed here the way the pipeline would.
/// </summary>
internal sealed class AnalysisDecisions : IAccessDecisionPoint
{
    private readonly IConsentRepository _consents;
    private readonly IConsentResolutionService _resolution;
    private readonly IRestrictedScopePolicy? _restrictedScopes;

    private AnalysisDecisions(IConsentRepository consents, IConsentResolutionService? resolution, IRestrictedScopePolicy? restrictedScopes)
    {
        _consents = consents;
        _resolution = resolution ?? new ConsentResolutionService();
        _restrictedScopes = restrictedScopes;
    }

    public static IAccessDecisionPoint Over(
        IConsentRepository consents, IConsentResolutionService? resolution = null, IRestrictedScopePolicy? restrictedScopes = null) =>
        new AnalysisDecisions(consents, resolution, restrictedScopes);

    public async ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
    {
        var subject = request.Subject;
        if (subject.Principal is { } principal && !GroupResolutionClaims.HasPipelineMarker(principal))
        {
            subject = SecurityPrincipalContext.FromPrincipal(PipelinePrincipals.MarkComplete(principal));
        }

        var consents = await _consents.GetAllActiveConsentsForSubjectsAsync(subject.GetEffectiveSubjectSids(), subject.Roles, DateTimeOffset.UtcNow, ct);
        var decisionPoint = new AccessDecisionPoint(
            Options.Create(new GatewayOptions()),
            _resolution,
            new InMemoryConsentRepository([.. consents ?? []]),
            restrictedScopes: _restrictedScopes);
        return await decisionPoint.DecideAsync(request with { Subject = subject }, ct);
    }

    public async ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
        SecurityPrincipalContext subject, IReadOnlyList<Autheris.Domain.Model.TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
    {
        var decisions = new List<TableAccessDecision>(objects.Count);
        foreach (var table in objects)
        {
            decisions.Add(await DecideAsync(new AccessRequest(subject, table, operation, transport), ct));
        }

        return decisions;
    }

    public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
}
