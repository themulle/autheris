namespace Autheris.Tests.Unit.TestDoubles;

using System;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Streaming.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

internal static class StreamRlsPolicyEnforcerTestFactory
{
    /// <summary>An enforcer over a given decision point.</summary>
    public static StreamRlsPolicyEnforcer Create(
        IAccessDecisionPoint decisionPoint,
        ITableMetadataRepository metadataRepository,
        IColumnMaskingProvider maskingProvider,
        ILogger<StreamRlsPolicyEnforcer>? logger = null,
        IClientIpResolver? clientIpResolver = null,
        IOptions<GatewayOptions>? options = null,
        TimeProvider? time = null,
        IDataSourceTransportGate? transportGate = null) =>
        new(
            decisionPoint,
            metadataRepository,
            maskingProvider,
            logger ?? NullLogger<StreamRlsPolicyEnforcer>.Instance,
            clientIpResolver ?? NullClientIpResolver.Instance,
            options ?? Options.Create(new GatewayOptions()),
            time ?? TimeProvider.System,
            transportGate ?? AllowAllTransportGate.Instance);

    /// <summary>An enforcer over the production decision point for the grants of a repository.</summary>
    public static StreamRlsPolicyEnforcer FromGrants(
        ITableMetadataRepository metadataRepository,
        IColumnMaskingProvider maskingProvider,
        IConsentRepository consentRepository,
        IConsentResolutionService resolutionService,
        IConsentCacheService? cacheService = null,
        IMandatoryRowFilterResolver? mandatoryFilters = null,
        ICallerAttributeResolver? callerAttributes = null,
        RowScopeCompiler? rowScopes = null,
        TimeProvider? time = null,
        IDataSourceTransportGate? transportGate = null) =>
        Create(
            DecisionPoint(consentRepository, resolutionService, cacheService, mandatoryFilters, callerAttributes, rowScopes, time),
            metadataRepository, maskingProvider, time: time, transportGate: transportGate);

    public static AccessDecisionPoint DecisionPoint(
        IConsentRepository consentRepository,
        IConsentResolutionService resolutionService,
        IConsentCacheService? cacheService = null,
        IMandatoryRowFilterResolver? mandatoryFilters = null,
        ICallerAttributeResolver? callerAttributes = null,
        RowScopeCompiler? rowScopes = null,
        TimeProvider? time = null)
    {
        var options = Options.Create(new GatewayOptions());
        return new AccessDecisionPoint(
            options,
            resolutionService,
            consentRepository,
            cacheService,
            mandatoryFilters: mandatoryFilters,
            typedPolicies: new TypedPolicySources(
                new RowPolicyFactory(new PolicyPredicateRenderer()), new ColumnMaskPolicyFactory(new SqlDataMaskingProvider(options)), callerAttributes),
            timeProvider: time,
            rowScopeCompiler: rowScopes);
    }
}
