namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Generic;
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
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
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
        IDataSourceTransportGate? transportGate = null,
        Autheris.Application.Usage.IUsageAggregator? usage = null) =>
        new(
            decisionPoint,
            metadataRepository,
            maskingProvider,
            logger ?? NullLogger<StreamRlsPolicyEnforcer>.Instance,
            clientIpResolver ?? NullClientIpResolver.Instance,
            options ?? Options.Create(new GatewayOptions()),
            time ?? TimeProvider.System,
            transportGate ?? AllowAllTransportGate.Instance,
            usage ?? new Autheris.Application.Usage.UsageAggregator());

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
        TimeProvider? time = null,
        Autheris.Application.Plugins.Auth.IAuthPluginHost? authorizationHooks = null)
    {
        var options = Options.Create(new GatewayOptions
        {
            Plugins = new PluginsOptions { Auth = new Autheris.Domain.Options.Plugins.AuthPluginOptions { Enabled = authorizationHooks is not null, AllowAuthorizationHooks = authorizationHooks is not null } }
        });
        return new AccessDecisionPoint(
            options,
            resolutionService,
            consentRepository,
            cacheService,
            authPluginHost: authorizationHooks,
            mandatoryFilters: mandatoryFilters,
            typedPolicies: new TypedPolicySources(
                new RowPolicyFactory(new PolicyPredicateRenderer(), Autheris.Application.Policy.Lint.PolicyParserSetup.CreateParser()), new ColumnMaskPolicyFactory(new SqlDataMaskingProvider(options)), callerAttributes),
            timeProvider: time,
            rowScopeCompiler: rowScopes);
    }

    /// <summary>A decision with a typed row policy, as the decision point gives it for a SQL source.</summary>
    public static TableAccessDecision Filtered(TableIdentifier table, string filter)
    {
        var rows = new RowPolicyFactory(new PolicyPredicateRenderer(), Autheris.Application.Policy.Lint.PolicyParserSetup.CreateParser());
        var predicate = rows.ParseAdminPredicate(
            filter, new TrinoSqlEngine.Governance.TableIdentity(table.Schema, table.TableName), ["status", "amount", "email", "level", "department"], DatabaseDialect.PostgreSql);
        return TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(rows.FromPredicate(predicate, DatabaseDialect.PostgreSql));
    }
}
