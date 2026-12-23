namespace Autheris.Tests.Unit.TestDoubles;

using System;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Pipeline;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;

/// <summary>
/// Test-only factory that keeps the long optional-parameter shape of the former constructor and maps it onto the grouped
/// dependency records of <see cref="GovernedSqlExecutionService"/> (R-4).
/// </summary>
public static class GovernedSqlExecutionServiceFactory
{
    public static GovernedSqlExecutionService Create(
        IOptions<GatewayOptions> options,
        IAuditLogRepository auditLogRepository,
        IProviderExecutionGuard executionGuard,
        IConsentResolutionService? consentResolution = null,
        ITableMetadataRepository? tableRepository = null,
        ISqlConnectionFactory? connectionFactory = null,
        IClientIpResolver? clientIpResolver = null,
        IHostEnvironment? environment = null,
        ILogger<GovernedSqlExecutionService>? logger = null,
        IConsentRepository? consentRepository = null,
        IKeyVaultSecretProvider? secretProvider = null,
        ISqlEngine? sqlEngine = null,
        ISqlSecurityValidator? sqlSecurityValidator = null,
        ITableReadConcurrencyGate? concurrencyGate = null,
        IDbSessionContextInitializer? sessionInitializer = null,
        IConsentCacheService? consentCache = null,
        IMandatoryRowFilterResolver? mandatoryFilters = null,
        ISchemaContractManager? contractManager = null,
        IAccessProfileRepository? accessProfileRepository = null,
        IMemoryCache? memoryCache = null,
        IFederatedQueryExecutionService? federatedExecutionService = null,
        TypedPolicySources? typedPolicies = null,
        GovernancePolicyFactory? policyFactory = null,
        CompiledSqlAuditDigester? auditDigester = null,
        IAuditWriter? auditWriter = null,
        Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? timeZoneState = null,
        Autheris.Application.Sql.Paging.IWebSqlPageTokenCodec? pageTokenCodec = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? accessDecisionPoint = null,
        Autheris.Application.Policy.WriteGrants.IWriteBudgetStore? writeBudgetStore = null,
        Autheris.Application.Sql.ResultCache.IWebSqlResultCache? resultCache = null,
        Autheris.Application.Common.Quota.IQueryCostQuota? costQuota = null,
        Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService? functionReference = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
        Autheris.Application.DataSources.IDataSourceOptionsResolver? liveEnablement = null,
        Autheris.Application.Usage.IUsageRecorder? usageRecorder = null)
    {
        var rewrite = new GovernedSqlRewriteDependencies( consentResolution, tableRepository, clientIpResolver, consentRepository, sqlEngine, policyFactory,
            sqlSecurityValidator, consentCache, mandatoryFilters, contractManager, accessProfileRepository,
            memoryCache, typedPolicies, timeZoneState, accessDecisionPoint, LiveEnablement: liveEnablement);
        var execution = new GovernedSqlExecutionDependencies(connectionFactory, environment, concurrencyGate, sessionInitializer, secretProvider, auditDigester, PageTokenCodec: pageTokenCodec, CostQuota: costQuota, ScopeGuard: scopeGuard, WriteBudgetStore: writeBudgetStore, ResultCache: resultCache,
            FunctionReference: functionReference is null ? null : new Lazy<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService>(() => functionReference),
            LiveEnablement: liveEnablement);
        var lazyFederated = federatedExecutionService is null ? null : new Lazy<IFederatedQueryExecutionService>(() => federatedExecutionService);
        return new GovernedSqlExecutionService(options, auditWriter ?? new AuditWriter(auditLogRepository, NullLogger<AuditWriter>.Instance), executionGuard, rewrite, execution, usageRecorder ?? new Autheris.Tests.Common.Fakes.RecordingUsageRecorder(), lazyFederated, logger);
    }
}
