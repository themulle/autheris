namespace Autheris.Application.Sql.Services;

using Autheris.Application.Governance.Contracts;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;
using TrinoSqlEngine;

/// <summary>Optional collaborators of the governed rewrite pipeline (forwarded to <c>GovernedSqlRewriter</c>).</summary>
public sealed record GovernedSqlRewriteDependencies(
    IConsentResolutionService? ConsentResolution = null,
    ITableMetadataRepository? TableRepository = null,
    IClientIpResolver? ClientIpResolver = null,
    IConsentRepository? ConsentRepository = null,
    ISqlEngine? SqlEngine = null,
    GovernancePolicyFactory? PolicyFactory = null,
    ISqlSecurityValidator? SqlSecurityValidator = null,
    IConsentCacheService? ConsentCache = null,
    IMandatoryRowFilterResolver? MandatoryFilters = null,
    ISchemaContractManager? ContractManager = null,
    IAccessProfileRepository? AccessProfileRepository = null,
    IMemoryCache? MemoryCache = null,
    TypedPolicySources? TypedPolicies = null,
    Autheris.Application.Sql.TimeZones.ITimeZoneConversionState? TimeZoneState = null,
    Autheris.Application.Policy.Pdp.IAccessDecisionPoint? AccessDecisionPoint = null,
    Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.AnalyticsOptions>? AnalyticsOptions = null,
    Autheris.Application.Common.Interfaces.IProtectionSnapshotProvider? ProtectionProvider = null,
    Microsoft.Extensions.DependencyInjection.IServiceProviderIsService? ServicePresence = null,
    IHitLStepUpEnforcer? HitLStepUpEnforcer = null,
    SqlStage1AnalysisCache? AnalysisCache = null,
    Autheris.Application.DataSources.IDataSourceOptionsResolver? LiveEnablement = null);

/// <summary>Optional collaborators of the governed database execution (forwarded to <c>GovernedSqlExecutor</c>).</summary>
public sealed record GovernedSqlExecutionDependencies(
    ISqlConnectionFactory? ConnectionFactory = null,
    IHostEnvironment? Environment = null,
    ITableReadConcurrencyGate? ConcurrencyGate = null,
    IDbSessionContextInitializer? SessionInitializer = null,
    IKeyVaultSecretProvider? SecretProvider = null,
    CompiledSqlAuditDigester? AuditDigester = null,
    Autheris.Application.DataSources.IDataSourceTransportGate? TransportGate = null,
    Autheris.Application.Common.Quota.IQueryCostQuota? CostQuota = null,
    Autheris.Application.Sql.Paging.IWebSqlPageTokenCodec? PageTokenCodec = null,
    Autheris.Application.Policy.WriteGrants.IWriteBudgetStore? WriteBudgetStore = null,
    Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? ScopeGuard = null,
    Autheris.Application.Sql.ResultCache.IWebSqlResultCache? ResultCache = null,
    System.Lazy<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService>? FunctionReference = null,
    Autheris.Application.DataSources.IDataSourceOptionsResolver? LiveEnablement = null,
    Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget? InFlightBudget = null,
    System.Lazy<Autheris.Application.Analytics.Semantic.ISemanticWebSqlExecutionService>? SemanticWebSql = null);
