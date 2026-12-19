namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Webhooks;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public class PostgreSqlGovernanceRepository : GovernanceRepository
{
    public PostgreSqlGovernanceRepository(
        IEpochValidationService epochValidationService,
        IOptions<GatewayOptions> options,
        IHostEnvironment environment,
        IKeyVaultSecretProvider secretProvider,
        IAuditChainAnchorStore auditAnchorStore,
        ICallerContextProvider callerContextProvider,
        ILogger<GovernanceRepository>? logger = null,
        IEventBus? eventBus = null,
        IConsentMaterializationGuard? materializationGuard = null,
        IGrantWriter? grantWriter = null,
        IIndividualGrantLimits? individualGrantLimits = null)
        : base(
            epochValidationService,
            options,
            environment,
            secretProvider,
            auditAnchorStore,
            callerContextProvider,
            logger,
            eventBus,
            materializationGuard,
            grantWriter,
            individualGrantLimits: individualGrantLimits)
    {
    }

    public static class WebhookOutboxSql
    {
        public static string ClaimBatch() => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.ClaimBatch();
        public static string Enqueue => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.Enqueue;
        public static string FencedUpdate(string setClause) => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.FencedUpdate(setClause);
        public static string DeferSubscription => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.DeferSubscription;
        public static string ListDeadLetters => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.ListDeadLetters;
        public static string CountPending => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.CountPending;
        public static string Purge => GovernanceWebhookOutbox.WebhookOutboxPostgreSql.Purge;
    }

    internal static void BindFencedUpdate(DbCommand cmd, WebhookFencedValues v) =>
        GovernanceWebhookOutbox.WebhookOutboxPostgreSql.BindFencedUpdate(cmd, v);

    public static class ConsentGrantSql
    {
        public static string RevokeTarget => GovernanceRepository.ConsentGrantPostgreSql.RevokeTarget;
    }

    public new static class AuditSql
    {
        public static string InsertPurgeCheckpoint => GovernanceRepository.AuditSql.InsertPurgeCheckpointPg;
    }
}

public class SqlServerGovernanceRepository : GovernanceRepository
{
    public SqlServerGovernanceRepository(
        IEpochValidationService epochValidationService,
        IOptions<GatewayOptions> options,
        IHostEnvironment environment,
        IKeyVaultSecretProvider secretProvider,
        IAuditChainAnchorStore auditAnchorStore,
        ICallerContextProvider callerContextProvider,
        ILogger<GovernanceRepository>? logger = null,
        IEventBus? eventBus = null,
        IConsentMaterializationGuard? materializationGuard = null,
        IGrantWriter? grantWriter = null,
        IIndividualGrantLimits? individualGrantLimits = null)
        : base(
            epochValidationService,
            options,
            environment,
            secretProvider,
            auditAnchorStore,
            callerContextProvider,
            logger,
            eventBus,
            materializationGuard,
            grantWriter,
            individualGrantLimits: individualGrantLimits)
    {
    }

    public static class WebhookOutboxSql
    {
        public static string ClaimBatch() => GovernanceWebhookOutbox.WebhookOutboxSqlServer.ClaimBatch();
        public static string Enqueue => GovernanceWebhookOutbox.WebhookOutboxSqlServer.Enqueue;
        public static string FencedUpdate(string setClause) => GovernanceWebhookOutbox.WebhookOutboxSqlServer.FencedUpdate(setClause);
        public static string DeferSubscription => GovernanceWebhookOutbox.WebhookOutboxSqlServer.DeferSubscription;
        public static string ListDeadLetters => GovernanceWebhookOutbox.WebhookOutboxSqlServer.ListDeadLetters;
        public static string CountPending => GovernanceWebhookOutbox.WebhookOutboxSqlServer.CountPending;
        public static string Purge => GovernanceWebhookOutbox.WebhookOutboxSqlServer.Purge;
    }

    internal static void BindFencedUpdate(DbCommand cmd, WebhookFencedValues v) =>
        GovernanceWebhookOutbox.WebhookOutboxSqlServer.BindFencedUpdate(cmd, v);

    public static class ConsentGrantSql
    {
        public static string RevokeTarget => GovernanceRepository.ConsentGrantSqlServer.RevokeTarget;
    }

    public new static class AuditSql
    {
        public static string InsertPurgeCheckpoint => GovernanceRepository.AuditSql.InsertPurgeCheckpointSs;
    }
}
