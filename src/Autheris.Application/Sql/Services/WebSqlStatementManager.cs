namespace Autheris.Application.Sql.Services;

using Autheris.Application.Common;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Application.DataSources;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Thread-safe in-memory statement manager implementing the Trino REST client query lifecycle
/// (wait_timeout fast-path, continuation polling via nextUri, and cancellation).
/// </summary>
public sealed class WebSqlStatementManager : IWebSqlStatementManager, IDisposable
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<WebSqlStatementManager>? _logger;
    private readonly TimeSpan _retentionPeriod;
    private readonly int _maxSessionsPerUser;
    private readonly int _maxTotalSessions;
    private readonly ConcurrentDictionary<string, StatementSession> _sessions = new(StringComparer.Ordinal);
    private readonly object _capacityLock = new();
    private readonly Dictionary<string, int> _inFlightUserReservations = new();
    private int _inFlightGlobalReservations;
    private readonly Timer? _cleanupTimer;
    private long _statementCounter;
    private bool _disposed;

    private static readonly TimeSpan DefaultRetention = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MaxWaitTimeout = TimeSpan.FromSeconds(300);

    private readonly GatewayOptions? _gatewayOptions;
    private readonly WebSqlStatementClusterStore? _clusterStore;
    private readonly IAsyncDisposable? _cancelSubscription;

    public WebSqlStatementManager(
        IServiceScopeFactory scopeFactory,
        ILogger<WebSqlStatementManager>? logger = null,
        IOptions<GatewayOptions>? options = null,
        TimeSpan? retentionPeriod = null,
        int? maxSessionsPerUser = null,
        int? maxTotalSessions = null,
        IServiceProviderIsService? servicePresence = null,
        WebSqlStatementClusterStore? clusterStore = null)
    {
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        if (servicePresence is not null)
        {
            if (!servicePresence.IsService(typeof(Autheris.Application.Catalog.Discovery.IDiscoveryService)))
            {
                throw new InvalidOperationException("IDiscoveryService must be registered to construct WebSqlStatementManager.");
            }

            if (!servicePresence.IsService(typeof(Autheris.Application.Policy.Pdp.IAccessDecisionPoint)))
            {
                throw new InvalidOperationException("IAccessDecisionPoint must be registered to construct WebSqlStatementManager.");
            }
        }

        _logger = logger;
        _gatewayOptions = options?.Value;

        var webSqlOpt = options?.Value?.WebSql;
        _retentionPeriod = retentionPeriod ?? (webSqlOpt != null && webSqlOpt.StatementRetentionMinutes > 0
            ? TimeSpan.FromMinutes(webSqlOpt.StatementRetentionMinutes)
            : DefaultRetention);
        _maxSessionsPerUser = maxSessionsPerUser ?? (webSqlOpt?.MaxConcurrentSessionsPerUser > 0 ? webSqlOpt.MaxConcurrentSessionsPerUser : 10);
        _maxTotalSessions = maxTotalSessions ?? (webSqlOpt?.MaxTotalStatementSessions > 0 ? webSqlOpt.MaxTotalStatementSessions : 1000);
        _cleanupTimer = new Timer(CleanupExpiredSessions, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        _clusterStore = clusterStore;
        _cancelSubscription = _clusterStore?.SubscribeCancelSignals(HandleRemoteCancelSignalAsync);
    }

    public WebSqlStatementManager(
        IServiceScopeFactory scopeFactory,
        ILogger<WebSqlStatementManager>? logger,
        TimeSpan? retentionPeriod)
        : this(scopeFactory, logger, options: null, retentionPeriod: retentionPeriod)
    {
    }

    public async Task<StatementExecutionStatus> SubmitOrWaitAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        Sid owner,
        TimeSpan waitTimeout,
        DataSourceTransportFlags ingress = DataSourceTransportFlags.None,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);
        if (string.IsNullOrWhiteSpace(owner.Value))
        {
            throw new ArgumentException("Owner Sid must not be null or whitespace.", nameof(owner));
        }

        string userSid = owner.Value;
        var reservationKey = userSid;
        ReserveCapacity(reservationKey);
        bool committed = false;
        CancellationTokenSource? sessionCts = null;

        try
        {
            if (!request.PlannedTableRead && request.Admission == null)
            {
                using var admitScope = _scopeFactory.CreateScope();
                var costQuota = admitScope.ServiceProvider.GetService<Autheris.Application.Common.Quota.IQueryCostQuota>();
                var sqlEngine = admitScope.ServiceProvider.GetService<ISqlEngine>();
                if (costQuota != null && sqlEngine != null)
                {
                    var meta = await AnalyzeForCostAsync(admitScope.ServiceProvider, sqlEngine, request, ct).ConfigureAwait(false);
                    var webSqlCost = _gatewayOptions?.WebSql?.Cost ?? new WebSqlCostOptions();

                    // a statement the client analysis rejects is admitted at the minimum: the governed pipeline rejects it with the
                    // same token options (and charges the failure fee), or the Trino metadata emulation answers it.
                    int cEst = meta is null
                        ? 1
                        : Autheris.Application.Sql.Cost.WebSqlStatementCost.Estimate(
                            meta,
                            request.RowLimit ?? SqlRowLimit.For(_gatewayOptions?.WebSql ?? new WebSqlOptions()),
                            page: null,
                            indexHints: null,
                            _gatewayOptions ?? new GatewayOptions());

                    var admission = await costQuota.AdmitAsync(
                        new Autheris.Application.Common.Quota.QueryCostRequest(
                            Principal: user,
                            ApiKey: null,
                            ClientIp: null,
                            EstimatedCost: cEst,
                            TransportMaxCost: Autheris.Application.Sql.Cost.WebSqlStatementCost.InstallationCeiling(webSqlCost),
                            CapByTierMaxCostPerQuery: false),
                        ct).ConfigureAwait(false);

                    if (admission.Outcome == Autheris.Application.Common.Quota.QueryCostOutcome.OverCost)
                    {
                        throw new SqlCostExceededException(cEst, admission.MaxAllowedCost);
                    }
                    if (admission.Outcome == Autheris.Application.Common.Quota.QueryCostOutcome.QuotaExhausted)
                    {
                        throw new SqlQuotaExhaustedException(admission.RetryAfterSeconds);
                    }

                    request = request with { Admission = admission };
                }
            }

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
            long counter = Interlocked.Increment(ref _statementCounter);
            string statementId = $"{DateTime.UtcNow:yyyyMMdd_HHmmss}_{counter:00000}_{RandomNumberGenerator.GetHexString(32, lowercase: true)}";
            sessionCts = new CancellationTokenSource();
            var sessionToken = sessionCts.Token;
            var sw = Stopwatch.StartNew();

            var sources = new SourceHolder();
            var cancelFlag = new CancelFlag();
            var createdAt = DateTimeOffset.UtcNow;
            var executionTask = RunSessionAsync(statementId, userSid, request, user, ingress, sources, cancelFlag, createdAt, sw, sessionToken);

            var session = new StatementSession(statementId, userSid, createdAt, sw, sessionCts, executionTask, ingress, sources, cancelFlag);
            CommitSession(reservationKey, session);
            committed = true;

            if (_clusterStore is not null && !executionTask.IsCompleted)
            {
                await PersistStatusAsync(
                    session,
                    new StatementExecutionStatus(statementId, "RUNNING", null, null, sw.ElapsedMilliseconds, CreatedAt: session.CreatedAt),
                    completedAt: null).ConfigureAwait(false);
            }

            return await WaitForSessionAsync(session, waitTimeout, ct).ConfigureAwait(false);
        }
        finally
        {
            if (!committed)
            {
                ReleaseReservation(reservationKey);
                await SettleUncommittedAdmissionAsync(request.Admission).ConfigureAwait(false);
                if (sessionCts != null)
                {
                    try { sessionCts.Cancel(); } catch { }
                    try { sessionCts.Dispose(); } catch { }
                }
            }
        }
    }

    public async Task<StatementExecutionStatus> GetStatusOrWaitAsync(
        string statementId,
        ClaimsPrincipal user,
        Sid owner,
        TimeSpan waitTimeout,
        DataSourceTransportFlags ingress = DataSourceTransportFlags.None,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statementId);
        ArgumentNullException.ThrowIfNull(user);
        if (string.IsNullOrWhiteSpace(owner.Value))
        {
            throw new ArgumentException("Owner Sid must not be null or whitespace.", nameof(owner));
        }

        if (!_sessions.TryGetValue(statementId, out var session))
        {
            if (_clusterStore is not null)
            {
                return await GetRemoteStatusOrWaitAsync(statementId, owner, waitTimeout, ingress, ct).ConfigureAwait(false);
            }

            throw new KeyNotFoundException($"Statement '{statementId}' was not found or has expired.");
        }

        ValidateSessionOwnership(session, owner);

        // Issue #447: the statement is only served over the ingress that created it, and every page is
        // re-checked against the live source configuration. A denial returns a FAILED status without data.
        if (await RecheckTransportAsync(session, owner, ingress, ct).ConfigureAwait(false) is { } denied)
        {
            return denied;
        }

        var status = await WaitForSessionAsync(session, waitTimeout, ct).ConfigureAwait(false);
        if (status.State == "FINISHED" &&
            await RecheckTransportAsync(session, owner, ingress, ct).ConfigureAwait(false) is { } deniedAfterWait)
        {
            return deniedAfterWait;
        }

        return status;
    }

    private Task<StatementExecutionStatus?> RecheckTransportAsync(
        StatementSession session, Sid owner, DataSourceTransportFlags ingress, CancellationToken ct) =>
        RecheckTransportCoreAsync(session.StatementId, session.Ingress, session.Sources.Names, session.Stopwatch.ElapsedMilliseconds, session.CreatedAt, owner, ingress, ct);

    private async Task<StatementExecutionStatus?> RecheckTransportCoreAsync(
        string statementId,
        DataSourceTransportFlags expectedIngress,
        IReadOnlyList<string> sourceNames,
        long elapsedMillis,
        DateTimeOffset createdAt,
        Sid owner,
        DataSourceTransportFlags ingress,
        CancellationToken ct)
    {
        using var scope = _scopeFactory.CreateScope();
        var provider = scope.ServiceProvider;
        var gate = provider.GetService<IDataSourceTransportGate>() ?? DenyAllTransportGate.Instance;
        try
        {
            if (ingress != DataSourceTransportFlags.None)
            {
                provider.GetService<IIngressTransportContext>()?.Set(ingress);
            }

            // The audit context of this fresh scope carries the fetching caller, so the denial event names the right actor.
            if (provider.GetService<Autheris.Domain.Audit.AuditContext>() is { } auditContext)
            {
                auditContext.ActorSid = owner;
            }

            if (expectedIngress != ingress)
            {
                var recorder = provider.GetService<ITransportDenialRecorder>();
                if (recorder != null)
                {
                    await recorder.RecordDenialAsync(
                        new TransportDenial("statement-binding", null, ingress, TransportDecisionReason.IngressMismatch), ct).ConfigureAwait(false);
                }

                throw new Autheris.Domain.Exceptions.TransportNotAllowedException(null, ingress);
            }

            if (sourceNames.Count > 0)
            {
                await gate.EnsureCatalogSourcesAsync(sourceNames, ct).ConfigureAwait(false);
            }

            return null;
        }
        catch (Autheris.Domain.Exceptions.TransportNotAllowedException)
        {
            return new StatementExecutionStatus(
                statementId, "FAILED", null, null, elapsedMillis,
                Failure: new SqlFailure(SqlFailureKind.TransportDenied, "Access to the data source is not allowed over this transport.", Autheris.Domain.Exceptions.TransportNotAllowedException.Code),
                CreatedAt: createdAt);
        }
    }

    public async Task<bool> CancelStatementAsync(
        string statementId,
        ClaimsPrincipal user,
        Sid owner,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statementId);
        ArgumentNullException.ThrowIfNull(user);
        if (string.IsNullOrWhiteSpace(owner.Value))
        {
            throw new ArgumentException("Owner Sid must not be null or whitespace.", nameof(owner));
        }

        if (!_sessions.TryGetValue(statementId, out var session))
        {
            if (_clusterStore is null)
            {
                return false;
            }

            var remote = await _clusterStore.GetAsync(statementId, ct).ConfigureAwait(false);
            if (remote is null)
            {
                return false;
            }

            ValidateOwnerSid(remote.OwnerSid, owner);
            return await _clusterStore.MarkCancelledAsync(statementId, owner.Value, ct).ConfigureAwait(false);
        }

        ValidateSessionOwnership(session, owner);
        session.IsCancelled = true;
        try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
        if (_clusterStore is not null)
        {
            await _clusterStore.MarkCancelledAsync(statementId, owner.Value, ct).ConfigureAwait(false);
        }

        return true;
    }

    private async Task<StatementExecutionStatus> GetRemoteStatusOrWaitAsync(
        string statementId,
        Sid owner,
        TimeSpan waitTimeout,
        DataSourceTransportFlags ingress,
        CancellationToken ct)
    {
        var record = await _clusterStore!.GetAsync(statementId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Statement '{statementId}' was not found or has expired.");

        ValidateOwnerSid(record.OwnerSid, owner);

        if (await RecheckTransportCoreAsync(
                record.StatementId, record.Ingress, record.SourceNames, record.Status.ElapsedTimeMillis, record.CreatedAtUtc, owner, ingress, ct).ConfigureAwait(false) is { } denied)
        {
            return denied;
        }

        if (record.Status.State is "QUEUED" or "RUNNING" && waitTimeout > TimeSpan.Zero)
        {
            var effectiveTimeout = waitTimeout > MaxWaitTimeout ? MaxWaitTimeout : waitTimeout;
            var deadline = _clusterStore.UtcNow + effectiveTimeout;
            while (record.Status.State is "QUEUED" or "RUNNING" && _clusterStore.UtcNow < deadline)
            {
                var remaining = deadline - _clusterStore.UtcNow;
                var delay = remaining < TimeSpan.FromMilliseconds(25) ? remaining : TimeSpan.FromMilliseconds(25);
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, ct).ConfigureAwait(false);
                }

                var refreshed = await _clusterStore.GetAsync(statementId, ct).ConfigureAwait(false);
                if (refreshed is null)
                {
                    break;
                }

                record = refreshed;
            }

            if (record.Status.State == "FINISHED" &&
                await RecheckTransportCoreAsync(
                    record.StatementId, record.Ingress, record.SourceNames, record.Status.ElapsedTimeMillis, record.CreatedAtUtc, owner, ingress, ct).ConfigureAwait(false) is { } deniedAfterWait)
            {
                return deniedAfterWait;
            }
        }

        return RemoteStatus(record);
    }

    /// <summary>
    /// The answer of a replica that does not hold the statement: the shared record carries metadata only, so a finished statement
    /// with rows answers <see cref="WebSqlStatementClusterStore.ResultNodeLocalCode"/> (503-class) instead of an empty or partial
    /// result. A finished statement without rows is complete as it is.
    /// </summary>
    private static StatementExecutionStatus RemoteStatus(WebSqlStatementClusterRecord record)
    {
        var status = record.Status;
        if (!string.Equals(status.State, "FINISHED", StringComparison.Ordinal))
        {
            return status with { Data = null };
        }

        if (record.RowCount == 0)
        {
            return status with { Data = Array.Empty<IReadOnlyList<object?>>() };
        }

        return new StatementExecutionStatus(
            record.StatementId,
            "FAILED",
            null,
            null,
            status.ElapsedTimeMillis,
            Failure: new SqlFailure(
                SqlFailureKind.Unavailable,
                WebSqlStatementClusterStore.ResultNodeLocalMessage,
                WebSqlStatementClusterStore.ResultNodeLocalCode),
            CreatedAt: status.CreatedAt ?? record.CreatedAtUtc);
    }

    private Task PersistStatusAsync(StatementSession session, StatementExecutionStatus status, DateTimeOffset? completedAt) =>
        PersistStatusCoreAsync(session.StatementId, session.UserSid, session.Ingress, session.Sources.Names, session.CreatedAt, status, completedAt);

    private Task PersistStatusCoreAsync(
        string statementId,
        string ownerSid,
        DataSourceTransportFlags ingress,
        IReadOnlyList<string> sourceNames,
        DateTimeOffset createdAt,
        StatementExecutionStatus status,
        DateTimeOffset? completedAt) =>
        _clusterStore!.SaveAsync(
            new WebSqlStatementClusterRecord(
                statementId,
                ownerSid,
                ingress,
                sourceNames,
                status,
                createdAt,
                completedAt),
            CancellationToken.None);

    private Task<PreparedStatementResult> RunSessionAsync(
        string statementId,
        string ownerSid,
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        DataSourceTransportFlags ingress,
        SourceHolder sources,
        CancelFlag cancelFlag,
        DateTimeOffset createdAt,
        Stopwatch sw,
        CancellationToken sessionToken) =>
        Task.Run(async () =>
        {
            // the body always starts (no token on Task.Run), so the reservation is settled on every path: success, failure and a
            // cancellation that arrives before or during the work. Settling twice is a no-op.
            using var scope = _scopeFactory.CreateScope();
            try
            {
                sessionToken.ThrowIfCancellationRequested();
                var prepared = await ExecuteSessionAsync(scope, request, user, ingress, sources, sessionToken).ConfigureAwait(false);
                if (_clusterStore is not null)
                {
                    var finishedStatus = new StatementExecutionStatus(
                        statementId, "FINISHED", prepared.Columns, prepared.Data, sw.ElapsedMilliseconds,
                        Failure: null, Truncated: prepared.Truncated, ColumnTypes: prepared.ColumnTypes,
                        CreatedAt: createdAt);
                    await PersistStatusCoreAsync(statementId, ownerSid, ingress, sources.Names, createdAt, finishedStatus, _clusterStore.UtcNow).ConfigureAwait(false);
                }

                return prepared;
            }
            catch (OperationCanceledException ex) when (Errors.SqlCompilerErrorMapper.TryMap(ex, out _))
            {
                if (_clusterStore is not null)
                {
                    var failedStatus = new StatementExecutionStatus(
                        statementId, "FAILED", null, null, sw.ElapsedMilliseconds,
                        Failure: SqlFailureClassifier.Classify(ex), CreatedAt: createdAt);
                    await PersistStatusCoreAsync(statementId, ownerSid, ingress, sources.Names, createdAt, failedStatus, _clusterStore.UtcNow).ConfigureAwait(false);
                }

                throw;
            }
            catch (OperationCanceledException)
            {
                if (_clusterStore is not null)
                {
                    var canceledMessage = cancelFlag.IsCancelled
                        ? SqlFailureClassifier.ClientCanceledMessage
                        : SqlFailureClassifier.GenericCanceledMessage;
                    var canceledStatus = new StatementExecutionStatus(
                        statementId, "CANCELED", null, null, sw.ElapsedMilliseconds,
                        Failure: new SqlFailure(SqlFailureKind.Canceled, canceledMessage), CreatedAt: createdAt);
                    await PersistStatusCoreAsync(statementId, ownerSid, ingress, sources.Names, createdAt, canceledStatus, _clusterStore.UtcNow).ConfigureAwait(false);
                }

                throw;
            }
            catch (Exception ex)
            {
                if (_clusterStore is not null)
                {
                    var failedStatus = new StatementExecutionStatus(
                        statementId, "FAILED", null, null, sw.ElapsedMilliseconds,
                        Failure: SqlFailureClassifier.Classify(ex), CreatedAt: createdAt);
                    await PersistStatusCoreAsync(statementId, ownerSid, ingress, sources.Names, createdAt, failedStatus, _clusterStore.UtcNow).ConfigureAwait(false);
                }

                throw;
            }
            finally
            {
                await SettleAdmissionAsync(scope.ServiceProvider, request.Admission).ConfigureAwait(false);
            }
        }, CancellationToken.None);

    private ValueTask HandleRemoteCancelSignalAsync(WebSqlStatementCancelSignal signal)
    {
        if (signal is null || !_sessions.TryGetValue(signal.StatementId, out var session))
        {
            return ValueTask.CompletedTask;
        }

        if (!string.Equals(session.UserSid, signal.OwnerSid, StringComparison.Ordinal))
        {
            return ValueTask.CompletedTask;
        }

        session.IsCancelled = true;
        try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
        return ValueTask.CompletedTask;
    }

    private async Task<StatementExecutionStatus> WaitForSessionAsync(
        StatementSession session,
        TimeSpan waitTimeout,
        CancellationToken ct)
    {
        if (session.ExecutionTask.IsCompleted || waitTimeout <= TimeSpan.Zero)
        {
            return BuildStatus(session);
        }

        var effectiveTimeout = waitTimeout > MaxWaitTimeout ? MaxWaitTimeout : waitTimeout;
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var delayTask = Task.Delay(effectiveTimeout, linkedCts.Token);

        var completedTask = await Task.WhenAny(session.ExecutionTask, delayTask).ConfigureAwait(false);
        if (completedTask == session.ExecutionTask)
        {
            try { linkedCts.Cancel(); } catch (ObjectDisposedException) { }
        }

        return BuildStatus(session);
    }

    private StatementExecutionStatus BuildStatus(StatementSession session) =>
        BuildStatusCore(session) with { CreatedAt = session.CreatedAt };

    private StatementExecutionStatus BuildStatusCore(StatementSession session)
    {
        long elapsedMillis = session.Stopwatch.ElapsedMilliseconds;

        if (session.IsCancelled)
        {
            return new StatementExecutionStatus(
                session.StatementId, "CANCELED", null, null, elapsedMillis,
                Failure: new SqlFailure(SqlFailureKind.Canceled, SqlFailureClassifier.ClientCanceledMessage));
        }

        if (session.ExecutionTask.IsCanceled && CanceledGovernedError(session.ExecutionTask) is { } governedFailure)
        {
            return new StatementExecutionStatus(
                session.StatementId, "FAILED", null, null, elapsedMillis,
                Failure: SqlFailureClassifier.Classify(governedFailure));
        }

        if (session.ExecutionTask.IsCanceled)
        {
            return new StatementExecutionStatus(
                session.StatementId, "CANCELED", null, null, elapsedMillis,
                Failure: new SqlFailure(SqlFailureKind.Canceled, SqlFailureClassifier.GenericCanceledMessage));
        }

        if (session.ExecutionTask.IsFaulted)
        {
            var ex = session.ExecutionTask.Exception?.InnerException ?? session.ExecutionTask.Exception;
            _logger?.Error(ex, "WebSQL async execution faulted for statement {StatementId}", session.StatementId);
            return new StatementExecutionStatus(
                session.StatementId, "FAILED", null, null, elapsedMillis,
                Failure: SqlFailureClassifier.Classify(ex));
        }

        if (session.ExecutionTask.IsCompletedSuccessfully)
        {
            var prepared = session.ExecutionTask.Result;
            return new StatementExecutionStatus(
                session.StatementId, "FINISHED", prepared.Columns, prepared.Data, elapsedMillis,
                Failure: null,
                Truncated: prepared.Truncated,
                ColumnTypes: prepared.ColumnTypes);
        }

        return new StatementExecutionStatus(session.StatementId, "RUNNING", null, null, elapsedMillis);
    }

    /// <summary>The work of one statement session in its own scope: the Trino metadata emulation, else the governed pipeline.</summary>
    private async Task<PreparedStatementResult> ExecuteSessionAsync(
        IServiceScope scope,
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        DataSourceTransportFlags ingress,
        SourceHolder sources,
        CancellationToken sessionToken)
    {
        // Issue #447: the background scope carries the ingress of the submitting request. An unstamped submit
        // (None) leaves the scope unset, which the transport gate denies.
        if (ingress != DataSourceTransportFlags.None)
        {
            scope.ServiceProvider.GetService<IIngressTransportContext>()?.Set(ingress);
        }

        if (!string.IsNullOrWhiteSpace(request.StepUpTicketId))
        {
            scope.ServiceProvider.GetService<Autheris.Application.Security.IHitLStepUpTicketContext>()?.SetSuppliedTicketId(request.StepUpTicketId);
        }

        GovernedSqlResult? metadataResult = null;
        var metadataRowLimit = (int)Math.Min(int.MaxValue, (request.RowLimit ?? SqlRowLimit.For(_gatewayOptions?.WebSql ?? new WebSqlOptions())).Effective(null));
        if (string.Equals(request.Transport, SqlTransports.Trino, StringComparison.Ordinal))
        {
            var metadataRepo = scope.ServiceProvider.GetService<ITableMetadataRepository>();
            var consentRepo = scope.ServiceProvider.GetService<IConsentRepository>();
            var consentResolver = scope.ServiceProvider.GetService<IConsentResolutionService>();
            var discovery = scope.ServiceProvider.GetRequiredService<Autheris.Application.Catalog.Discovery.IDiscoveryService>();
            var decisionPoint = scope.ServiceProvider.GetRequiredService<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
            var visibility = new TrinoMetadataVisibility(
                discovery,
                decisionPoint,
                Autheris.Application.Governance.Grants.IndividualGrantLimitsResolution.GetIndividualGrantLimits(scope.ServiceProvider));
            metadataResult = await TrinoMetadataQueryHandler.TryExecuteAsync(
                request.Sql, user, metadataRepo, consentRepo, _gatewayOptions, consentResolver, visibility, metadataRowLimit,
                scope.ServiceProvider.GetService<Autheris.Application.Sql.TimeZones.ITimeZoneConversionState>(), sessionToken).ConfigureAwait(false);
        }
        if (metadataResult != null)
        {
            if (metadataResult.Rows.Count > metadataRowLimit)
            {
                metadataResult = metadataResult with
                {
                    Rows = metadataResult.Rows.Take(metadataRowLimit).ToList(),
                    RowCount = metadataRowLimit,
                    Truncated = true
                };
            }

            var metadataBudget = request.ResultByteBudget ?? ResultByteBudget.BufferedDefault;
            metadataBudget.EnsureWithinBudget(metadataResult);
            return PrepareStatementResult(metadataResult);
        }

        var sqlService = scope.ServiceProvider.GetRequiredService<IGovernedSqlExecutionService>();
        try
        {
            var result = await sqlService.ExecuteQueryBufferedAsync(request, user, sessionToken).ConfigureAwait(false);
            var budget = request.ResultByteBudget ?? ResultByteBudget.BufferedDefault;
            budget.EnsureWithinBudget(result);
            return PrepareStatementResult(result);
        }
        finally
        {
            // Issue #447: the sources the choke points checked, kept to re-check later pages.
            sources.Names = scope.ServiceProvider.GetService<IDataSourceTransportGate>()?.CheckedSources ?? [];
        }
    }

    /// <summary>
    /// The analysis behind the submit cost estimate: the client token policy of Stage 1 on the text Stage 1 analyses (client
    /// placeholders normalized exactly as the governed pipeline does), from the process-wide analysis cache, so the pipeline that runs
    /// next reuses it. <c>null</c> when that analysis or the parameter checks reject the statement; the pipeline then rejects it the same
    /// way before it executes anything. A parse timeout, an exhausted parser or a cancellation still fails the submit, so a statement built
    /// to exhaust the parse budget is never parsed twice.
    /// </summary>
    private static async Task<TrinoSqlEngine.Analysis.SqlQueryMetadata?> AnalyzeForCostAsync(
        IServiceProvider services,
        ISqlEngine sqlEngine,
        GovernedSqlQueryRequest request,
        CancellationToken ct)
    {
        var cache = services.GetService<SqlStage1AnalysisCache>();
        try
        {
            // the raw text of a parameterized statement (@name) does not parse; costing it at the minimum would let the pipeline run an
            // expensive statement on that admission, because the pipeline reuses the admission instead of estimating again.
            GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);
            var sql = GovernedSqlExecutionService.NormalizeClientParameters(
                request.Sql,
                GovernedSqlExecutionService.MergeGatewayParameters(request),
                request.GatewayParameters,
                out _);
            return cache is not null
                ? await cache.AnalyzeAsync(sqlEngine, sql, Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, ct).ConfigureAwait(false)
                : await sqlEngine.AnalyzeAsync(sql.AsMemory(), Autheris.Application.Sql.Policy.ClientSqlTokenPolicy.Analysis, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OperationCanceledException { InnerException: TimeoutException })
        {
            // a syntax or token-policy rejection (the engine reports some as a canceled parse without a timeout)
            return null;
        }
    }

    private static async Task SettleAdmissionAsync(IServiceProvider services, Autheris.Application.Common.Quota.QueryCostAdmission? admission)
    {
        if (admission is null)
        {
            return;
        }

        try
        {
            var costQuota = services.GetService<Autheris.Application.Common.Quota.IQueryCostQuota>();
            if (costQuota != null)
            {
                await costQuota.SettleAsync(admission, 1, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch { }
    }

    /// <summary>A submit that fails before its session is committed (disposal, a throw while starting) settles the reservation itself.</summary>
    private async Task SettleUncommittedAdmissionAsync(Autheris.Application.Common.Quota.QueryCostAdmission? admission)
    {
        if (admission is null)
        {
            return;
        }

        try
        {
            using var scope = _scopeFactory.CreateScope();
            await SettleAdmissionAsync(scope.ServiceProvider, admission).ConfigureAwait(false);
        }
        catch { }
    }

    private static PreparedStatementResult PrepareStatementResult(GovernedSqlResult result)
    {
        var columns = result.Columns;
        var data = ConvertRowsTo2DArray(columns, result.Rows);
        var columnTypes = EncodeTrinoTypes(result.ColumnDescriptions, columns, data);
        return new PreparedStatementResult(columns, data, columnTypes, result.Truncated);
    }

    private static IReadOnlyList<TrinoColumnType> EncodeTrinoTypes(
        IReadOnlyList<SqlResultColumn>? descriptions,
        IReadOnlyList<string> columns,
        IReadOnlyList<IReadOnlyList<object?>> data)
    {
        var types = new TrinoColumnType[columns.Count];
        if (descriptions == null || descriptions.Count != columns.Count)
        {
            Array.Fill(types, TrinoColumnType.Varchar);
            return types;
        }

        for (int c = 0; c < columns.Count; c++)
        {
            int column = c;
            types[c] = TrinoColumnTypes.Map(descriptions[c], data.Select(row => row[column]));
        }

        foreach (var row in data)
        {
            var values = (object?[])row;
            for (int c = 0; c < types.Length; c++)
            {
                values[c] = TrinoColumnTypes.Encode(values[c], types[c]);
            }
        }

        return types;
    }

    private static IReadOnlyList<IReadOnlyList<object?>> ConvertRowsTo2DArray(
        IReadOnlyList<string> columns,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows)
    {
        if (rows.Count == 0 || columns.Count == 0)
        {
            return Array.Empty<IReadOnlyList<object?>>();
        }

        var result = new List<IReadOnlyList<object?>>(rows.Count);
        for (int r = 0; r < rows.Count; r++)
        {
            var rowDict = rows[r];
            var rowValues = new object?[columns.Count];
            for (int c = 0; c < columns.Count; c++)
            {
                rowDict.TryGetValue(columns[c], out var val);
                rowValues[c] = val;
            }
            result.Add(rowValues);
        }

        return result;
    }

    private static void ValidateSessionOwnership(StatementSession session, Sid owner) =>
        ValidateOwnerSid(session.UserSid, owner);

    private static void ValidateOwnerSid(string expectedUserSid, Sid owner)
    {
        if (!string.Equals(expectedUserSid, owner.Value, StringComparison.Ordinal))
        {
            throw new SecurityException("Statement does not belong to the calling user.");
        }
    }

    private void ReserveCapacity(string key)
    {
        lock (_capacityLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            PurgeExpiredSessionsCore();

            int userReserved = _inFlightUserReservations.GetValueOrDefault(key);
            int activeUserCount = userReserved;
            List<StatementSession>? userCompletedSessions = null;
            int totalUserSessions = userReserved;

            foreach (var s in _sessions.Values)
            {
                if (s.UserSid == key)
                {
                    totalUserSessions++;
                    if (!s.ExecutionTask.IsCompleted) activeUserCount++;
                    else (userCompletedSessions ??= new()).Add(s);
                }
            }

            if (activeUserCount >= _maxSessionsPerUser)
            {
                throw new Autheris.Domain.Exceptions.GatewayThrottledException(
                    $"User '{key}' has reached the limit of {_maxSessionsPerUser} concurrent active statements. Wait for existing statements to complete.",
                    retryAfterSeconds: 5);
            }

            if (totalUserSessions >= _maxSessionsPerUser && userCompletedSessions != null)
            {
                foreach (var old in userCompletedSessions.OrderBy(s => s.CreatedAt).Take(totalUserSessions - _maxSessionsPerUser + 1))
                {
                    if (_sessions.TryRemove(old.StatementId, out var removed))
                    {
                        try { removed.Cts.Dispose(); } catch { }
                    }
                }
            }

            if (_sessions.Count + _inFlightGlobalReservations >= _maxTotalSessions)
            {
                var globalCompleted = _sessions.Values
                    .Where(s => s.ExecutionTask.IsCompleted)
                    .OrderBy(s => s.CreatedAt)
                    .Take(Math.Max(1, _sessions.Count + _inFlightGlobalReservations - _maxTotalSessions + 1))
                    .ToList();

                foreach (var old in globalCompleted)
                {
                    if (_sessions.TryRemove(old.StatementId, out var removed))
                    {
                        try { removed.Cts.Dispose(); } catch { }
                    }
                }

                if (_sessions.Count + _inFlightGlobalReservations >= _maxTotalSessions)
                {
                    throw new Autheris.Domain.Exceptions.GatewayThrottledException(
                        "Global statement session capacity exceeded. Please retry later.",
                        retryAfterSeconds: 5);
                }
            }

            _inFlightUserReservations[key] = userReserved + 1;
            _inFlightGlobalReservations++;
        }
    }

    private void ReleaseReservation(string key)
    {
        lock (_capacityLock) { ReleaseReservationCore(key); }
    }

    private void ReleaseReservationCore(string key)
    {
        if (_inFlightUserReservations.TryGetValue(key, out int count))
        {
            if (count <= 1) _inFlightUserReservations.Remove(key);
            else _inFlightUserReservations[key] = count - 1;
        }
        if (_inFlightGlobalReservations > 0) _inFlightGlobalReservations--;
    }

    private void CommitSession(string key, StatementSession session)
    {
        lock (_capacityLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ReleaseReservationCore(key);
            _sessions[session.StatementId] = session;
        }
    }

    private void CleanupExpiredSessions(object? state) => PurgeExpiredSessions();

    private void PurgeExpiredSessions()
    {
        lock (_capacityLock) { PurgeExpiredSessionsCore(); }
    }

    private void PurgeExpiredSessionsCore()
    {
        var cutoff = DateTimeOffset.UtcNow - _retentionPeriod;
        foreach (var (id, session) in _sessions)
        {
            if (session.CreatedAt < cutoff && session.ExecutionTask.IsCompleted && _sessions.TryRemove(id, out var removed))
            {
                try { removed.Cts.Dispose(); } catch (ObjectDisposedException) { }
            }
        }
    }

    public void Dispose()
    {
        lock (_capacityLock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        _cleanupTimer?.Dispose();
        if (_cancelSubscription is not null)
        {
            try { _ = _cancelSubscription.DisposeAsync().AsTask(); } catch { }
        }
        foreach (var (_, session) in _sessions)
        {
            try { session.Cts.Cancel(); } catch { }
            try { session.Cts.Dispose(); } catch { }
        }
        _sessions.Clear();
    }

    private static Exception? CanceledGovernedError(Task task)
    {
        try
        {
            task.GetAwaiter().GetResult();
            return null;
        }
        catch (Exception ex) when (Errors.SqlCompilerErrorMapper.TryMap(ex, out _))
        {
            return ex;
        }
        catch
        {
            return null;
        }
    }



    private sealed class CancelFlag
    {
        public volatile bool IsCancelled;
    }

    private sealed class SourceHolder
    {
        public volatile IReadOnlyList<string> Names = [];
    }

    private sealed record PreparedStatementResult(
        IReadOnlyList<string> Columns,
        IReadOnlyList<IReadOnlyList<object?>> Data,
        IReadOnlyList<TrinoColumnType> ColumnTypes,
        bool Truncated);

    private sealed class StatementSession(
        string statementId,
        string userSid,
        DateTimeOffset createdAt,
        Stopwatch stopwatch,
        CancellationTokenSource cts,
        Task<PreparedStatementResult> executionTask,
        DataSourceTransportFlags ingress,
        SourceHolder sources,
        CancelFlag cancelFlag)
    {
        public SourceHolder Sources { get; } = sources;
        public string StatementId { get; } = statementId;
        public string UserSid { get; } = userSid;
        public DateTimeOffset CreatedAt { get; } = createdAt;
        public Stopwatch Stopwatch { get; } = stopwatch;
        public CancellationTokenSource Cts { get; } = cts;
        public Task<PreparedStatementResult> ExecutionTask { get; } = executionTask;

        /// <summary>The ingress transport that submitted the statement (05 binding input).</summary>
        public DataSourceTransportFlags Ingress { get; } = ingress;

        public bool IsCancelled
        {
            get => cancelFlag.IsCancelled;
            set => cancelFlag.IsCancelled = value;
        }
    }
}
