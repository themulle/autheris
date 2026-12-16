namespace Autheris.Tests.Unit.Mcp;

using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Errors;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Single use of an approved step-up ticket across replicas: while the shared cluster state is unreachable, redemption fails
/// closed by default (HTTP 503 STEP_UP_UNAVAILABLE with Retry-After) instead of falling back to per-replica state.
/// </summary>
public sealed class HitLSingleUseAcrossReplicasTests
{
    private const string Tool = "query_sql";
    private const string Requester = "S-1-5-21-REQ";
    private const string Justification = "stepup:v1:replicas";
    private static readonly TableIdentifier Table = new("hr", "dbo", "salaries");

    [Fact]
    [Trait("Category", "Security")]
    public void Default_options_fail_closed_on_cluster_partition()
    {
        new HitLStepUpOptions().FailClosedOnClusterPartition.ShouldBeTrue();
        new GatewayOptions().HitLStepUp.FailClosedOnClusterPartition.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_replicas_cluster_state_unreachable_second_redemption_is_refused()
    {
        var cluster = new SharedCluster();
        var replicaA = cluster.CreateReplica();
        var replicaB = cluster.CreateReplica();
        var ticketId = await IssueOnAApproveOnBAsync(replicaA, replicaB);

        // First redemption on replica A while the cluster state is reachable (A loads the decision from the shared state).
        (await ConsumeAsync(replicaA, ticketId)).ShouldBeTrue();

        // The cluster state becomes unreachable; replica B still holds its own approved, locally unconsumed copy.
        cluster.Down = true;
        await Should.ThrowAsync<HitLStepUpUnavailableException>(() => ConsumeAsync(replicaB, ticketId));

        // After recovery the shared marker still refuses the replay on every replica.
        cluster.Down = false;
        (await ConsumeAsync(replicaB, ticketId)).ShouldBeFalse();
        (await ConsumeAsync(replicaA, ticketId)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_replicas_cluster_state_unreachable_with_default_options_no_replica_redeems()
    {
        var cluster = new SharedCluster();
        var replicaA = cluster.CreateReplica();
        var replicaB = cluster.CreateReplica();
        var ticketId = await IssueOnAApproveOnBAsync(replicaA, replicaB);

        cluster.Down = true;
        await ShouldBeRefusedAsync(replicaA, ticketId);
        await Should.ThrowAsync<HitLStepUpUnavailableException>(() => ConsumeAsync(replicaB, ticketId));
        await ShouldBeRefusedAsync(replicaA, ticketId);

        // Nothing was consumed during the outage: exactly one redemption succeeds once the cluster state is back.
        cluster.Down = false;
        (await ConsumeAsync(replicaB, ticketId)).ShouldBeTrue();
        (await ConsumeAsync(replicaA, ticketId)).ShouldBeFalse();
        (await ConsumeAsync(replicaB, ticketId)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Explicit_opt_out_keeps_per_replica_fallback()
    {
        var cluster = new SharedCluster();
        var replicaA = cluster.CreateReplica(failClosed: false);
        var replicaB = cluster.CreateReplica(failClosed: false);
        var ticketId = await IssueOnAApproveOnBAsync(replicaA, replicaB);

        cluster.Down = true;
        (await ConsumeAsync(replicaB, ticketId)).ShouldBeTrue();
        (await ConsumeAsync(replicaB, ticketId)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Challenge_cannot_be_issued_while_cluster_state_is_unreachable()
    {
        var cluster = new SharedCluster();
        var replica = cluster.CreateReplica();
        cluster.Down = true;

        await Should.ThrowAsync<HitLStepUpUnavailableException>(() =>
            replica.CreateChallengeAsync(Tool, Requester, Table, Justification));
        replica.GetPendingTickets().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Single_node_in_memory_cluster_state_redeems_once()
    {
        var replica = CreateReplica(new InMemoryClusterStateProvider(), Secret(), failClosed: true);
        var challenge = await replica.CreateChallengeAsync(Tool, Requester, Table, Justification);
        (await replica.ApproveStepUpRequestAsync(challenge.ApprovalId, Approver())).IsApproved.ShouldBeTrue();

        (await ConsumeAsync(replica, challenge.ApprovalId)).ShouldBeTrue();
        (await ConsumeAsync(replica, challenge.ApprovalId)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Unavailable_maps_to_503_with_stable_code_and_fixed_message()
    {
        var wrapped = new InvalidOperationException("redis-01:6379 refused", new HitLStepUpUnavailableException(new InvalidOperationException("redis down")));

        SqlCompilerErrorMapper.TryMap(wrapped, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(503);
        mapped.Code.ShouldBe("STEP_UP_UNAVAILABLE");
        mapped.Title.ShouldBe(HitLStepUpUnavailableException.FixedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Global_handler_answers_503_with_retry_after_and_no_internal_detail()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var handler = new GatewayExceptionHandler(NullLogger<GatewayExceptionHandler>.Instance);

        (await handler.TryHandleAsync(
            context,
            new HitLStepUpUnavailableException(new InvalidOperationException("redis-01:6379 refused")),
            CancellationToken.None)).ShouldBeTrue();

        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        using var doc = JsonDocument.Parse(raw);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("STEP_UP_UNAVAILABLE");
        doc.RootElement.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);
        raw.ShouldNotContain("redis");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Mcp_envelope_carries_code_and_retry_hint()
    {
        var result = McpToolError.FailStepUpUnavailable();

        result.IsSuccess.ShouldBeFalse();
        using var doc = JsonDocument.Parse(result.ContentJson!);
        var error = doc.RootElement.GetProperty("error");
        error.GetProperty("code").GetString().ShouldBe(McpErrorCodes.StepUpUnavailable);
        error.GetProperty("message").GetString().ShouldBe(HitLStepUpUnavailableException.FixedMessage);
        error.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);
    }

    private static async Task<string> IssueOnAApproveOnBAsync(HitLStepUpApprovalService replicaA, HitLStepUpApprovalService replicaB)
    {
        var challenge = await replicaA.CreateChallengeAsync(Tool, Requester, Table, Justification);

        // Replica B decides the ticket it loads from the shared cluster state and keeps an approved local copy.
        (await replicaB.ApproveStepUpRequestAsync(challenge.ApprovalId, Approver())).IsApproved.ShouldBeTrue();
        (await replicaB.FindApprovedTicketAsync(Tool, Requester, Table, Justification)).ShouldNotBeNull();
        return challenge.ApprovalId;
    }

    // Refused either as unavailable or because the replica cannot see the decision without the cluster state; never redeemed.
    private static async Task ShouldBeRefusedAsync(HitLStepUpApprovalService replica, string ticketId)
    {
        try
        {
            (await ConsumeAsync(replica, ticketId)).ShouldBeFalse();
        }
        catch (HitLStepUpUnavailableException)
        {
        }
    }

    private static Task<bool> ConsumeAsync(HitLStepUpApprovalService replica, string ticketId) =>
        replica.TryConsumeApprovedTicketAsync(ticketId, Tool, Requester, Table, Justification);

    private static HitLApproverContext Approver() => new("S-1-5-21-APP", ["S-1-5-21-APP"]);

    private static byte[] Secret() => System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);

    private static HitLStepUpApprovalService CreateReplica(IDistributedClusterStateProvider clusterState, byte[] secret, bool? failClosed)
    {
        // Null keeps the shipped default of the option.
        var stepUp = new HitLStepUpOptions
        {
            Enabled = true,
            ApprovalTimeoutSeconds = 60,
            RequireDifferentApprover = true,
            RequireTotp2Fa = false,
            FailClosedOnClusterPartition = failClosed ?? new HitLStepUpOptions().FailClosedOnClusterPartition
        };

        var options = Options.Create(new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://test/hitl-hmac" },
            HitLStepUp = stepUp
        });
        return new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            clusterState: clusterState,
            secretProvider: new StaticKeyVaultSecretProvider(secret));
    }

    /// <summary>One shared cluster state for several replicas; while <see cref="Down"/> every write the replicas need fails.</summary>
    private sealed class SharedCluster
    {
        private readonly byte[] _secret = Secret();
        private readonly InMemoryClusterStateProvider _store = new();

        public volatile bool Down;

        /// <summary>A replica with the shipped default for the partition policy unless <paramref name="failClosed"/> is given.</summary>
        public HitLStepUpApprovalService CreateReplica(bool? failClosed = null) =>
            HitLSingleUseAcrossReplicasTests.CreateReplica(new ReplicaView(this), _secret, failClosed);

        private sealed class ReplicaView(SharedCluster cluster) : IDistributedClusterStateProvider
        {
            private InMemoryClusterStateProvider Store => cluster._store;

            private void ThrowIfDown(string operation)
            {
                if (cluster.Down)
                {
                    throw new ClusterStateUnavailableException(operation, "k", new InvalidOperationException("redis down"));
                }
            }

            public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default)
            {
                ThrowIfDown("get");
                return Store.GetAsync<T>(key, ct);
            }

            public ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
            {
                ThrowIfDown("set");
                return Store.SetAsync(key, value, ttl, ct);
            }

            public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
            {
                ThrowIfDown("set_if_not_exists");
                return Store.SetIfNotExistsAsync(key, value, ttl, ct);
            }

            public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default)
            {
                ThrowIfDown("remove");
                return Store.RemoveAsync(key, ct);
            }

            public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) =>
                Store.IncrementAsync(key, delta, ttl, ct);

            public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(
                string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default) =>
                Store.TryConsumeBudgetAsync(key, cost, limit, ttl, ct);

            public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default)
            {
                ThrowIfDown("publish");
                return Store.PublishEventAsync(channel, payload, ct);
            }

            public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default) =>
                Store.SubscribeAsync(channel, handler, ct);

            public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default)
            {
                ThrowIfDown("lock");
                return Store.TryAcquireLockAsync(resourceKey, expiry, ct);
            }

            public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) =>
                Store.TryAcquireLeaseAsync(resourceKey, ttl, ct);

            public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) =>
                Store.TryAcquireSlotAsync(setKey, member, limit, ttl, ct);

            public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) =>
                Store.RenewSlotAsync(setKey, member, ttl, ct);

            public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) =>
                Store.ReleaseSlotAsync(setKey, member, ct);
        }
    }

    private sealed class StaticKeyVaultSecretProvider(byte[] secret) : IKeyVaultSecretProvider
    {
        public string? GetSecret(string reference) => null;
        public byte[] GetSecretBytes(string reference) => secret;
    }
}
