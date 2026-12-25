namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Shouldly;
using Xunit;

public sealed class HitLClusterPartitionTests
{
    [Fact]
    public async Task RequestStepUp_WhenPartitionOccursAndFailClosedActive_ThrowsInvalidOperationException()
    {
        // Arrange
        var clusterState = Substitute.For<IDistributedClusterStateProvider>();
        clusterState.SetAsync(Arg.Any<string>(), Arg.Any<HitLApprovalTicket>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("Redis cluster connection refused (partition)."));

        var options = Options.Create(new GatewayOptions
        {
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = true,
                ApprovalTimeoutSeconds = 1,
                FailClosedOnClusterPartition = true
            }
        });

        var service = new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            clusterState: clusterState);

        var tableId = new TableIdentifier("sales", "dbo", "orders");

        // Act & Assert
        var ex = await Should.ThrowAsync<InvalidOperationException>(async () =>
        {
            await service.RequestStepUpApprovalAsync(
                "query_sql",
                "user:alice",
                tableId);
        });

        ex.Message.ShouldContain("fail-closed policy active");
    }

    [Fact]
    public async Task RequestStepUp_WhenPartitionOccursAndFailClosedDisabled_ContinuesGracefully()
    {
        // Arrange
        var clusterState = Substitute.For<IDistributedClusterStateProvider>();
        clusterState.SetAsync(Arg.Any<string>(), Arg.Any<HitLApprovalTicket>(), Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("Redis cluster connection refused (partition)."));

        var options = Options.Create(new GatewayOptions
        {
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = true,
                ApprovalTimeoutSeconds = 1,
                FailClosedOnClusterPartition = false
            }
        });

        var service = new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            clusterState: clusterState);

        var tableId = new TableIdentifier("sales", "dbo", "orders");

        // Act: Should timeout instead of throwing on ticket creation
        var result = await service.RequestStepUpApprovalAsync(
            "query_sql",
            "user:alice",
            tableId);

        // Assert
        result.ShouldNotBeNull();
        result.IsApproved.ShouldBeFalse();
        result.Ticket.Status.ShouldBe(HitLApprovalStatus.Expired);
    }

    private static (HitLStepUpApprovalService service, Func<HitLApprovalBroadcast, ValueTask> callback, HitLApprovalTicket ticket) SetupServiceWithBroadcast()
    {
        Func<HitLApprovalBroadcast, ValueTask>? callback = null;
        var clusterState = Substitute.For<IDistributedClusterStateProvider>();
        clusterState.SubscribeAsync<HitLApprovalBroadcast>(
            Arg.Any<string>(),
            Arg.Do<Func<HitLApprovalBroadcast, ValueTask>>(h => callback = h),
            Arg.Any<CancellationToken>())
            .Returns(Substitute.For<IAsyncDisposable>());

        var options = Options.Create(new GatewayOptions
        {
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = true,
                ApprovalTimeoutSeconds = 60,
                FailClosedOnClusterPartition = false
            }
        });

        var service = new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            clusterState: clusterState);

        var tableId = new TableIdentifier("sales", "dbo", "orders");
        _ = service.RequestStepUpApprovalAsync("query_sql", "user:alice", tableId);

        var ticket = service.GetPendingTickets()[0];
        return (service, callback!, ticket);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Broadcast_with_mismatched_approval_id_is_rejected()
    {
        var (service, callback, ticket) = SetupServiceWithBroadcast();
        var issuedAt = ticket.CreatedAt.AddSeconds(1);
        var broadcast = new HitLApprovalBroadcast("other-approval-id", "approver-sid", true, null, issuedAt);
        var signature = HitLStepUpApprovalService.ComputeBroadcastSignature(service.HmacKey, broadcast);
        var signedBroadcast = broadcast with { Signature = signature };

        await callback(signedBroadcast);

        var currentTicket = await service.GetTicketAsync(ticket.ApprovalId);
        currentTicket.ShouldNotBeNull();
        currentTicket.Status.ShouldBe(HitLApprovalStatus.Pending);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Expired_broadcast_is_rejected()
    {
        var (service, callback, ticket) = SetupServiceWithBroadcast();
        var issuedAt = ticket.ExpiresAt.AddSeconds(5);
        var broadcast = new HitLApprovalBroadcast(ticket.ApprovalId, "approver-sid", true, null, issuedAt);
        var signature = HitLStepUpApprovalService.ComputeBroadcastSignature(service.HmacKey, broadcast);
        var signedBroadcast = broadcast with { Signature = signature };

        await callback(signedBroadcast);

        var currentTicket = await service.GetTicketAsync(ticket.ApprovalId);
        currentTicket.ShouldNotBeNull();
        currentTicket.Status.ShouldBe(HitLApprovalStatus.Pending);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Broadcast_signature_covers_issued_at()
    {
        var (service, callback, ticket) = SetupServiceWithBroadcast();
        var originalIssuedAt = ticket.CreatedAt.AddSeconds(5);
        var originalBroadcast = new HitLApprovalBroadcast(ticket.ApprovalId, "approver-sid", true, null, originalIssuedAt);
        var signature = HitLStepUpApprovalService.ComputeBroadcastSignature(service.HmacKey, originalBroadcast);

        var tamperedBroadcast = originalBroadcast with { IssuedAt = ticket.CreatedAt.AddSeconds(10), Signature = signature };

        await callback(tamperedBroadcast);

        var currentTicket = await service.GetTicketAsync(ticket.ApprovalId);
        currentTicket.ShouldNotBeNull();
        currentTicket.Status.ShouldBe(HitLApprovalStatus.Pending);
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-SIMPL-50-05")]
    public async Task Ticket_signature_is_not_valid_broadcast_signature()
    {
        var (service, callback, ticket) = SetupServiceWithBroadcast();
        var issuedAt = ticket.CreatedAt.AddSeconds(1);
        var ticketSignature = HitLStepUpApprovalService.ComputeTicketSignature(service.HmacKey, ticket);
        var broadcast = new HitLApprovalBroadcast(ticket.ApprovalId, "approver-sid", true, null, issuedAt, Signature: ticketSignature);

        await callback(broadcast);

        var currentTicket = await service.GetTicketAsync(ticket.ApprovalId);
        currentTicket.ShouldNotBeNull();
        currentTicket.Status.ShouldBe(HitLApprovalStatus.Pending);
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "SEC-SIMPL-50-05")]
    public async Task Broadcast_issued_before_ticket_creation_is_rejected()
    {
        var (service, callback, ticket) = SetupServiceWithBroadcast();
        var issuedAt = ticket.CreatedAt.AddSeconds(-31);
        var broadcast = new HitLApprovalBroadcast(ticket.ApprovalId, "approver-sid", true, null, issuedAt);
        var signature = HitLStepUpApprovalService.ComputeBroadcastSignature(service.HmacKey, broadcast);
        var signedBroadcast = broadcast with { Signature = signature };

        await callback(signedBroadcast);

        var currentTicket = await service.GetTicketAsync(ticket.ApprovalId);
        currentTicket.ShouldNotBeNull();
        currentTicket.Status.ShouldBe(HitLApprovalStatus.Pending);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Ticket_signature_covers_justification()
    {
        var key = new byte[32];
        System.Security.Cryptography.RandomNumberGenerator.Fill(key);
        var now = DateTimeOffset.UtcNow;
        var ticket = new HitLApprovalTicket(
            ApprovalId: "hitl-test-1",
            ToolName: "query_sql",
            RequesterSid: "S-1-5-21-REQ",
            TargetTable: new TableIdentifier("hr", "dbo", "salaries"),
            Justification: "stepup:v1:digest-a",
            CreatedAt: now,
            ExpiresAt: now.AddMinutes(5),
            Status: HitLApprovalStatus.Approved,
            ApproverSid: "S-1-5-21-APP");

        var signed = ticket with { Signature = HitLStepUpApprovalService.ComputeTicketSignature(key, ticket) };
        HitLStepUpApprovalService.VerifyTicketSignature(key, signed).ShouldBeTrue();

        HitLStepUpApprovalService.VerifyTicketSignature(key, signed with { Justification = "stepup:v1:digest-b" }).ShouldBeFalse();
        HitLStepUpApprovalService.VerifyTicketSignature(key, signed with { Justification = string.Empty }).ShouldBeFalse();
        HitLStepUpApprovalService.VerifyTicketSignature(key, signed with { Justification = null }).ShouldBeFalse();

        var emptyJustificationTicket = ticket with { Justification = string.Empty };
        var signedEmpty = emptyJustificationTicket with { Signature = HitLStepUpApprovalService.ComputeTicketSignature(key, emptyJustificationTicket) };
        HitLStepUpApprovalService.VerifyTicketSignature(key, signedEmpty with { Justification = null }).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Parallel_cross_node_ticket_consumption_allows_exactly_one_winner()
    {
        var cluster = new InMemoryClusterStateProvider();
        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var nodeA = CreateNodeService(cluster, secret);
        var nodeB = CreateNodeService(cluster, secret);
        var table = new TableIdentifier("hr", "dbo", "salaries");
        const string justification = "stepup:v1:exact-query";

        var challenge = await nodeA.CreateChallengeAsync("query_sql", "S-1-5-21-REQ", table, justification);
        var approval = await nodeA.ApproveStepUpRequestAsync(
            challenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"]));
        approval.IsApproved.ShouldBeTrue();

        var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = new List<Task<bool>>();
        for (var i = 0; i < 8; i++)
        {
            var svc = i % 2 == 0 ? nodeA : nodeB;
            tasks.Add(Task.Run(async () =>
            {
                await startGate.Task.ConfigureAwait(false);
                return await svc.TryConsumeApprovedTicketAsync(
                    challenge.ApprovalId,
                    "query_sql",
                    "S-1-5-21-REQ",
                    table,
                    justification).ConfigureAwait(false);
            }));
        }

        startGate.SetResult();
        var outcomes = await Task.WhenAll(tasks);

        outcomes.Count(static x => x).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ticket_rejected_on_another_node_cannot_be_approved_on_the_creating_node()
    {
        var cluster = new InMemoryClusterStateProvider();
        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var nodeA = CreateNodeService(cluster, secret);
        var nodeB = CreateNodeService(cluster, secret);
        var table = new TableIdentifier("hr", "dbo", "salaries");
        var challenge = await nodeA.CreateChallengeAsync("query_sql", "S-1-5-21-REQ", table, "stepup:v1:reject-race");

        var rejection = await nodeB.RejectStepUpRequestAsync(challenge.ApprovalId, new HitLApproverContext("S-1-5-21-APP1", ["S-1-5-21-APP1"]));
        var approval = await nodeA.ApproveStepUpRequestAsync(challenge.ApprovalId, new HitLApproverContext("S-1-5-21-APP2", ["S-1-5-21-APP2"]));

        rejection.IsApproved.ShouldBeFalse();
        approval.IsApproved.ShouldBeFalse();
        (await nodeA.TryConsumeApprovedTicketAsync(challenge.ApprovalId, "query_sql", "S-1-5-21-REQ", table, "stepup:v1:reject-race")).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TryConsumeApprovedTicketAsync_WhenClusterPartitioned_RespectsFailClosedOnClusterPartition()
    {
        var partitionDown = true;
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (_, _, _, _) =>
                partitionDown
                    ? ValueTask.FromException<bool>(new ClusterStateUnavailableException("set_if_not_exists", "k", new InvalidOperationException("redis down")))
                    : ValueTask.FromResult(true)
        };
        var secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var failClosedNode = CreateNodeService(stub, secret, failClosedOnPartition: true);
        var table = new TableIdentifier("hr", "dbo", "salaries");
        const string justification = "stepup:v1:partition-check";

        partitionDown = false;
        var challenge = await failClosedNode.CreateChallengeAsync("query_sql", "S-1-5-21-REQ", table, justification);
        var approval = await failClosedNode.ApproveStepUpRequestAsync(
            challenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"]));
        approval.IsApproved.ShouldBeTrue();

        partitionDown = true;
        await Should.ThrowAsync<Autheris.Domain.Exceptions.HitLStepUpUnavailableException>(() => failClosedNode.TryConsumeApprovedTicketAsync(
            challenge.ApprovalId, "query_sql", "S-1-5-21-REQ", table, justification));

        // Cluster recovers: ticket was NOT marked consumed locally during the fail-closed denial, so one consumption succeeds.
        partitionDown = false;
        (await failClosedNode.TryConsumeApprovedTicketAsync(
            challenge.ApprovalId, "query_sql", "S-1-5-21-REQ", table, justification)).ShouldBeTrue();

        // FailClosedOnClusterPartition = false allows local fallback during partition.
        var failOpenStub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (_, _, _, _) =>
                partitionDown
                    ? ValueTask.FromException<bool>(new ClusterStateUnavailableException("set_if_not_exists", "k", new InvalidOperationException("redis down")))
                    : ValueTask.FromResult(true)
        };
        var failOpenNode = CreateNodeService(failOpenStub, secret, failClosedOnPartition: false);
        partitionDown = false;
        var openChallenge = await failOpenNode.CreateChallengeAsync("query_sql", "S-1-5-21-REQ", table, justification);
        await failOpenNode.ApproveStepUpRequestAsync(
            openChallenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"]));
        partitionDown = true;
        (await failOpenNode.TryConsumeApprovedTicketAsync(
            openChallenge.ApprovalId, "query_sql", "S-1-5-21-REQ", table, justification)).ShouldBeTrue();
        (await failOpenNode.TryConsumeApprovedTicketAsync(
            openChallenge.ApprovalId, "query_sql", "S-1-5-21-REQ", table, justification)).ShouldBeFalse();
    }

    private static readonly TableIdentifier RaceTable = new("hr", "dbo", "salaries");
    private const string RaceJustification = "stepup:v1:race";
    private const string RaceRequester = "S-1-5-21-REQ";
    private const string ConsumedKeyPrefix = "hitl:consumed:";

    private static async Task<string> CreateApprovedAsync(HitLStepUpApprovalService node, string justification = RaceJustification)
    {
        var challenge = await node.CreateChallengeAsync("query_sql", RaceRequester, RaceTable, justification);
        var approval = await node.ApproveStepUpRequestAsync(
            challenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"]));
        approval.IsApproved.ShouldBeTrue();
        return challenge.ApprovalId;
    }

    private static Task<bool> ConsumeAsync(HitLStepUpApprovalService node, string id) =>
        node.TryConsumeApprovedTicketAsync(id, "query_sql", RaceRequester, RaceTable, RaceJustification);

    private static Task<bool> ConsumeBatchAsync(HitLStepUpApprovalService node, params string[] ids) =>
        node.TryConsumeApprovedTicketsAsync(
            ids.Select(static id => new HitLTicketConsumeRequest(id, "query_sql", RaceRequester, RaceTable, RaceJustification)).ToList());

    private static ClusterStateUnavailableException Unavailable() =>
        new("set_if_not_exists", "k", new InvalidOperationException("redis down"));

    [Fact]
    [Trait("Category", "Security")]
    public async Task Same_node_loser_cannot_burn_ticket_claimed_by_concurrent_winner()
    {
        var calls = 0;
        var winnerGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (k, _, _, _) =>
                k.StartsWith(ConsumedKeyPrefix, StringComparison.Ordinal)
                    ? (Interlocked.Increment(ref calls) == 1 ? new ValueTask<bool>(winnerGate.Task) : ValueTask.FromResult(false))
                    : ValueTask.FromResult(true)
        };
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var id = await CreateApprovedAsync(node);

        var winner = ConsumeAsync(node, id);
        await WaitHelper.WaitUntil(() => Volatile.Read(ref calls) == 1, WaitHelper.HangGuard);

        (await ConsumeAsync(node, id)).ShouldBeFalse();
        winnerGate.SetResult(true);

        (await winner.WaitAsync(WaitHelper.HangGuard)).ShouldBeTrue();
        (await ConsumeAsync(node, id)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Same_node_single_loser_cannot_burn_batch_claim()
    {
        var calls = 0;
        var winnerGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        string firstKey = string.Empty;
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (k, _, _, _) =>
                k == Volatile.Read(ref firstKey)
                    ? (Interlocked.Increment(ref calls) == 1 ? new ValueTask<bool>(winnerGate.Task) : ValueTask.FromResult(false))
                    : ValueTask.FromResult(true)
        };
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var a = await CreateApprovedAsync(node, RaceJustification);
        var b = await CreateApprovedAsync(node, RaceJustification);
        var first = new[] { a, b }.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase).First();
        Volatile.Write(ref firstKey, ConsumedKeyPrefix + first);

        var winner = ConsumeBatchAsync(node, a, b);
        await WaitHelper.WaitUntil(() => Volatile.Read(ref calls) == 1, WaitHelper.HangGuard);

        (await ConsumeAsync(node, first)).ShouldBeFalse();
        winnerGate.SetResult(true);

        (await winner.WaitAsync(WaitHelper.HangGuard)).ShouldBeTrue();
        (await ConsumeBatchAsync(node, a, b)).ShouldBeFalse();
        (await ConsumeAsync(node, first)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ticket_consumed_on_other_node_is_not_consumable_or_found_locally_afterwards()
    {
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider();
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var id = await CreateApprovedAsync(node);
        (await stub.SetIfNotExistsAsync(ConsumedKeyPrefix + id, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();

        (await ConsumeAsync(node, id)).ShouldBeFalse();
        (await node.FindApprovedTicketAsync("query_sql", RaceRequester, RaceTable, RaceJustification)).ShouldBeNull();
        (await ConsumeAsync(node, id)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Cluster_store_exception_with_fail_closed_does_not_consume_and_does_not_flag_elsewhere()
    {
        var calls = 0;
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (_, _, _, _) =>
                Interlocked.Increment(ref calls) == 1
                    ? ValueTask.FromException<bool>(Unavailable())
                    : ValueTask.FromResult(true)
        };
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), failClosedOnPartition: true);
        var id = await CreateApprovedAsync(node);

        await Should.ThrowAsync<Autheris.Domain.Exceptions.HitLStepUpUnavailableException>(() => ConsumeAsync(node, id));
        (await node.FindApprovedTicketAsync("query_sql", RaceRequester, RaceTable, RaceJustification)).ShouldNotBeNull();

        (await ConsumeAsync(node, id)).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Fail_open_partition_without_marker_still_blocked_by_ConsumedElsewhere()
    {
        var calls = 0;
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (_, _, _, _) =>
                Interlocked.Increment(ref calls) == 1 ? new ValueTask<bool>(gate.Task) : ValueTask.FromResult(false)
        };
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), failClosedOnPartition: false);
        var id = await CreateApprovedAsync(node);

        var failOpenCaller = ConsumeAsync(node, id);
        await WaitHelper.WaitUntil(() => Volatile.Read(ref calls) == 1, WaitHelper.HangGuard);

        // A definite marker loss is recorded while the first caller is in its partitioned store call.
        (await ConsumeAsync(node, id)).ShouldBeFalse();
        gate.SetException(Unavailable());

        (await failOpenCaller.WaitAsync(WaitHelper.HangGuard)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_holder_with_one_item_marker_lost_does_not_commit_and_releases_only_own_markers()
    {
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider();
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var a = await CreateApprovedAsync(node);
        var b = await CreateApprovedAsync(node);
        var ordered = new[] { a, b }.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase).ToArray();
        var own = ordered[0];
        var foreign = ordered[1];
        (await stub.SetIfNotExistsAsync(ConsumedKeyPrefix + foreign, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();

        (await ConsumeBatchAsync(node, a, b)).ShouldBeFalse();

        (await stub.GetAsync<object>(ConsumedKeyPrefix + own)).ShouldBeNull();
        (await stub.GetAsync<object>(ConsumedKeyPrefix + foreign)).ShouldNotBeNull();
        (await ConsumeAsync(node, own)).ShouldBeTrue();
        (await ConsumeAsync(node, foreign)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Revoked_or_expired_ticket_after_marker_win_is_denied()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        var calls = 0;
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stub = new Autheris.Tests.Common.Fakes.StubClusterStateProvider
        {
            OnSetIfNotExists = (_, _, _, _) =>
                Interlocked.Increment(ref calls) == 1 ? new ValueTask<bool>(gate.Task) : ValueTask.FromResult(false)
        };
        var node = CreateNodeService(stub, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), timeProvider: time);
        var id = await CreateApprovedAsync(node);

        var holder = ConsumeAsync(node, id);
        await WaitHelper.WaitUntil(() => Volatile.Read(ref calls) == 1, WaitHelper.HangGuard);
        time.Advance(TimeSpan.FromHours(1));
        gate.SetResult(true);

        (await holder.WaitAsync(WaitHelper.HangGuard)).ShouldBeFalse();
    }

    private static HitLStepUpApprovalService CreateNodeService(
        IDistributedClusterStateProvider clusterState,
        byte[] hmacSecret,
        bool failClosedOnPartition = true,
        TimeProvider? timeProvider = null)
    {
        var options = Options.Create(new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://test/hitl-hmac" },
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = true,
                ApprovalTimeoutSeconds = 60,
                RequireDifferentApprover = true,
                RequireTotp2Fa = false,
                FailClosedOnClusterPartition = failClosedOnPartition
            }
        });
        return new HitLStepUpApprovalService(
            options,
            NullLogger<HitLStepUpApprovalService>.Instance,
            clusterState: clusterState,
            secretProvider: new StaticKeyVaultSecretProvider(hmacSecret),
            timeProvider: timeProvider);
    }

    // Helper types placed after all [Fact] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class StaticKeyVaultSecretProvider(byte[] secret) : IKeyVaultSecretProvider
    {
        public string? GetSecret(string reference) => null;
        public byte[] GetSecretBytes(string reference) => secret;
    }
}
