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
                "tenant-a",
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
            "tenant-a",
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
        _ = service.RequestStepUpApprovalAsync("query_sql", "tenant-a", "user:alice", tableId);

        var ticket = service.GetPendingTickets("tenant-a")[0];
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
            TenantId: "tenant-a",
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

        var challenge = await nodeA.CreateChallengeAsync("query_sql", "tenant-a", "S-1-5-21-REQ", table, justification);
        var approval = await nodeA.ApproveStepUpRequestAsync(
            challenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"], "tenant-a"));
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
                    "tenant-a",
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
        var challenge = await failClosedNode.CreateChallengeAsync("query_sql", "tenant-a", "S-1-5-21-REQ", table, justification);
        var approval = await failClosedNode.ApproveStepUpRequestAsync(
            challenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"], "tenant-a"));
        approval.IsApproved.ShouldBeTrue();

        partitionDown = true;
        (await failClosedNode.TryConsumeApprovedTicketAsync(
            challenge.ApprovalId, "query_sql", "tenant-a", "S-1-5-21-REQ", table, justification)).ShouldBeFalse();

        // Cluster recovers: ticket was NOT marked consumed locally during the fail-closed denial, so one consumption succeeds.
        partitionDown = false;
        (await failClosedNode.TryConsumeApprovedTicketAsync(
            challenge.ApprovalId, "query_sql", "tenant-a", "S-1-5-21-REQ", table, justification)).ShouldBeTrue();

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
        var openChallenge = await failOpenNode.CreateChallengeAsync("query_sql", "tenant-a", "S-1-5-21-REQ", table, justification);
        await failOpenNode.ApproveStepUpRequestAsync(
            openChallenge.ApprovalId,
            new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"], "tenant-a"));
        partitionDown = true;
        (await failOpenNode.TryConsumeApprovedTicketAsync(
            openChallenge.ApprovalId, "query_sql", "tenant-a", "S-1-5-21-REQ", table, justification)).ShouldBeTrue();
        (await failOpenNode.TryConsumeApprovedTicketAsync(
            openChallenge.ApprovalId, "query_sql", "tenant-a", "S-1-5-21-REQ", table, justification)).ShouldBeFalse();
    }

    private static HitLStepUpApprovalService CreateNodeService(
        IDistributedClusterStateProvider clusterState,
        byte[] hmacSecret,
        bool failClosedOnPartition = true)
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
            secretProvider: new StaticKeyVaultSecretProvider(hmacSecret));
    }

    // Helper types placed after all [Fact] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class StaticKeyVaultSecretProvider(byte[] secret) : IKeyVaultSecretProvider
    {
        public string? GetSecret(string reference) => null;
        public byte[] GetSecretBytes(string reference) => secret;
    }
}
