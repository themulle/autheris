namespace Autheris.Tests.Unit.Api;

using System;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Infrastructure.Idempotency;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DmlIdempotencyLeaseTests
{
    private sealed record Payload(string Value);

    [Fact]
    public async Task ReleasedKey_CanBeReservedAgain()
    {
        var store = new InMemoryIdempotencyStore(10, new FakeTimeProvider());
        await store.SetIfNotExistsAsync("key", new Payload("reserved"), TimeSpan.FromHours(1));
        var lease = new DmlIdempotencyLease(store, "key", "key:outcome", TimeSpan.FromHours(1));

        await lease.ReleaseAsync();

        (await store.SetIfNotExistsAsync("key", new Payload("again"), TimeSpan.FromHours(1))).ShouldBeTrue();
    }

    [Fact]
    public void OnlyRefusalsBeforeExecution_ReleaseTheKey()
    {
        DmlIdempotencyLease.IsRefusalBeforeExecution(new WebSqlPolicyException("refused")).ShouldBeTrue();
        DmlIdempotencyLease.IsRefusalBeforeExecution(new ArgumentException("bad")).ShouldBeTrue();
        DmlIdempotencyLease.IsRefusalBeforeExecution(new InvalidOperationException("unknown outcome")).ShouldBeFalse();
        DmlIdempotencyLease.IsRefusalBeforeExecution(new SqlFailure(SqlFailureKind.PolicyDenied, "denied")).ShouldBeTrue();
        DmlIdempotencyLease.IsRefusalBeforeExecution(new SqlFailure(SqlFailureKind.Internal, "failed")).ShouldBeFalse();
        DmlIdempotencyLease.IsRefusalBeforeExecution(new SqlFailure(SqlFailureKind.Timeout, "timeout")).ShouldBeFalse();
    }
}
