using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using Autheris.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence;

/// <summary>
/// Issue #1825: SqlClient logs every physical connection of a pool in with the provider instance stored in the pool key, so the managed
/// NTLM provider keeps its negotiation state per physical connection: a negotiation is only continued by the connection that started it,
/// and a new negotiation never disposes another connection's authentication or channel binding.
/// </summary>
[Collection("ManagedNtlmSwitch")]
public sealed class ManagedNtlmSspiContextProviderTests
{
    private static readonly NetworkCredential Credential = new("svc", "pw-1825", "DOM");

    /// <summary>The physical connection of the current step (SqlClient's state object in production).</summary>
    private static readonly AsyncLocal<object?> CurrentSession = new();

    /// <summary>The login of the current step (the login's thread in production).</summary>
    private static readonly AsyncLocal<object?> CurrentLogin = new();

    /// <summary>The physical connection of a login running on a dedicated thread.</summary>
    private static readonly ThreadLocal<object?> ThreadSession = new();

    private static ManagedNtlmSspiContextProvider Provider(
        FakeNegotiations negotiations, Func<SspiContextProvider, ChannelBinding?>? binding = null, bool disableChannelBinding = false) =>
        new(Credential, "MSSQLSvc/db:1433", "NTLM", binding, disableChannelBinding, negotiations.Create, _ => CurrentSession.Value, () => CurrentLogin.Value!);

    /// <summary>One step of the login that owns <paramref name="session"/> while the provider's connection state is that login's.</summary>
    private static bool Step(ManagedNtlmSspiContextProvider provider, object session, byte[] incoming, out byte[] outgoing) =>
        Step(provider, login: session, session, incoming, out outgoing);

    /// <summary>One step of <paramref name="login"/> while the provider's connection state (<c>_physicalStateObj</c>) is <paramref name="session"/>.</summary>
    private static bool Step(ManagedNtlmSspiContextProvider provider, object login, object? session, byte[] incoming, out byte[] outgoing)
    {
        CurrentLogin.Value = login;
        CurrentSession.Value = session;
        var writer = new ArrayBufferWriter<byte>();
        var ok = provider.TryGenerateContext(incoming, writer, "MSSQLSvc/db:1433");
        outgoing = writer.WrittenSpan.ToArray();
        return ok;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Interleaved_negotiations_on_one_provider_continue_on_their_own_connection()
    {
        var negotiations = new FakeNegotiations();
        var provider = Provider(negotiations);
        object a = new(), b = new();

        Step(provider, a, [], out var negotiateA).ShouldBeTrue();
        Step(provider, b, [], out var negotiateB).ShouldBeTrue();

        // each challenge echoes the id of the negotiation that produced its negotiate message
        Step(provider, a, negotiateA, out var authenticateA).ShouldBeTrue(provider.LastFailure?.ToString());
        Step(provider, b, negotiateB, out var authenticateB).ShouldBeTrue(provider.LastFailure?.ToString());

        Encoding.ASCII.GetString(authenticateA).ShouldBe("auth:" + Encoding.ASCII.GetString(negotiateA));
        Encoding.ASCII.GetString(authenticateB).ShouldBe("auth:" + Encoding.ASCII.GetString(negotiateB));
        negotiations.All.ShouldAllBe(n => n.Disposed, "a completed negotiation is released");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Concurrent_negotiations_on_one_provider_never_cross()
    {
        var negotiations = new FakeNegotiations();
        var provider = Provider(negotiations);
        var failures = 0;

        await Parallel.ForAsync(0, 400, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (_, _) =>
        {
            var session = new object();
            if (!Step(provider, session, [], out var negotiate))
            {
                Interlocked.Increment(ref failures);
                return;
            }

            await Task.Yield();
            if (!Step(provider, session, negotiate, out var authenticate) ||
                Encoding.ASCII.GetString(authenticate) != "auth:" + Encoding.ASCII.GetString(negotiate))
            {
                Interlocked.Increment(ref failures);
            }
        });

        failures.ShouldBe(0);
        negotiations.CrossedOrDisposedUse.ShouldBe(0, "no step ever ran on another connection's or a disposed negotiation");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Logins_whose_initialize_overlapped_before_negotiate_both_fail_closed_without_crossing()
    {
        // SqlClient's Initialize of login B overwrites the connection state before login A sends its negotiate message,
        // so both logins see connection B
        var negotiations = new FakeNegotiations();
        var provider = Provider(negotiations);
        object loginA = new(), loginB = new(), connectionB = new();

        Step(provider, loginA, connectionB, [], out var negotiateA).ShouldBeTrue();
        Step(provider, loginB, connectionB, [], out var negotiateB).ShouldBeFalse("B's negotiate would continue on a connection A already negotiated on");
        negotiateB.ShouldBeEmpty();
        provider.LastFailure.ShouldNotBeNull().ExceptionMessage.ShouldBe(ManagedNtlmSspiContextProvider.ConcurrentLoginMessage);

        Step(provider, loginA, connectionB, negotiateA, out var authenticateA).ShouldBeFalse("A negotiated with another connection's state");
        authenticateA.ShouldBeEmpty();
        provider.LastFailure.ShouldNotBeNull().Step.ShouldBe(ManagedNtlmFailure.ChallengeStep);
        provider.LastFailure.ExceptionMessage.ShouldBe(ManagedNtlmSspiContextProvider.ConcurrentLoginMessage);
        negotiations.CrossedOrDisposedUse.ShouldBe(0, "no step ever ran on another login's or a disposed negotiation");
        negotiations.All.ShouldAllBe(n => n.Disposed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Initialize_of_another_login_during_a_handshake_fails_only_the_overwritten_login_closed()
    {
        var negotiations = new FakeNegotiations();
        var bindings = new List<FakeChannelBinding>();
        var provider = Provider(negotiations, _ =>
        {
            var binding = new FakeChannelBinding();
            bindings.Add(binding);
            return binding;
        });
        object loginA = new(), loginB = new(), connectionA = new(), connectionB = new();

        Step(provider, loginA, connectionA, [], out var negotiateA).ShouldBeTrue();
        // login B initializes (connection state is now B) and negotiates before A's challenge arrives
        Step(provider, loginB, connectionB, [], out var negotiateB).ShouldBeTrue();
        bindings[0].IsClosed.ShouldBeFalse("B never disposes A's binding");

        Step(provider, loginA, connectionB, negotiateA, out var authenticateA).ShouldBeFalse("A's challenge would run with connection B's state");
        authenticateA.ShouldBeEmpty();
        provider.LastFailure.ShouldNotBeNull().ExceptionMessage.ShouldBe(ManagedNtlmSspiContextProvider.ConcurrentLoginMessage);
        bindings[0].IsClosed.ShouldBeTrue("the failed login releases its own binding");

        Step(provider, loginB, connectionB, negotiateB, out var authenticateB).ShouldBeTrue(provider.LastFailure?.ToString());
        Encoding.ASCII.GetString(authenticateB).ShouldBe("auth:" + Encoding.ASCII.GetString(negotiateB));
        negotiations.CrossedOrDisposedUse.ShouldBe(0);
        negotiations.All.ShouldAllBe(n => n.Disposed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Interleaved_logins_on_their_own_threads_are_kept_apart_by_default()
    {
        // production keys a login by its thread: SqlClient runs one login's handshake synchronously on one thread
        var negotiations = new FakeNegotiations();
        using var provider = new ManagedNtlmSspiContextProvider(
            Credential, "MSSQLSvc/db:1433", "NTLM", null, disableChannelBinding: true, negotiations.Create, _ => ThreadSession.Value);
        using var aNegotiated = new SemaphoreSlim(0);
        using var bNegotiated = new SemaphoreSlim(0);
        using var aDone = new SemaphoreSlim(0);
        string? resultA = null, resultB = null;

        string? Login(SemaphoreSlim? waitBeforeNegotiate, SemaphoreSlim signalAfterNegotiate, SemaphoreSlim? waitBeforeChallenge)
        {
            ThreadSession.Value = new object();
            waitBeforeNegotiate?.Wait(TimeSpan.FromSeconds(10));
            var negotiate = new ArrayBufferWriter<byte>();
            var ok = provider.TryGenerateContext([], negotiate, null);
            signalAfterNegotiate.Release();
            waitBeforeChallenge?.Wait(TimeSpan.FromSeconds(10));
            var authenticate = new ArrayBufferWriter<byte>();
            ok &= provider.TryGenerateContext(negotiate.WrittenSpan, authenticate, null);
            return ok && Encoding.ASCII.GetString(authenticate.WrittenSpan) == "auth:" + Encoding.ASCII.GetString(negotiate.WrittenSpan)
                ? "ok"
                : provider.LastFailure?.ToString() ?? "failed";
        }

        // A negotiates, B negotiates, A completes, B completes
        var a = new Thread(() => { resultA = Login(null, aNegotiated, bNegotiated); aDone.Release(); });
        var b = new Thread(() => resultB = Login(aNegotiated, bNegotiated, aDone));
        a.Start();
        b.Start();
        a.Join(TimeSpan.FromSeconds(20)).ShouldBeTrue();
        b.Join(TimeSpan.FromSeconds(20)).ShouldBeTrue();

        resultA.ShouldBe("ok");
        resultB.ShouldBe("ok");
        negotiations.CrossedOrDisposedUse.ShouldBe(0);
    }

    [Fact]
    public void Interleaved_logins_without_a_known_connection_are_not_flagged_as_overlapping()
    {
        // without SqlClient's state object (field not found) the overlap cannot be detected; logins still never cross
        var negotiations = new FakeNegotiations();
        var provider = Provider(negotiations);
        object loginA = new(), loginB = new();

        Step(provider, loginA, null, [], out var negotiateA).ShouldBeTrue();
        Step(provider, loginB, null, [], out var negotiateB).ShouldBeTrue();
        Step(provider, loginA, null, negotiateA, out _).ShouldBeTrue(provider.LastFailure?.ToString());
        Step(provider, loginB, null, negotiateB, out _).ShouldBeTrue(provider.LastFailure?.ToString());

        negotiations.CrossedOrDisposedUse.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void New_negotiation_never_disposes_another_connections_binding()
    {
        var negotiations = new FakeNegotiations();
        var bindings = new List<FakeChannelBinding>();
        var provider = Provider(negotiations, _ =>
        {
            var binding = new FakeChannelBinding();
            bindings.Add(binding);
            return binding;
        });
        object a = new(), b = new();

        Step(provider, a, [], out var negotiateA).ShouldBeTrue();
        Step(provider, b, [], out _).ShouldBeTrue();

        bindings[0].IsClosed.ShouldBeFalse("connection A still needs its binding for the challenge");
        negotiations.All[0].Options.Binding.ShouldBeSameAs(bindings[0]);
        Step(provider, a, negotiateA, out _).ShouldBeTrue();
        bindings[0].IsClosed.ShouldBeTrue("the binding is released with its completed negotiation");
        bindings[1].IsClosed.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Closed_channel_binding_is_never_passed_to_negotiation()
    {
        var negotiations = new FakeNegotiations();
        var released = new FakeChannelBinding();
        released.Dispose();
        var provider = Provider(negotiations, _ => released);

        Step(provider, new object(), [], out _).ShouldBeTrue();

        negotiations.All.Single().Options.Binding.ShouldBeNull();
        provider.ChannelBindingAcquired.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Disabled_channel_binding_passes_no_binding()
    {
        var negotiations = new FakeNegotiations();
        var accessorCalls = 0;
        var provider = Provider(negotiations, _ =>
        {
            accessorCalls++;
            return new FakeChannelBinding();
        }, disableChannelBinding: true);

        Step(provider, new object(), [], out _).ShouldBeTrue();

        accessorCalls.ShouldBe(0);
        negotiations.All.Single().Options.Binding.ShouldBeNull();
        provider.ChannelBindingDisabled.ShouldBeTrue();
        provider.ChannelBindingStatus!.ShouldContain("DisableChannelBinding");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Challenge_without_a_negotiation_of_this_connection_fails_closed()
    {
        var negotiations = new FakeNegotiations();
        var provider = Provider(negotiations);
        Step(provider, new object(), [], out var negotiate).ShouldBeTrue();

        Step(provider, new object(), negotiate, out var outgoing).ShouldBeFalse();

        outgoing.ShouldBeEmpty();
        provider.LastFailure.ShouldNotBeNull().Step.ShouldBe(ManagedNtlmFailure.ChallengeStep);
        provider.LastFailure.ExceptionType.ShouldBe("InvalidOperationException");
    }

    [Fact]
    public void Failed_step_records_status_and_releases_the_negotiation()
    {
        var negotiations = new FakeNegotiations { ChallengeStatus = NegotiateAuthenticationStatusCode.InvalidToken };
        var provider = Provider(negotiations);
        var session = new object();
        Step(provider, session, [], out var negotiate).ShouldBeTrue();

        Step(provider, session, negotiate, out _).ShouldBeFalse();

        provider.LastFailure.ShouldBe(new ManagedNtlmFailure(ManagedNtlmFailure.ChallengeStep, "InvalidToken", null, null));
        negotiations.All.Single().Disposed.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Thrown_step_records_a_bounded_scrubbed_message_without_credentials()
    {
        var negotiations = new FakeNegotiations { ChallengeException = new InvalidOperationException("negotiation failed; Password=pw-1825;" + new string('x', 500)) };
        var provider = Provider(negotiations);
        var session = new object();
        Step(provider, session, [], out var negotiate).ShouldBeTrue();

        Step(provider, session, negotiate, out _).ShouldBeFalse();

        var failure = provider.LastFailure.ShouldNotBeNull();
        failure.ExceptionType.ShouldBe(nameof(InvalidOperationException));
        failure.ExceptionMessage.ShouldNotBeNull().Length.ShouldBeLessThanOrEqualTo(ManagedNtlmFailure.MaxMessageLength);
        failure.ExceptionMessage.ShouldNotContain("pw-1825");
        failure.ExceptionMessage.ShouldStartWith("negotiation failed");
    }

    /// <summary>Negotiations whose challenge step checks that it continues the negotiation that wrote the negotiate message.</summary>
    private sealed class FakeNegotiations
    {
        private int _next;
        private int _crossed;

        public List<FakeNegotiation> All { get; } = [];

        public int CrossedOrDisposedUse => Volatile.Read(ref _crossed);

        public NegotiateAuthenticationStatusCode ChallengeStatus { get; init; } = NegotiateAuthenticationStatusCode.Completed;

        public Exception? ChallengeException { get; init; }

        public IManagedNtlmNegotiation Create(NegotiateAuthenticationClientOptions options)
        {
            var negotiation = new FakeNegotiation(this, "n" + Interlocked.Increment(ref _next), options);
            lock (All)
            {
                All.Add(negotiation);
            }

            return negotiation;
        }

        public void Crossed() => Interlocked.Increment(ref _crossed);
    }

    private sealed class FakeNegotiation(FakeNegotiations owner, string id, NegotiateAuthenticationClientOptions options) : IManagedNtlmNegotiation
    {
        public NegotiateAuthenticationClientOptions Options { get; } = options;

        public bool Disposed { get; private set; }

        public byte[]? GetOutgoingBlob(ReadOnlySpan<byte> incomingBlob, out NegotiateAuthenticationStatusCode statusCode)
        {
            if (Disposed)
            {
                owner.Crossed();
                throw new InvalidOperationException("disposed");
            }

            if (incomingBlob.IsEmpty)
            {
                statusCode = NegotiateAuthenticationStatusCode.ContinueNeeded;
                return Encoding.ASCII.GetBytes(id);
            }

            if (Encoding.ASCII.GetString(incomingBlob) != id)
            {
                owner.Crossed();
                statusCode = NegotiateAuthenticationStatusCode.InvalidToken;
                return null;
            }

            if (owner.ChallengeException is { } ex)
            {
                throw ex;
            }

            statusCode = owner.ChallengeStatus;
            return statusCode == NegotiateAuthenticationStatusCode.Completed ? Encoding.ASCII.GetBytes("auth:" + id) : null;
        }

        public void Dispose() => Disposed = true;
    }

    private sealed class FakeChannelBinding : ChannelBinding
    {
        public FakeChannelBinding()
            : base(true)
        {
            SetHandle(new IntPtr(1825));
        }

        public override int Size => 0;

        protected override bool ReleaseHandle() => true;
    }
}
