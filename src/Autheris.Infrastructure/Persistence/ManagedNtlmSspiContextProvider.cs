using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using Autheris.Application.Security;
using Microsoft.Data.SqlClient;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Issue #102: Custom <see cref="SspiContextProvider"/> for <see cref="SqlConnection"/> that uses .NET's
/// <see cref="NegotiateAuthentication"/> with explicit per-datasource <see cref="NetworkCredential"/> and
/// <c>System.Net.Security.UseManagedNtlm = true</c>.
/// Issue #230: Under EPA, extracts the TLS session channel binding and populates <see cref="NegotiateAuthenticationClientOptions.Binding"/>.
/// </summary>
/// <remarks>
/// <para><b>Concurrency contract.</b> SqlClient stores the provider in the pool key and logs every physical connection of that pool in with
/// the same instance. For every login it calls the internal, non-virtual <c>SspiContextProvider.Initialize</c>, which overwrites per-login
/// base-class fields (<c>_physicalStateObj</c>, <c>_parser</c>, the SPN parameters) that the later <see cref="GenerateContext"/> steps and
/// SqlClient's own error path read. A derived provider cannot hook or lock <c>Initialize</c>, so two logins that overlap on one instance
/// cannot be made safe here; they can only be detected. Autheris therefore guarantees that logins of one shared instance never overlap:</para>
/// <list type="bullet">
/// <item>pooled growth is serialized by SqlClient's per-pool creation semaphore;</item>
/// <item>connection resiliency (<c>ConnectRetryCount</c>), whose reconnect replaces a connection without that semaphore, is turned off for
/// managed NTLM sources (<see cref="SqlServerWindowsAuthConfigurator"/>);</item>
/// <item>a source with <c>Pooling=false</c> gets its own provider per open instead of the shared one.</item>
/// </list>
/// <para>Defense in depth for anything that still overlaps: a login is identified by its thread (SqlClient runs the whole SSPI handshake of
/// a login synchronously on one thread), and its negotiation remembers the physical connection (<c>_physicalStateObj</c>) it started on. A
/// negotiation is only ever continued by the login that started it and never disposed by another one. When a step sees that another
/// login's <c>Initialize</c> overwrote the connection state (the connection changed between negotiate and challenge, or two logins
/// negotiate on the same connection), every affected login fails closed instead of continuing with another connection's challenge or
/// channel binding. Every step runs under one lock.</para>
/// </remarks>
public sealed class ManagedNtlmSspiContextProvider : SspiContextProvider, IDisposable
{
    private readonly NetworkCredential _credential;
    private readonly string? _targetSpnOverride;
    private readonly string _package;
    private readonly bool _channelBindingEnabled;
    private readonly Func<SspiContextProvider, ChannelBinding?>? _channelBindingAccessor;
    private readonly Func<NegotiateAuthenticationClientOptions, IManagedNtlmNegotiation> _negotiationFactory;
    private readonly Func<ManagedNtlmSspiContextProvider, object?> _sessionKeyAccessor;
    private readonly Func<object> _loginKeyAccessor;
    private readonly Lock _sync = new();
    // the live negotiation of each login, keyed by the login (its thread); each remembers the connection it started on
    private readonly ConditionalWeakTable<object, Negotiation> _negotiations = new();
    private readonly object _unkeyedSession = new();
    private ManagedNtlmFailure? _lastFailure;
    private string? _channelBindingStatus;
    private ChannelBindingKind? _channelBindingKindUsed;
    private bool _disposed;

    public ManagedNtlmSspiContextProvider(
        NetworkCredential credential,
        string? targetSpnOverride = null,
        string package = "NTLM",
        Func<SspiContextProvider, ChannelBinding?>? channelBindingAccessor = null,
        bool disableChannelBinding = false)
        : this(credential, targetSpnOverride, package, channelBindingAccessor, disableChannelBinding, negotiationFactory: null, sessionKeyAccessor: null)
    {
    }

    /// <param name="negotiationFactory">Creates the negotiation of one connection (test seam; defaults to <see cref="NegotiateAuthentication"/>).</param>
    /// <param name="sessionKeyAccessor">Identifies the physical connection of the current step (test seam; defaults to SqlClient's state object).</param>
    /// <param name="loginKeyAccessor">Identifies the login of the current step (test seam; defaults to the current thread).</param>
    internal ManagedNtlmSspiContextProvider(
        NetworkCredential credential,
        string? targetSpnOverride,
        string package,
        Func<SspiContextProvider, ChannelBinding?>? channelBindingAccessor,
        bool disableChannelBinding,
        Func<NegotiateAuthenticationClientOptions, IManagedNtlmNegotiation>? negotiationFactory,
        Func<ManagedNtlmSspiContextProvider, object?>? sessionKeyAccessor,
        Func<object>? loginKeyAccessor = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        _credential = credential;
        _targetSpnOverride = targetSpnOverride;
        _package = string.IsNullOrWhiteSpace(package) ? "NTLM" : package;
        _channelBindingEnabled = !disableChannelBinding;
        _channelBindingAccessor = channelBindingAccessor;
        _negotiationFactory = negotiationFactory ?? NegotiateAuthenticationNegotiation.Create;
        _sessionKeyAccessor = sessionKeyAccessor ?? ReadSqlClientSession;
        _loginKeyAccessor = loginKeyAccessor ?? CurrentThread;
        // SqlClient compares the provider of a pool key by reference (ConnectionPoolKey uses ==), so this equality never merges pools:
        // pooling needs the one shared instance from ManagedNtlmProviderCache. The identity keeps GetHashCode consistent and tells the
        // cache whether a cached instance still matches the configured credential (a rotated password is a new identity).
        _identity = IdentityOf(credential, targetSpnOverride, _package, disableChannelBinding);
        SqlServerWindowsAuthConfigurator.EnableManagedNtlmSwitch();
    }

    private readonly string _identity;

    /// <summary>Hash of the credential identity (domain, user, password, SPN override, package, channel binding setting); never the secret itself.</summary>
    internal string Identity => _identity;

    /// <summary>The identity hash a provider built from these arguments has (see <see cref="Identity"/>).</summary>
    internal static string IdentityOf(NetworkCredential credential, string? targetSpnOverride, string? package, bool disableChannelBinding) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\u001f',
            credential.Domain, credential.UserName, credential.Password, targetSpnOverride,
            string.IsNullOrWhiteSpace(package) ? "NTLM" : package, disableChannelBinding ? "no-cb" : "cb"))));

    /// <summary>Whether <see cref="Dispose"/> was called; a disposed provider is never handed out by the cache again.</summary>
    internal bool IsDisposed
    {
        get
        {
            lock (_sync)
            {
                return _disposed;
            }
        }
    }

    public override bool Equals(object? obj) =>
        obj is ManagedNtlmSspiContextProvider other && string.Equals(_identity, other._identity, StringComparison.Ordinal);

    public override int GetHashCode() => _identity.GetHashCode(StringComparison.Ordinal);

    /// <summary>
    /// The most recent failure of <see cref="TryGenerateContext"/> on any connection of this provider; never contains secrets. It is not
    /// cleared when another connection starts a negotiation (the provider is shared by its pool), so a failing open always finds the failure
    /// recorded just before SqlClient raised the SSPI error.
    /// </summary>
    public ManagedNtlmFailure? LastFailure => Volatile.Read(ref _lastFailure);

    /// <summary>Issue #230: Status message describing TLS Channel Binding extraction.</summary>
    public string? ChannelBindingStatus => Volatile.Read(ref _channelBindingStatus);

    /// <summary>Issue #230: The TLS Channel Binding kind used for the most recent negotiation, if acquired.</summary>
    public ChannelBindingKind? ChannelBindingKindUsed
    {
        get
        {
            lock (_sync)
            {
                return _channelBindingKindUsed;
            }
        }
    }

    /// <summary>Issue #230: Indicates whether a valid TLS Channel Binding was acquired and assigned to NegotiateAuthentication.</summary>
    public bool ChannelBindingAcquired => ChannelBindingKindUsed is not null;

    /// <summary>Whether channel binding is turned off for this source (<c>WindowsAuth:DisableChannelBinding</c>, diagnosis only).</summary>
    public bool ChannelBindingDisabled => !_channelBindingEnabled;

    protected override bool GenerateContext(
        ReadOnlySpan<byte> incomingBlob,
        IBufferWriter<byte> outgoingBlobWriter,
        SspiAuthenticationParameters authParams) =>
        TryGenerateContext(incomingBlob, outgoingBlobWriter, authParams.Resource);

    /// <summary>
    /// Performs one negotiation step of the current login. An empty <paramref name="incomingBlob"/> starts a new negotiation (negotiate
    /// message); a non-empty one is the server challenge. Failures are recorded in <see cref="LastFailure"/> instead of being swallowed.
    /// Under EPA, the TLS session channel binding is extracted and passed to <see cref="NegotiateAuthenticationClientOptions.Binding"/>.
    /// A step that detects an overlapping login on this instance fails closed (see the class remarks).
    /// </summary>
    public bool TryGenerateContext(ReadOnlySpan<byte> incomingBlob, IBufferWriter<byte> outgoingBlobWriter, string? resource)
    {
        string step = incomingBlob.IsEmpty ? ManagedNtlmFailure.NegotiateStep : ManagedNtlmFailure.ChallengeStep;
        lock (_sync)
        {
            Negotiation? negotiation = null;
            object? login = null;
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                login = _loginKeyAccessor();
                var session = CurrentSession();
                if (incomingBlob.IsEmpty)
                {
                    // a restarted login replaces only its own negotiation
                    if (_negotiations.TryGetValue(login, out var previous))
                    {
                        _negotiations.Remove(login);
                        previous.Dispose();
                    }

                    if (OtherLoginOn(session, login) is { } other)
                    {
                        // another login's Initialize overwrote the connection state: neither login can trust it any more
                        other.Poison();
                        RecordConcurrentLogin(step);
                        return false;
                    }

                    var started = StartNegotiation(resource, session);
                    if (!ReferenceEquals(CurrentSession(), session))
                    {
                        // the connection state changed while the channel binding was read from it
                        started.Dispose();
                        RecordConcurrentLogin(step);
                        return false;
                    }

                    negotiation = started;
                    _negotiations.AddOrUpdate(login, negotiation);
                }
                else
                {
                    if (!_negotiations.TryGetValue(login, out negotiation))
                    {
                        Record(step, null, "InvalidOperationException", "No negotiation was started on this connection before the server challenge.");
                        return false;
                    }

                    if (negotiation.Poisoned || !ReferenceEquals(session, negotiation.Session))
                    {
                        End(login, negotiation);
                        RecordConcurrentLogin(step);
                        return false;
                    }
                }

                byte[]? sendBuff = negotiation.Authentication.GetOutgoingBlob(incomingBlob, out var statusCode);
                if (statusCode is not NegotiateAuthenticationStatusCode.Completed and not NegotiateAuthenticationStatusCode.ContinueNeeded)
                {
                    End(login, negotiation);
                    Record(step, statusCode.ToString(), null, null);
                    return false;
                }

                if (sendBuff is { Length: > 0 })
                {
                    outgoingBlobWriter.Write(sendBuff);
                }

                if (statusCode == NegotiateAuthenticationStatusCode.Completed)
                {
                    // SqlClient never calls again for this login: release the authentication and its binding now
                    End(login, negotiation);
                }

                return true;
            }
            catch (Exception ex)
            {
                if (negotiation is not null && login is not null)
                {
                    End(login, negotiation);
                }

                // NegotiateAuthentication messages carry no credentials; the type and a bounded, scrubbed message are kept for diagnostics.
                Record(step, null, ex.GetType().Name, ManagedNtlmFailure.BoundMessage(ex.Message));
                return false;
            }
        }
    }

    /// <summary>Message of the failure recorded when a step detects an overlapping login on this instance.</summary>
    internal const string ConcurrentLoginMessage =
        "Another login on this provider overwrote the connection state of this login; the login fails closed instead of crossing connections.";

    private object CurrentSession() => _sessionKeyAccessor(this) ?? _unkeyedSession;

    /// <summary>The live negotiation of another login on <paramref name="session"/>, if any (only detectable when the connection is known).</summary>
    private Negotiation? OtherLoginOn(object session, object login)
    {
        if (ReferenceEquals(session, _unkeyedSession))
        {
            return null;
        }

        foreach (var (otherLogin, other) in _negotiations)
        {
            if (!ReferenceEquals(otherLogin, login) && !other.Poisoned && ReferenceEquals(other.Session, session))
            {
                return other;
            }
        }

        return null;
    }

    private void RecordConcurrentLogin(string step) => Record(step, null, "InvalidOperationException", ConcurrentLoginMessage);

    private static object CurrentThread() => Thread.CurrentThread;

    private Negotiation StartNegotiation(string? resource, object session)
    {
        string? targetName = !string.IsNullOrWhiteSpace(_targetSpnOverride) ? _targetSpnOverride : resource;
        ChannelBinding? binding = null;
        ChannelBindingKind? kind = null;
        if (!_channelBindingEnabled)
        {
            Volatile.Write(ref _channelBindingStatus, "Channel binding is disabled for this data source (WindowsAuth:DisableChannelBinding).");
        }
        else if (_channelBindingAccessor is not null)
        {
            binding = _channelBindingAccessor(this);
            kind = ChannelBindingKind.Endpoint;
            Volatile.Write(ref _channelBindingStatus, "Channel binding provided via custom accessor.");
        }
        else
        {
            var extraction = SqlClientChannelBindingExtractor.ExtractChannelBinding(this);
            binding = extraction.Binding;
            kind = extraction.Kind;
            Volatile.Write(ref _channelBindingStatus, extraction.StatusMessage);
        }

        // never hand a released or invalid binding to the negotiation (its hash is read through the raw handle)
        if (binding is not null && (binding.IsInvalid || binding.IsClosed))
        {
            Volatile.Write(ref _channelBindingStatus, "The channel binding was null, invalid or already released; none is used.");
            binding = null;
        }

        _channelBindingKindUsed = binding is null ? null : kind;
        var authentication = _negotiationFactory(new NegotiateAuthenticationClientOptions
        {
            Package = _package,
            Credential = _credential,
            TargetName = targetName,
            Binding = binding
        });
        return new Negotiation(authentication, binding, session);
    }

    private void End(object login, Negotiation negotiation)
    {
        if (_negotiations.TryGetValue(login, out var current) && ReferenceEquals(current, negotiation))
        {
            _negotiations.Remove(login);
        }

        negotiation.Dispose();
    }

    // SqlClient sets SspiContextProvider._physicalStateObj in Initialize for every login; it identifies the physical connection.
    private static readonly FieldInfo? PhysicalStateObjField = SqlClientChannelBindingExtractor.FindField(typeof(SspiContextProvider), "_physicalStateObj");

    private static object? ReadSqlClientSession(ManagedNtlmSspiContextProvider provider) => PhysicalStateObjField?.GetValue(provider);

    private void Record(string step, string? statusCode, string? exceptionType, string? exceptionMessage) =>
        Volatile.Write(ref _lastFailure, new ManagedNtlmFailure(step, statusCode, exceptionType, exceptionMessage));

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var (_, negotiation) in _negotiations)
            {
                negotiation.Dispose();
            }

            _negotiations.Clear();
        }
    }

    /// <summary>The negotiation of one login, bound to the physical connection it started on.</summary>
    private sealed class Negotiation(IManagedNtlmNegotiation authentication, ChannelBinding? binding, object session) : IDisposable
    {
        private bool _disposed;

        public IManagedNtlmNegotiation Authentication { get; } = authentication;

        /// <summary>The physical connection (SqlClient's state object) at the negotiate step.</summary>
        public object Session { get; } = session;

        /// <summary>Set when another login negotiated on the same connection; the owning login then fails closed.</summary>
        public bool Poisoned { get; private set; }

        public void Poison()
        {
            Poisoned = true;
            Dispose();
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Authentication.Dispose();
            binding?.Dispose();
        }
    }

    private sealed class NegotiateAuthenticationNegotiation(NegotiateAuthentication authentication) : IManagedNtlmNegotiation
    {
        public static IManagedNtlmNegotiation Create(NegotiateAuthenticationClientOptions options) =>
            new NegotiateAuthenticationNegotiation(new NegotiateAuthentication(options));

        public byte[]? GetOutgoingBlob(ReadOnlySpan<byte> incomingBlob, out NegotiateAuthenticationStatusCode statusCode) =>
            authentication.GetOutgoingBlob(incomingBlob, out statusCode);

        public void Dispose() => authentication.Dispose();
    }
}

/// <summary>One NTLM negotiation of one physical connection (seam over <see cref="NegotiateAuthentication"/>).</summary>
internal interface IManagedNtlmNegotiation : IDisposable
{
    byte[]? GetOutgoingBlob(ReadOnlySpan<byte> incomingBlob, out NegotiateAuthenticationStatusCode statusCode);
}

/// <summary>Why a managed NTLM negotiation step failed. Contains no credentials.</summary>
/// <param name="Step"><c>negotiate</c> or <c>challenge</c>.</param>
/// <param name="StatusCode">Name of the <see cref="NegotiateAuthenticationStatusCode"/>, when the step returned one.</param>
/// <param name="ExceptionType">Exception type name, when the step threw.</param>
/// <param name="ExceptionMessage">Bounded, scrubbed exception message, when the step threw.</param>
public sealed record ManagedNtlmFailure(string Step, string? StatusCode, string? ExceptionType, string? ExceptionMessage)
{
    public const string NegotiateStep = "negotiate";
    public const string ChallengeStep = "challenge";

    /// <summary>Maximum length of <see cref="ExceptionMessage"/>.</summary>
    public const int MaxMessageLength = 300;

    /// <summary>
    /// The message of an exception thrown by a negotiation step, bounded and scrubbed. The sources are runtime resource strings
    /// (<c>NegotiateAuthentication</c>, <c>Win32Exception</c>), OpenSSL error strings and this provider's constants; the password is only
    /// hashed and never formatted. The scrubber is defense in depth.
    /// </summary>
    public static string? BoundMessage(string? message)
    {
        if (string.IsNullOrEmpty(message))
        {
            return null;
        }

        var scrubbed = SecretScrubber.Redact((message.Length > MaxMessageLength ? message[..MaxMessageLength] : message).ReplaceLineEndings(" "));
        return scrubbed.Length > MaxMessageLength ? scrubbed[..MaxMessageLength] : scrubbed;
    }
}
