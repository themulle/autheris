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
/// SqlClient stores the provider in the pool key and logs every physical connection of that pool in with the same instance
/// (<c>SspiContextProvider.Initialize</c> per login). The negotiation state (the <see cref="NegotiateAuthentication"/> and its channel
/// binding) is therefore kept per physical connection, keyed by SqlClient's state object of the login, and every step runs under a lock:
/// a negotiation is only ever continued by the connection that started it, and a new negotiation never disposes another one.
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
    private readonly Lock _sync = new();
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
    internal ManagedNtlmSspiContextProvider(
        NetworkCredential credential,
        string? targetSpnOverride,
        string package,
        Func<SspiContextProvider, ChannelBinding?>? channelBindingAccessor,
        bool disableChannelBinding,
        Func<NegotiateAuthenticationClientOptions, IManagedNtlmNegotiation>? negotiationFactory,
        Func<ManagedNtlmSspiContextProvider, object?>? sessionKeyAccessor)
    {
        ArgumentNullException.ThrowIfNull(credential);
        _credential = credential;
        _targetSpnOverride = targetSpnOverride;
        _package = string.IsNullOrWhiteSpace(package) ? "NTLM" : package;
        _channelBindingEnabled = !disableChannelBinding;
        _channelBindingAccessor = channelBindingAccessor;
        _negotiationFactory = negotiationFactory ?? NegotiateAuthenticationNegotiation.Create;
        _sessionKeyAccessor = sessionKeyAccessor ?? ReadSqlClientSession;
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
    /// Performs one negotiation step of the current physical connection. An empty <paramref name="incomingBlob"/> starts a new negotiation
    /// (negotiate message); a non-empty one is the server challenge. Failures are recorded in <see cref="LastFailure"/> instead of being swallowed.
    /// Under EPA, the TLS session channel binding is extracted and passed to <see cref="NegotiateAuthenticationClientOptions.Binding"/>.
    /// </summary>
    public bool TryGenerateContext(ReadOnlySpan<byte> incomingBlob, IBufferWriter<byte> outgoingBlobWriter, string? resource)
    {
        string step = incomingBlob.IsEmpty ? ManagedNtlmFailure.NegotiateStep : ManagedNtlmFailure.ChallengeStep;
        lock (_sync)
        {
            Negotiation? negotiation = null;
            object? session = null;
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                session = _sessionKeyAccessor(this) ?? _unkeyedSession;
                if (incomingBlob.IsEmpty)
                {
                    // a restarted login of the same connection replaces only its own negotiation
                    if (_negotiations.TryGetValue(session, out var previous))
                    {
                        _negotiations.Remove(session);
                        previous.Dispose();
                    }

                    negotiation = StartNegotiation(resource);
                    _negotiations.AddOrUpdate(session, negotiation);
                }
                else if (!_negotiations.TryGetValue(session, out negotiation))
                {
                    Record(step, null, "InvalidOperationException", "No negotiation was started on this connection before the server challenge.");
                    return false;
                }

                byte[]? sendBuff = negotiation.Authentication.GetOutgoingBlob(incomingBlob, out var statusCode);
                if (statusCode is not NegotiateAuthenticationStatusCode.Completed and not NegotiateAuthenticationStatusCode.ContinueNeeded)
                {
                    End(session, negotiation);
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
                    End(session, negotiation);
                }

                return true;
            }
            catch (Exception ex)
            {
                if (negotiation is not null && session is not null)
                {
                    End(session, negotiation);
                }

                // NegotiateAuthentication messages carry no credentials; the type and a bounded, scrubbed message are kept for diagnostics.
                Record(step, null, ex.GetType().Name, ManagedNtlmFailure.BoundMessage(ex.Message));
                return false;
            }
        }
    }

    private Negotiation StartNegotiation(string? resource)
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
        return new Negotiation(authentication, binding);
    }

    private void End(object session, Negotiation negotiation)
    {
        if (_negotiations.TryGetValue(session, out var current) && ReferenceEquals(current, negotiation))
        {
            _negotiations.Remove(session);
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

    private sealed class Negotiation(IManagedNtlmNegotiation authentication, ChannelBinding? binding) : IDisposable
    {
        public IManagedNtlmNegotiation Authentication { get; } = authentication;

        public void Dispose()
        {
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
