namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1936: cross-replica secret invalidation, the domain owner path, and reload of mounted secret files.</summary>
[Trait("Category", "Security")]
public sealed class SecretRotationSupportTests : IDisposable
{
    private const string Ref = "datasource:acme:weather:secret";
    private readonly TempDirectory _dir = new();

    public void Dispose() => _dir.Dispose();

    [Fact]
    public async Task Publish_InvalidatesLocally_AndSendsTheReferenceOnly()
    {
        var listener = new Listener();
        var bus = new Bus();
        using var notifier = new SecretChangeNotifier([listener], bus, NullLogger<SecretChangeNotifier>.Instance);
        await notifier.StartAsync(CancellationToken.None);

        await notifier.PublishAsync("DATASOURCE:ACME:weather:secret");

        listener.Changed.ShouldBe([Ref]);
        var published = bus.Published.ShouldHaveSingleItem();
        published.Channel.ShouldBe(SecretChangeNotifier.InvalidationChannel);
        published.Message.ShouldBe(Ref);
    }

    [Fact]
    public async Task PeerMessage_Invalidates_AndAMalformedMessageOrReconnectClearsEverything()
    {
        var listener = new Listener();
        var bus = new Bus();
        using var notifier = new SecretChangeNotifier([listener], bus, NullLogger<SecretChangeNotifier>.Instance);
        await notifier.StartAsync(CancellationToken.None);

        await bus.DeliverAsync(SecretChangeNotifier.InvalidationChannel, Ref);
        await bus.DeliverAsync(SecretChangeNotifier.InvalidationChannel, "bad reference\n");
        bus.Restore();

        listener.Changed.ShouldBe([Ref]);
        listener.Cleared.ShouldBe(2);
    }

    [Fact]
    public async Task BrokerFailure_IsBestEffort_AndAFailingCacheIsCleared()
    {
        var broken = new Listener { Throw = true };
        var healthy = new Listener();
        using var notifier = new SecretChangeNotifier([broken, healthy], new Bus { FailPublish = true }, NullLogger<SecretChangeNotifier>.Instance);

        await notifier.PublishAsync(Ref);

        broken.Cleared.ShouldBe(1);
        healthy.Changed.ShouldBe([Ref]);
    }

    [Fact]
    public async Task Publish_RefusesAReferenceThatIsNotCanonicalizable()
    {
        using var notifier = new SecretChangeNotifier([new Listener()], new Bus(), NullLogger<SecretChangeNotifier>.Instance);

        await Should.ThrowAsync<ArgumentException>(() => notifier.PublishAsync("datasource:acme:wea ther"));
    }

    private static GovernanceDomain Domain(string name, Sid? owner, bool unassigned = false) =>
        new(Guid.NewGuid(), name, null, null, owner, null, CatalogVisibilityMode.OnRequest, unassigned, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);

    private static SecurityPrincipalContext Caller(GroupResolutionStatus status = GroupResolutionStatus.Complete) => new()
    {
        UserSid = new Sid("S-1-5-21-1"),
        GroupSids = new HashSet<Sid> { new("S-1-5-21-owners") },
        Roles = new HashSet<string>(),
        AuthenticationScheme = "TestAuth",
        GroupResolutionStatus = status
    };

    private static (DatasourceSecretOwnerCheck Check, IGovernanceCapabilities Capabilities) OwnerCheck(params GovernanceDomain[] domains)
    {
        var repository = Substitute.For<IGovernanceDomainRepository>();
        repository.ListAsync(Arg.Any<int>(), 0, Arg.Any<CancellationToken>()).Returns(domains);
        repository.ListAsync(Arg.Any<int>(), Arg.Is<int>(o => o > 0), Arg.Any<CancellationToken>()).Returns([]);
        var capabilities = Substitute.For<IGovernanceCapabilities>();
#pragma warning disable CA2012 // NSubstitute configures the ValueTask-returning call; nothing is awaited here
        capabilities.IsOwnerMemberAsync(Arg.Any<SecurityPrincipalContext>(), Arg.Any<ContainerRef>(), Arg.Any<CancellationToken>())
            .Returns(call => ValueTask.FromResult(domains.Any(d => d.Id == call.Arg<ContainerRef>().Id && d.OwnerGroupSid == new Sid("S-1-5-21-owners"))));
#pragma warning restore CA2012
        return (new DatasourceSecretOwnerCheck(repository, capabilities), capabilities);
    }

    [Fact]
    public async Task DomainOwner_IsTheOwnerGroupOfTheOneGovernanceDomainOfThatName()
    {
        var (check, _) = OwnerCheck(Domain("ACME", new Sid("S-1-5-21-owners")), Domain("other", new Sid("S-1-5-21-owners")));

        (await check.IsDomainOwnerAsync(Caller(), "acme", CancellationToken.None)).ShouldBeTrue();
        (await check.IsDomainOwnerAsync(Caller(), "unknown", CancellationToken.None)).ShouldBeFalse();
    }

    [Fact]
    public async Task DomainOwner_FailsClosed_OnAmbiguityDegradedGroupsOrMissingOwner()
    {
        var owners = new Sid("S-1-5-21-owners");
        (await OwnerCheck(Domain("acme", owners), Domain("Acme", owners)).Check.IsDomainOwnerAsync(Caller(), "acme", CancellationToken.None)).ShouldBeFalse();
        (await OwnerCheck(Domain("acme", owners)).Check.IsDomainOwnerAsync(Caller(GroupResolutionStatus.Degraded), "acme", CancellationToken.None)).ShouldBeFalse();
        (await OwnerCheck(Domain("acme", null)).Check.IsDomainOwnerAsync(Caller(), "acme", CancellationToken.None)).ShouldBeFalse();
        (await OwnerCheck(Domain("acme", owners, unassigned: true)).Check.IsDomainOwnerAsync(Caller(), "acme", CancellationToken.None)).ShouldBeFalse();
    }

    [Fact]
    public void MountedFileSecret_IsReReadAfterTheKubernetesDataLinkSwap()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // Kubernetes Secret volume: key -> ..data/key, ..data -> ..<timestamp>; an update swaps ..data atomically (no subPath mount).
        var first = Path.Combine(_dir.Path, "..2026_12_18_v1");
        var second = Path.Combine(_dir.Path, "..2026_12_18_v2");
        Directory.CreateDirectory(first);
        Directory.CreateDirectory(second);
        File.WriteAllText(Path.Combine(first, "db-password"), "password-v1-0123456789abcdef0123456789");
        File.WriteAllText(Path.Combine(second, "db-password"), "password-v2-0123456789abcdef0123456789");
        var data = Path.Combine(_dir.Path, "..data");
        Directory.CreateSymbolicLink(data, "..2026_12_18_v1");
        File.CreateSymbolicLink(Path.Combine(_dir.Path, "db-password"), Path.Combine("..data", "db-password"));
        var provider = new DefaultEnvironmentSecretProvider(new ConfigurationBuilder().Build(), new TestHostEnvironment(Environments.Production), null, _dir.Path);
        var fileRef = "file:" + Path.Combine(_dir.Path, "db-password");
        Encoding.UTF8.GetString(provider.GetSecretBytes(fileRef)).ShouldStartWith("password-v1");

        var swap = Path.Combine(_dir.Path, "..data_tmp");
        Directory.CreateSymbolicLink(swap, "..2026_12_18_v2");
        var start = new System.Diagnostics.ProcessStartInfo("mv") { UseShellExecute = false };
        start.ArgumentList.Add("-T");
        start.ArgumentList.Add(swap);
        start.ArgumentList.Add(data);
        using (var process = System.Diagnostics.Process.Start(start)!)
        {
            process.WaitForExit();
            process.ExitCode.ShouldBe(0);
        }

        Encoding.UTF8.GetString(provider.GetSecretBytes(fileRef)).ShouldStartWith("password-v2");
    }

    private sealed class Listener : ISecretChangeListener
    {
        public List<string> Changed { get; } = [];
        public int Cleared { get; private set; }
        public bool Throw { get; init; }

        public void OnSecretChanged(string secretRef)
        {
            if (Throw)
            {
                throw new InvalidOperationException("broken cache");
            }

            Changed.Add(secretRef);
        }

        public void OnAllSecretsChanged() => Cleared++;
    }

    private sealed class Bus : IEventBus
    {
        private readonly List<(string Channel, Func<string, Task> Handler)> _handlers = [];
        public List<(string Channel, object? Message)> Published { get; } = [];
        public bool FailPublish { get; init; }

        public event Action? ConnectionRestored;

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default)
        {
            if (FailPublish)
            {
                throw new InvalidOperationException("broker down");
            }

            Published.Add((channel, message));
            return Task.CompletedTask;
        }

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler)
        {
            _handlers.Add((channel, m => handler((T)(object)m)));
            return Substitute.For<IDisposable>();
        }

        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public Task DeliverAsync(string channel, string message) =>
            Task.WhenAll(_handlers.Where(h => h.Channel == channel).Select(h => h.Handler(message)));

        public void Restore() => ConnectionRestored?.Invoke();
    }
}
