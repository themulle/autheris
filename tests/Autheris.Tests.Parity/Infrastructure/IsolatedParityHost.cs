using Autheris.Tests.Parity.Seed;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Autheris.Tests.Parity.Infrastructure;

/// <summary>
/// An ephemeral in-process host created for tests that perform state mutations (such as GraphQL mutations).
/// Runs against its own isolated PostgreSQL data and governance databases so it never disrupts the shared <see cref="ParityHostFixture"/>.
/// </summary>
public sealed class IsolatedParityHost : IAsyncDisposable, IParityHost
{
    private readonly string _data;
    private readonly string _second;
    private readonly string _govConnectionString;
    private WebApplicationFactory<Program>? _factory;

    private IsolatedParityHost(string data, string second, string govConnectionString)
    {
        _data = data;
        _second = second;
        _govConnectionString = govConnectionString;
    }

    public static async Task<IsolatedParityHost> CreateAsync(bool enableSubscriptions = false)
    {
        ParityRunGuard.EnsureEnabled();
        var govConnectionString = await ParityGovernanceDatabase.CreateAsync();
        var data = await ParitySeed.CreateDatabaseAsync();
        var second = await ParitySeed.CreateDatabaseAsync(ParitySeed.SecondSales);

        var host = new IsolatedParityHost(data, second, govConnectionString);
        using (var seeding = host.NewHost(enableSubscriptions))
        {
            await ParityHostFixture.RegisterCatalogAsync(seeding);
        }

        host._factory = host.NewHost(enableSubscriptions);
        _ = host._factory.Server;
        return host;
    }

    public HttpClient CreateClient(string roles = "ClusterAdmin", string tenant = "tenant_parity") =>
        ParityHostSettings.CreateClient(_factory ?? throw new InvalidOperationException("Host not started."), roles, tenant);

    public WebApplicationFactory<Program> Factory => _factory ?? throw new InvalidOperationException("Host not started.");

    HttpClient IParityHost.CreateClient() => CreateClient();

    private WebApplicationFactory<Program> NewHost(bool enableSubscriptions) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        ParityHostSettings.Apply(b, _govConnectionString);
        ParityHostSettings.AddPostgresSource(b, "default", _data);
        ParityHostSettings.AddPostgresSource(b, "second", _second);
        b.UseSetting("Gateway:WebSql:Enabled", "true");
        b.UseSetting("Gateway:WebSql:AllowDml", "false");
        b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "default");
        b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
        b.UseSetting("Gateway:DataSources:Allowlist:0", "default");
        b.UseSetting("Gateway:DataSources:Allowlist:1", "second");
        if (enableSubscriptions)
        {
            b.UseSetting("Gateway:GraphQL:Subscriptions:Enabled", "true");
        }
    });

    public ValueTask DisposeAsync()
    {
        _factory?.Dispose();
        return ValueTask.CompletedTask;
    }
}
