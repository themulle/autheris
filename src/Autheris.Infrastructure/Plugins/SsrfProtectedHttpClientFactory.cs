using System.Net.Http;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// The <see cref="IHttpClientFactory"/> handed to plugins: whatever client name a plugin asks for, it gets the SSRF-hardened client of
/// declarative HTTP sources (<c>SocketsHttpHandler</c> connect callback, egress policy).
/// </summary>
internal sealed class SsrfProtectedHttpClientFactory : IHttpClientFactory
{
    private readonly IHttpClientFactory _inner;

    public SsrfProtectedHttpClientFactory(IHttpClientFactory inner)
    {
        _inner = inner;
    }

    public HttpClient CreateClient(string name) =>
        _inner.CreateClient(Autheris.Application.Services.DeclarativeHttpDataSourceExecutor.HttpClientName);
}
