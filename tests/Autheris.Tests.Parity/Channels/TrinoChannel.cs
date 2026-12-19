namespace Autheris.Tests.Parity.Channels;

using Autheris.Tests.Parity.Infrastructure;
using Autheris.Tests.Parity.Robin;

/// <summary>Executes logical parity queries against the Trino protocol endpoint (<c>POST /v1/statement</c>).</summary>
public sealed class TrinoChannel(IParityHost? host = null) : IParityChannel
{
    public string Name => "Trino";

    public static string Render(ParityQuery query) => WebSqlChannel.Render(query);

    public async Task<ChannelResult> ExecuteAsync(ParityQuery query, CancellationToken ct)
    {
        if (host is null)
        {
            return ChannelResult.CreatePending();
        }

        var robin = new RobinClient(host);
        return await robin.TrinoAsync(Render(query));
    }
}
